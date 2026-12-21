//! Decrypt the AirPlay-2 mirror audio stream (type 96, AAC-ELD) and build an
//! audio track ffmpeg can mux into the recording.
//!
//! ```text
//! key   = same HKDF recipe as video, salted with the AUDIO streamConnectionID
//! nonce = 4 zero bytes + the packet's 8-byte trailer
//! aad   = RTP bytes [4:12]
//! wire  = 12B RTP header | RFC2198 headers | ciphertext | tag[16] | nonce[8]
//! ```
//!
//! Audio is still experimental: decryption works, but servicing the
//! MediaDataControl channel (which keeps the mirror alive) is not done yet.

use std::path::Path;
use std::process::Command;

use anyhow::Result;

use crate::crypto::open;
use crate::mirror_decode::stream_key;
use crate::util::{hidden_command, which_tool};

fn parse_rfc2198(d: &[u8]) -> (usize, Vec<usize>) {
    let mut i = 12;
    let mut red = Vec::new();
    while i < d.len() {
        let b = d[i];
        if b & 0x80 != 0 {
            let mut w = [0u8; 4];
            let end = (i + 4).min(d.len());
            w[..end - i].copy_from_slice(&d[i..end]);
            red.push((u32::from_be_bytes(w) & 0x3FF) as usize);
            i += 4;
        } else {
            i += 1;
            break;
        }
    }
    (i, red)
}

pub struct AudioStats {
    pub ok: u64,
    pub bad: u64,
}

/// Decrypt `audio_stream.bin` (length-prefixed RTP datagrams) into AAC-ELD
/// access units, in capture order.
pub fn decode_audio_stream(raw: &[u8], shared_secret: &[u8], audio_scid: u64) -> (Vec<Vec<u8>>, AudioStats) {
    let key = stream_key(shared_secret, audio_scid);
    let mut aus = Vec::new();
    let (mut ok, mut bad) = (0, 0);
    let mut off = 0;
    while off + 4 <= raw.len() {
        let ln = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let d = &raw[off..(off + ln).min(raw.len())];
        off += ln;
        if d.len() < 12 + 24 {
            continue;
        }
        let (he, red) = parse_rfc2198(d);
        if he > d.len() - 24 {
            bad += 1;
            continue;
        }
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&d[d.len() - 8..]);
        let mut ct = d[he..d.len() - 24].to_vec();
        ct.extend_from_slice(&d[d.len() - 24..d.len() - 8]);
        match open(&key, &nonce, &ct, &d[4..12]) {
            Ok(pt) => {
                let skip: usize = red.iter().sum();
                if skip < pt.len() {
                    aus.push(pt[skip..].to_vec());
                }
                ok += 1;
            }
            Err(_) => bad += 1,
        }
    }
    (aus, AudioStats { ok, bad })
}

/// AAC-ELD AudioSpecificConfig.
pub fn eld_asc(sr: u32, ch: u32, spf: u32) -> Vec<u8> {
    let idx = match sr {
        96000 => 0,
        88200 => 1,
        64000 => 2,
        48000 => 3,
        44100 => 4,
        32000 => 5,
        24000 => 6,
        22050 => 7,
        16000 => 8,
        _ => 4,
    };
    let mut v: u128 = 0;
    let mut n = 0u32;
    let mut w = |val: u32, bits: u32| {
        v = (v << bits) | (val as u128 & ((1u128 << bits) - 1));
        n += bits;
    };
    w(31, 5);
    w(39 - 32, 6);
    w(idx, 4);
    w(ch, 4);
    w(if spf == 480 { 1 } else { 0 }, 1);
    w(0, 1);
    w(0, 1);
    w(0, 1);
    w(0, 1);
    w(0, 4);
    let pad = (8 - n % 8) % 8;
    v <<= pad;
    n += pad;
    let bytes = (n / 8) as usize;
    v.to_be_bytes()[16 - bytes..].to_vec()
}

fn bx(t: &[u8; 4], parts: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = parts.concat();
    let mut out = ((8 + body.len()) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(t);
    out.extend_from_slice(&body);
    out
}

fn full(t: &[u8; 4], ver: u32, flags: u32, parts: &[&[u8]]) -> Vec<u8> {
    let vf = ((ver << 24) | flags).to_be_bytes();
    let mut all: Vec<&[u8]> = vec![&vf];
    all.extend_from_slice(parts);
    bx(t, &all)
}

const MATRIX: [u8; 36] = [
    0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0,
];

fn desc(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, 0x80, 0x80, 0x80, payload.len() as u8];
    out.extend_from_slice(payload);
    out
}

/// Wrap raw AAC-ELD access units in a minimal .m4a.
pub fn build_eld_m4a(aus: &[Vec<u8>], path: &Path, sr: u32, ch: u32, spf: u32) -> Result<()> {
    let n = aus.len() as u32;
    let mdat: Vec<u8> = aus.concat();
    let dur = n * spf;
    let be16 = |v: u16| v.to_be_bytes();
    let be32 = |v: u32| v.to_be_bytes();

    let dsi = desc(0x05, &eld_asc(sr, ch, spf));
    let mut dcd_payload = vec![0x40, 0x15, 0, 0, 0];
    dcd_payload.extend_from_slice(&be32(128000));
    dcd_payload.extend_from_slice(&be32(128000));
    dcd_payload.extend_from_slice(&dsi);
    let dcd = desc(0x04, &dcd_payload);
    let mut es = be16(1).to_vec();
    es.push(0);
    es.extend_from_slice(&dcd);
    es.extend_from_slice(&desc(0x06, &[0x02]));
    let esds = full(b"esds", 0, 0, &[&desc(0x03, &es)]);
    let mp4a = bx(
        b"mp4a",
        &[&[0u8; 6], &be16(1), &[0u8; 8], &be16(ch as u16), &be16(16), &[0u8; 4], &be16(sr as u16), &[0, 0], &esds],
    );
    let stsd = full(b"stsd", 0, 0, &[&be32(1), &mp4a]);
    let stts = full(b"stts", 0, 0, &[&be32(1), &be32(n), &be32(spf)]);
    let stsc = full(b"stsc", 0, 0, &[&be32(1), &be32(1), &be32(n), &be32(1)]);
    let sizes: Vec<u8> = aus.iter().flat_map(|a| (a.len() as u32).to_be_bytes()).collect();
    let stsz = full(b"stsz", 0, 0, &[&be32(0), &be32(n), &sizes]);
    let smhd = full(b"smhd", 0, 0, &[&[0, 0, 0, 0]]);
    let dref = full(b"dref", 0, 0, &[&be32(1), &full(b"url ", 0, 1, &[])]);
    let dinf = bx(b"dinf", &[&dref]);
    let mdhd = full(b"mdhd", 0, 0, &[&be32(0), &be32(0), &be32(sr), &be32(dur), &be16(0x55C4), &[0, 0]]);
    let mut hd = vec![0u8; 4];
    hd.extend_from_slice(b"soun");
    hd.extend_from_slice(&[0u8; 12]);
    hd.extend_from_slice(b"audio\0");
    let hdlr = full(b"hdlr", 0, 0, &[&hd]);
    let tkhd = full(
        b"tkhd",
        0,
        7,
        &[&be32(0), &be32(0), &be32(1), &be32(0), &be32(dur), &[0u8; 8], &be16(0), &be16(0), &be16(0x0100), &be16(0), &MATRIX, &be32(0), &be32(0)],
    );
    let mvhd = full(
        b"mvhd",
        0,
        0,
        &[&be32(0), &be32(0), &be32(sr), &be32(dur), &be32(0x00010000), &be16(0x0100), &[0u8; 10], &MATRIX, &[0u8; 24], &be32(2)],
    );
    let assemble = |stco: &[u8]| {
        let stbl = bx(b"stbl", &[&stsd, &stts, &stsc, &stsz, stco]);
        let minf = bx(b"minf", &[&smhd, &dinf, &stbl]);
        let mdia = bx(b"mdia", &[&mdhd, &hdlr, &minf]);
        let trak = bx(b"trak", &[&tkhd, &mdia]);
        bx(b"moov", &[&mvhd, &trak])
    };
    let ftyp = bx(b"ftyp", &[b"M4A ", &be32(0), b"M4A mp42isom"]);
    let moov0 = assemble(&full(b"stco", 0, 0, &[&be32(1), &be32(0)]));
    let mdat_off = (ftyp.len() + moov0.len() + 8) as u32;
    let moov = assemble(&full(b"stco", 0, 0, &[&be32(1), &be32(mdat_off)]));
    let mut file = ftyp;
    file.extend_from_slice(&moov);
    file.extend_from_slice(&bx(b"mdat", &[&mdat]));
    std::fs::write(path, file)?;
    Ok(())
}

/// Mux the video MP4 with the ELD .m4a into one MP4 (audio transcoded to AAC).
pub fn mux_audio_into(video_mp4: &Path, audio_m4a: &Path, out_mp4: &Path) -> Option<std::path::PathBuf> {
    let ff = which_tool("ffmpeg")?;
    let mut cmd = Command::new(ff);
    cmd.args(["-y", "-loglevel", "error", "-i"])
        .arg(video_mp4)
        .arg("-i")
        .arg(audio_m4a)
        .args(["-map", "0:v:0", "-map", "1:a:0", "-c:v", "copy", "-c:a", "aac", "-b:a", "128k", "-movflags", "+faststart"])
        .arg(out_mp4);
    match hidden_command(&mut cmd).status() {
        Ok(s) if s.success() && out_mp4.exists() => Some(out_mp4.to_path_buf()),
        Ok(s) => {
            crate::log::line(&format!("[audio] mux skipped: ffmpeg exited with {s}"));
            None
        }
        Err(e) => {
            crate::log::line(&format!("[audio] mux skipped: {e}"));
            None
        }
    }
}
