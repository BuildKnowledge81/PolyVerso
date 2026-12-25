//! Decrypt modern AirPlay-2 reverse-mirror video (the "Valeria" flow).
//!
//! Recipe (verified against a live Apple TV by the original Python build):
//!
//! ```text
//! key    = HKDF-SHA512(ikm  = pair-verify X25519 shared secret,
//!                      salt = b"DataStream-Salt" + ascii(unsigned 64-bit streamConnectionID),
//!                      info = b"DataStream-Output-Encryption-Key")      -> 32 bytes
//! cipher = ChaCha20-Poly1305
//! nonce  = 4 zero bytes + LE64(frame_counter)            (starts at 0)
//! AAD    = the full 128-byte packet header
//! wire   = header[128] || ciphertext || tag[16]           (size field includes the tag)
//! ```
//!
//! Header (little-endian): `[0:4]` size, `[4:6]` type (1 = codec config in the
//! clear; 0 or 4096 = encrypted video, counter += 1; anything else = cleartext
//! control, skipped without a counter tick), `[8:16]` timestamp.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::crypto::{hkdf_sha512, nonce_counter, open};

pub const HEADER_SIZE: usize = 128;
const VIDEO_TYPES: [u16; 2] = [0, 4096];
const CONFIG_TYPE: u16 = 1;
const NTP_RATE: f64 = 4294967296.0; // header timestamps are 1/2^32 s units

/// A sink that wants every Annex-B unit as it is produced (the live view).
pub trait Preview: Send {
    fn feed(&mut self, blob: &[u8]);
    /// Called with the codec detected from each codec-config packet.
    fn set_codec(&mut self, _codec: &'static str) {}
}

/// Derive the frame rate from header timestamps (median delta).
pub fn fps_from_timestamps(ts: &[u64], default: f64) -> f64 {
    if ts.len() < 3 {
        return default;
    }
    let mut deltas: Vec<u64> = ts.windows(2).filter(|w| w[1] > w[0]).map(|w| w[1] - w[0]).collect();
    if deltas.is_empty() {
        return default;
    }
    deltas.sort_unstable();
    let med = deltas[deltas.len() / 2];
    if med == 0 {
        return default;
    }
    let fps = NTP_RATE / med as f64;
    if !(1.0..=240.0).contains(&fps) {
        return default;
    }
    (fps * 1000.0).round() / 1000.0
}

/// The stream key. `stream_connection_id` is treated as unsigned 64-bit.
pub fn stream_key(shared_secret: &[u8], stream_connection_id: u64) -> [u8; 32] {
    let mut salt = b"DataStream-Salt".to_vec();
    salt.extend_from_slice(stream_connection_id.to_string().as_bytes());
    let k = hkdf_sha512(shared_secret, &salt, b"DataStream-Output-Encryption-Key", 32);
    k.try_into().expect("32 bytes")
}

fn be16(b: &[u8], i: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize)
}

/// avcC codec config -> Annex-B SPS/PPS.
pub fn avcc_to_annexb(avcc: &[u8]) -> Vec<u8> {
    fn inner(avcc: &[u8]) -> Option<Vec<u8>> {
        let mut res = Vec::new();
        let mut i = 5;
        let nsps = (*avcc.get(i)? & 0x1f) as usize;
        i += 1;
        for _ in 0..nsps {
            let l = be16(avcc, i)?;
            i += 2;
            res.extend_from_slice(&[0, 0, 0, 1]);
            res.extend_from_slice(avcc.get(i..i + l).unwrap_or(&avcc[i.min(avcc.len())..]));
            i += l;
        }
        let npps = *avcc.get(i)? as usize;
        i += 1;
        for _ in 0..npps {
            let l = be16(avcc, i)?;
            i += 2;
            res.extend_from_slice(&[0, 0, 0, 1]);
            res.extend_from_slice(avcc.get(i..i + l).unwrap_or(&avcc[i.min(avcc.len())..]));
            i += l;
        }
        Some(res)
    }
    inner(avcc).unwrap_or_default()
}

/// hvcC (HEVC) codec config -> Annex-B VPS/SPS/PPS.
pub fn hvcc_to_annexb(hvcc: &[u8]) -> Vec<u8> {
    fn inner(hvcc: &[u8]) -> Option<Vec<u8>> {
        if hvcc.len() < 23 {
            return Some(Vec::new());
        }
        let num_arrays = hvcc[22] as usize;
        let mut i = 23;
        let mut res = Vec::new();
        for _ in 0..num_arrays {
            i += 1;
            let num_nalus = be16(hvcc, i)?;
            i += 2;
            for _ in 0..num_nalus {
                let l = be16(hvcc, i)?;
                i += 2;
                res.extend_from_slice(&[0, 0, 0, 1]);
                res.extend_from_slice(hvcc.get(i..i + l).unwrap_or(&hvcc[i.min(hvcc.len())..]));
                i += l;
            }
        }
        Some(res)
    }
    inner(hvcc).unwrap_or_default()
}

fn looks_like_avcc(p: &[u8]) -> bool {
    if p.len() < 8 || p[0] != 1 {
        return false;
    }
    if (p[4] & 0xFC) != 0xFC || (p[5] & 0xE0) != 0xE0 || (p[5] & 0x1F) < 1 {
        return false;
    }
    let l = u16::from_be_bytes([p[6], p[7]]) as usize;
    if l < 1 || 8 + l > p.len() {
        return false;
    }
    (p[8] & 0x1F) == 7
}

/// Convert a codec-config packet, auto-detecting H.264 vs HEVC.
pub fn config_to_annexb(payload: &[u8]) -> (Vec<u8>, &'static str) {
    if looks_like_avcc(payload) {
        return (avcc_to_annexb(payload), "h264");
    }
    let blob = hvcc_to_annexb(payload);
    if !blob.is_empty() {
        return (blob, "hevc");
    }
    (avcc_to_annexb(payload), "h264")
}

/// True if the Annex-B blob holds a keyframe or parameter set.
pub fn annexb_has_keyframe(blob: &[u8], codec: &str) -> bool {
    let mut i = 0;
    while let Some(off) = find(&blob[i..], &[0, 0, 1]) {
        let p = i + off;
        if p + 3 >= blob.len() {
            return false;
        }
        let b0 = blob[p + 3];
        if codec == "hevc" {
            let t = (b0 >> 1) & 0x3F;
            if matches!(t, 16..=21 | 32..=34) {
                return true;
            }
        } else {
            let t = b0 & 0x1F;
            if matches!(t, 5 | 7 | 8) {
                return true;
            }
        }
        i = p + 3;
    }
    false
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Length-prefixed (4-byte BE) NAL units -> Annex-B.
pub fn nalus_to_annexb(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 16);
    let mut j = 0;
    while j + 4 <= payload.len() {
        let l = u32::from_be_bytes([payload[j], payload[j + 1], payload[j + 2], payload[j + 3]]) as usize;
        j += 4;
        if l == 0 || j + l > payload.len() {
            break;
        }
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&payload[j..j + l]);
        j += l;
    }
    out
}

fn header_fields(hdr: &[u8]) -> (usize, u16) {
    let size = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let ptype = u16::from_le_bytes([hdr[4], hdr[5]]);
    (size, ptype)
}

/// Feed raw TCP bytes as they arrive; writes Annex-B to `out_path` live.
pub struct LiveMirrorDecoder {
    pub key: [u8; 32],
    counter: u64,
    buf: Vec<u8>,
    out: Option<BufWriter<File>>,
    pub config_seen: u64,
    pub codec: &'static str,
    cfg_annexb: Vec<u8>,
    gop: Vec<u8>,
    gop_cap: usize,
    pub frames_ok: u64,
    pub frames_bad: u64,
    pub skipped: u64,
    /// Capture timestamp (header bytes 8..16) of the newest video frame.
    pub last_ts: Option<u64>,
    pub preview: Option<Box<dyn Preview>>,
    log: Box<dyn Fn(&str) + Send>,
}

impl LiveMirrorDecoder {
    pub fn new(
        shared_secret: &[u8],
        stream_connection_id: u64,
        out_path: &Path,
        preview: Option<Box<dyn Preview>>,
        log: Box<dyn Fn(&str) + Send>,
    ) -> std::io::Result<Self> {
        Ok(LiveMirrorDecoder {
            key: stream_key(shared_secret, stream_connection_id),
            counter: 0,
            buf: Vec::new(),
            out: Some(BufWriter::with_capacity(1 << 20, File::create(out_path)?)),
            config_seen: 0,
            codec: "h264",
            cfg_annexb: Vec::new(),
            gop: Vec::new(),
            gop_cap: 24 * 1024 * 1024,
            frames_ok: 0,
            frames_bad: 0,
            skipped: 0,
            last_ts: None,
            preview,
            log,
        })
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        let mut off = 0;
        loop {
            let avail = &self.buf[off..];
            if avail.len() < HEADER_SIZE {
                break;
            }
            let (size, ptype) = header_fields(avail);
            if size == 0 {
                // Header-only control packet: consume it, no counter tick.
                off += HEADER_SIZE;
                self.skipped += 1;
                continue;
            }
            if size > 8_000_000 {
                off += 1; // desync: drop a byte and resync
                continue;
            }
            if avail.len() < HEADER_SIZE + size {
                break;
            }
            let hdr = avail[..HEADER_SIZE].to_vec();
            let payload = avail[HEADER_SIZE..HEADER_SIZE + size].to_vec();
            off += HEADER_SIZE + size;
            self.handle(&hdr, ptype, &payload);
        }
        self.buf.drain(..off);
    }

    fn write(&mut self, blob: &[u8]) {
        if let Some(out) = self.out.as_mut() {
            let _ = out.write_all(blob);
        }
        if let Some(p) = self.preview.as_mut() {
            p.feed(blob);
        }
    }

    fn handle(&mut self, hdr: &[u8], ptype: u16, payload: &[u8]) {
        if ptype == CONFIG_TYPE {
            let (blob, codec) = config_to_annexb(payload);
            self.codec = codec;
            self.cfg_annexb = blob.clone();
            if let Some(p) = self.preview.as_mut() {
                p.set_codec(codec);
            }
            self.write(&blob);
            if self.config_seen == 0 {
                (self.log)(&format!("[decode] codec: {}", codec.to_uppercase()));
            }
            self.config_seen += 1;
        } else if VIDEO_TYPES.contains(&ptype) {
            self.last_ts = Some(u64::from_le_bytes(hdr[8..16].try_into().unwrap()));
            match open(&self.key, &nonce_counter(self.counter), payload, hdr) {
                Ok(pt) => {
                    let blob = nalus_to_annexb(&pt);
                    let keyframe = annexb_has_keyframe(&blob, self.codec);
                    if let Some(out) = self.out.as_mut() {
                        let _ = out.write_all(&blob);
                    }
                    if let Some(p) = self.preview.as_mut() {
                        // For the live view only: repeat the parameter sets with
                        // every keyframe (so it can always (re)start at the next
                        // one), and end each frame with an access-unit delimiter
                        // so the decoder outputs it at once instead of waiting
                        // for the next frame to begin. One unit, so the queue
                        // can never separate the pieces.
                        let mut unit = Vec::with_capacity(blob.len() + self.cfg_annexb.len() + 8);
                        if keyframe {
                            unit.extend_from_slice(&self.cfg_annexb);
                        }
                        unit.extend_from_slice(&blob);
                        unit.extend_from_slice(if self.codec == "hevc" {
                            crate::live_view::AUD_HEVC
                        } else {
                            crate::live_view::AUD_H264
                        });
                        p.feed(&unit);
                    }
                    if keyframe {
                        self.gop = blob;
                    } else {
                        self.gop.extend_from_slice(&blob);
                        if self.gop.len() > self.gop_cap {
                            let cut = self.gop.len() - self.gop_cap;
                            self.gop.drain(..cut);
                        }
                    }
                    self.frames_ok += 1;
                }
                Err(_) => self.frames_bad += 1,
            }
            self.counter += 1;
        } else {
            self.skipped += 1;
        }
    }

    /// Config + current GOP, to render a still from (empty if no frame yet).
    pub fn snapshot_annexb(&self) -> Vec<u8> {
        if self.gop.is_empty() {
            return Vec::new();
        }
        let mut v = self.cfg_annexb.clone();
        v.extend_from_slice(&self.gop);
        v
    }

    pub fn close(&mut self) {
        if let Some(mut out) = self.out.take() {
            let _ = out.flush();
        }
        self.preview = None;
    }
}

#[derive(Debug, Clone)]
pub struct DecodeStats {
    pub config: u64,
    pub video_ok: u64,
    pub video_bad: u64,
    pub skipped: u64,
    pub fps: f64,
    pub codec: &'static str,
}

/// Batch-decode a whole raw capture. Returns (annexb, stats, key).
pub fn decode_stream(data: &[u8], shared_secret: &[u8], stream_connection_id: u64) -> (Vec<u8>, DecodeStats, [u8; 32]) {
    let key = stream_key(shared_secret, stream_connection_id);
    let mut out = Vec::with_capacity(data.len());
    let mut counter = 0u64;
    let mut st = DecodeStats { config: 0, video_ok: 0, video_bad: 0, skipped: 0, fps: 30.0, codec: "h264" };
    let mut ts_list = Vec::new();
    let mut off = 0;
    while off + HEADER_SIZE <= data.len() {
        let hdr = &data[off..off + HEADER_SIZE];
        let (size, ptype) = header_fields(hdr);
        if size == 0 {
            off += HEADER_SIZE;
            st.skipped += 1;
            continue;
        }
        if size > 8_000_000 || off + HEADER_SIZE + size > data.len() {
            break;
        }
        let payload = &data[off + HEADER_SIZE..off + HEADER_SIZE + size];
        off += HEADER_SIZE + size;
        if ptype == CONFIG_TYPE {
            let (blob, codec) = config_to_annexb(payload);
            out.extend_from_slice(&blob);
            st.config += 1;
            st.codec = codec;
        } else if VIDEO_TYPES.contains(&ptype) {
            ts_list.push(u64::from_le_bytes(hdr[8..16].try_into().unwrap()));
            match open(&key, &nonce_counter(counter), payload, hdr) {
                Ok(pt) => {
                    out.extend_from_slice(&nalus_to_annexb(&pt));
                    st.video_ok += 1;
                }
                Err(_) => st.video_bad += 1,
            }
            counter += 1;
        } else {
            st.skipped += 1;
        }
    }
    st.fps = fps_from_timestamps(&ts_list, 30.0);
    (out, st, key)
}
