//! Turning a raw capture into a video file: decrypt, mux with ffmpeg, fold in
//! audio, and move the result into `captures/`.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;

use crate::audio_decode as ad;
use crate::logln;
use crate::mirror_decode as md;
use crate::util::{app_dir, fps_arg, hidden_command, stamp_now, which_tool};

/// A stream connection id from JSON, as unsigned 64-bit (negative ids wrap).
pub fn json_scid(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_i64().map(|i| i as u64))
}

pub struct Secrets {
    pub shared_key: Vec<u8>,
    pub video_scid: Option<u64>,
    pub audio_scid: Option<u64>,
    pub audio_sr: u32,
    pub audio_spf: u32,
}

pub fn read_secrets(path: &Path) -> Result<Secrets> {
    let v: Value = serde_json::from_slice(&std::fs::read(path)?).context("atv_secrets.json is not valid JSON")?;
    let shared_key = hex::decode(v["shared_key"].as_str().ok_or_else(|| anyhow!("no shared_key in secrets"))?)?;
    let p = &v["audio_params"];
    Ok(Secrets {
        shared_key,
        video_scid: json_scid(&v["video_scid"]),
        audio_scid: json_scid(&v["audio_scid"]),
        audio_sr: p["sr"].as_u64().filter(|&x| x > 0).unwrap_or(44100) as u32,
        audio_spf: p["spf"].as_u64().filter(|&x| x > 0).unwrap_or(480) as u32,
    })
}

/// Wrap an Annex-B elementary stream into an MP4 (needs ffmpeg).
pub fn mux_mp4(es_path: &Path, fps: f64, codec: &str) -> Option<PathBuf> {
    let ff = which_tool("ffmpeg")?;
    let out = es_path.with_extension("mp4");
    let mut cmd = Command::new(ff);
    cmd.args(["-y", "-loglevel", "error", "-f", if codec == "hevc" { "hevc" } else { "h264" }, "-r", &fps_arg(fps), "-i"])
        .arg(es_path)
        .args(["-c", "copy"]);
    if codec == "hevc" {
        cmd.args(["-tag:v", "hvc1"]);
    }
    cmd.arg(&out);
    match hidden_command(&mut cmd).status() {
        Ok(s) if s.success() && out.exists() => Some(out),
        Ok(s) => {
            logln!("[decode] ffmpeg mux skipped: ffmpeg exited with {s}");
            None
        }
        Err(e) => {
            logln!("[decode] ffmpeg mux skipped: {e}");
            None
        }
    }
}

/// Decrypt the captured audio (if any) and mux it into `video_mp4` in place.
/// Returns how many seconds of audio were added.
pub fn add_audio_track(video_mp4: &Path, audio_bin: &Path, s: &Secrets, prefix: &str) -> Option<f64> {
    let raw = std::fs::read(audio_bin).ok()?;
    let scid = s.audio_scid?;
    let (aus, st) = ad::decode_audio_stream(&raw, &s.shared_key, scid);
    if aus.is_empty() {
        logln!("{prefix} no audio frames decrypted; video saved without sound.");
        return None;
    }
    let secs = aus.len() as f64 * s.audio_spf as f64 / s.audio_sr as f64;
    logln!("{prefix} decrypted {} audio packets -> {} AAC-ELD frames (~{secs:.1}s).", st.ok, aus.len());
    let dir = video_mp4.parent().unwrap_or(Path::new("."));
    let m4a = dir.join("out_audio.m4a");
    let av = dir.join("out_av.mp4");
    let mut added = None;
    if ad::build_eld_m4a(&aus, &m4a, s.audio_sr, 2, s.audio_spf).is_ok() {
        if let Some(merged) = ad::mux_audio_into(video_mp4, &m4a, &av) {
            if std::fs::rename(&merged, video_mp4).is_ok() {
                logln!("{prefix} *** AUDIO ADDED *** the recording now has sound.");
                added = Some(secs);
            }
        }
    }
    let _ = std::fs::remove_file(&m4a);
    let _ = std::fs::remove_file(&av);
    added
}

/// Offline re-decode of a saved capture (the `decode` command): reads the raw
/// capture and its secrets, writes `out.h264` and, with ffmpeg, `out.mp4`.
pub fn decode_capture(cap: &Path, secrets: &Path, out_dir: &Path) -> Result<PathBuf> {
    if !cap.exists() {
        bail!("Capture not found: {}\nRecord a session first to make mirror_stream.bin.", cap.display());
    }
    if !secrets.exists() {
        bail!("Secrets not found: {}", secrets.display());
    }
    let s = read_secrets(secrets)?;
    let scid = s
        .video_scid
        .ok_or_else(|| anyhow!("atv_secrets.json has no video_scid -- capture the SETUP phase too."))?;
    let data = std::fs::read(cap)?;
    println!(
        "capture : {} ({} bytes)",
        cap.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
        data.len()
    );
    let (out, st, key) = md::decode_stream(&data, &s.shared_key, scid);
    println!("key     : {}", hex::encode(key));
    println!(
        "frames  : ok={} bad={} skipped={} config={}",
        st.video_ok, st.video_bad, st.skipped, st.config
    );
    println!("fps     : {}  (from frame timestamps)", fps_arg(st.fps));
    if st.video_ok == 0 {
        bail!("No frames authenticated -- shared_key/video_scid may not match this capture.");
    }
    let es = out_dir.join("out.h264");
    std::fs::write(&es, &out)?;
    println!("wrote   : {}  ({} bytes)", es.display(), out.len());
    if which_tool("ffmpeg").is_none() {
        println!("ffmpeg not found -> drag out.h264 into VLC to play (install ffmpeg for an .mp4).");
        return Ok(es);
    }
    match mux_mp4(&es, st.fps, st.codec) {
        Some(mp4) => {
            let audio = cap.with_file_name("audio_stream.bin");
            if audio.exists() {
                add_audio_track(&mp4, &audio, &s, "audio   :");
            }
            println!("wrote   : {}   <- double-click to play", mp4.display());
            Ok(mp4)
        }
        None => {
            println!("Play out.h264 directly in VLC.");
            Ok(es)
        }
    }
}

/// Move the finished recording into `captures/Recording_<stamp>.mp4` (or the
/// .h264 if ffmpeg was missing). Returns the saved path.
pub fn save_to_captures(stamp: &str) -> Option<PathBuf> {
    let here = app_dir();
    let cap_dir = here.join("captures");
    if let Err(e) = std::fs::create_dir_all(&cap_dir) {
        logln!("[captures] could not create folder: {e}");
        return None;
    }
    let unique = |ext: &str| {
        let mut dst = cap_dir.join(format!("Recording_{stamp}.{ext}"));
        let mut n = 2;
        while dst.exists() {
            dst = cap_dir.join(format!("Recording_{stamp}_{n}.{ext}"));
            n += 1;
        }
        dst
    };
    let mp4 = here.join("out.mp4");
    let es = here.join("out.h264");
    let nonempty = |p: &Path| p.metadata().map(|m| m.len() > 0).unwrap_or(false);
    let result = if nonempty(&mp4) {
        let dst = unique("mp4");
        let r = move_file(&mp4, &dst).map(|_| dst);
        let _ = std::fs::remove_file(&es);
        r
    } else if nonempty(&es) {
        let dst = unique("h264");
        move_file(&es, &dst).map(|_| dst)
    } else {
        return None;
    };
    match result {
        Ok(p) => Some(p),
        Err(e) => {
            logln!("[captures] save failed: {e}");
            None
        }
    }
}

fn move_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    if std::fs::rename(src, dst).is_err() {
        std::fs::copy(src, dst)?;
        std::fs::remove_file(src)?;
    }
    Ok(())
}

/// Timestamp used to name a recording that starts now.
pub fn recording_stamp() -> String {
    stamp_now()
}

/// Render the newest frame of the live decoder to `screenshots/*.png`.
pub fn take_screenshot(snapshot: &[u8], codec: &str) -> Option<PathBuf> {
    if snapshot.is_empty() {
        logln!("[shot] no frame decoded yet — try again in a moment.");
        return None;
    }
    let Some(ff) = which_tool("ffmpeg") else {
        logln!("[shot] a screenshot needs ffmpeg installed.");
        return None;
    };
    let dir = app_dir().join("screenshots");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        logln!("[shot] could not create screenshots folder: {e}");
        return None;
    }
    let stamp = stamp_now();
    let mut dst = dir.join(format!("Screenshot_{stamp}.png"));
    let mut n = 2;
    while dst.exists() {
        dst = dir.join(format!("Screenshot_{stamp}_{n}.png"));
        n += 1;
    }
    let fmt = if codec == "hevc" { "hevc" } else { "h264" };
    let tmp = dir.join(format!(".shot_tmp.{fmt}"));
    if std::fs::write(&tmp, snapshot).is_err() {
        return None;
    }
    let mut cmd = Command::new(ff);
    cmd.args(["-y", "-loglevel", "error", "-f", fmt, "-i"])
        .arg(&tmp)
        .args(["-update", "1", "-frames:v", "600"])
        .arg(&dst);
    let ok = hidden_command(&mut cmd).status().map(|s| s.success()).unwrap_or(false);
    let _ = std::fs::remove_file(&tmp);
    if !ok {
        logln!("[shot] ffmpeg could not render the frame.");
        return None;
    }
    if dst.metadata().map(|m| m.len() > 0).unwrap_or(false) {
        logln!("[shot] saved screenshot: {}", dst.display());
        Some(dst)
    } else {
        None
    }
}
