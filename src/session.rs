//! One recording session: open the control channel, ask the TV to mirror its
//! screen back, run the receiver, capture + live-decrypt, then write the
//! final .mp4 into `captures/`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::net::TcpListener;

use crate::airplay::{self, AIRPLAY_PORT};
use crate::capture::{self, read_secrets};
use crate::live_view::LiveView;
use crate::logln;
use crate::mirror_decode as md;
use crate::receiver::{self, Shared};
use crate::util::{app_dir, app_file};

pub const LISTEN_PORT: u16 = 7101;

#[derive(Clone, Debug)]
pub struct SessionOptions {
    pub address: String,
    pub creds: String,
    pub port: u16,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub live_view: bool,
    pub audio: bool,
    pub max_seconds: u64,
}

impl SessionOptions {
    pub fn new(address: &str, creds: &str) -> Self {
        SessionOptions {
            address: address.to_string(),
            creds: creds.to_string(),
            port: LISTEN_PORT,
            width: 1920,
            height: 1080,
            fps: 30,
            live_view: false,
            audio: false,
            max_seconds: 3600,
        }
    }
}

/// Remote controls for a running session (Stop and Screenshot buttons).
#[derive(Clone, Default)]
pub struct Controls {
    pub stop: Arc<AtomicBool>,
    pub shot_requests: Arc<AtomicU32>,
    /// One entry per screenshot request: the saved path, or None on failure.
    pub shots: Arc<Mutex<Vec<Option<PathBuf>>>>,
}

/// Record one reverse-mirror session; returns the saved recording, if any.
pub async fn run_session(opts: SessionOptions, controls: Controls) -> Result<Option<PathBuf>> {
    let dir = app_dir();
    crate::log::start_transcript(&app_file("atv_capture.txt"));
    logln!("[capture] writing full transcript to {}", app_file("atv_capture.txt").display());

    logln!("Opening control channel to {}:{AIRPLAY_PORT} ...", opts.address);
    let mut conn = airplay::open_encrypted(&opts.address, &opts.creds).await?;
    let tv_info = airplay::fetch_tv_info(&mut conn).await?;
    logln!("Got TV /info ({} bytes).", tv_info.len());
    receiver::dump_tv_info(&tv_info);

    // Optional live view. Above 1080p the TV mirrors in HEVC, so the live
    // demuxer must match or the window stays black while the file records.
    let live_view = if opts.live_view {
        if opts.width >= 3840 {
            logln!("[live] tip: at 4K the TV sends HEVC, which the live view decodes through ffmpeg and shows a little later. For the most responsive live view, record at 1080p or lower.");
        }
        let lv = Arc::new(LiveView::new(opts.fps));
        if lv.start(if opts.width >= 3840 { "hevc" } else { "h264" }) {
            Some(lv)
        } else {
            None
        }
    } else {
        None
    };

    let shared = Arc::new(Shared {
        tv_info,
        width: opts.width,
        height: opts.height,
        fps: opts.fps,
        want_audio: opts.audio,
        dir: dir.clone(),
        live_view: live_view.clone(),
        tasks: Mutex::new(Vec::new()),
        current: Mutex::new(None),
    });

    let listener = TcpListener::bind(("0.0.0.0", opts.port)).await.map_err(|e| {
        anyhow::anyhow!("could not listen on TCP port {} ({e}). Is another recording still running?", opts.port)
    })?;
    let sh = shared.clone();
    let server = tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let sh2 = sh.clone();
            let t = tokio::spawn(receiver::serve_connection(stream, peer, sh2));
            sh.tasks.lock().unwrap().push(t);
        }
    });
    logln!("Receiver listening on TCP {}. PIN will be {}.", opts.port, receiver::PIN);
    logln!(
        "Requesting mirror at {}x{}@{} (lower = less Wi-Fi, less buffering).",
        opts.width, opts.height, opts.fps
    );

    let stamp = capture::recording_stamp();
    logln!("Sending APValeria /command (NetworkPort={}) ...", opts.port);
    match airplay::send_mirror_command(&mut conn, opts.port).await {
        Ok(r) => logln!("TV responded to /command: {} {}", r.code, r.message),
        Err(e) => logln!("TV did not answer /command: {e}"),
    }
    logln!("\nWatch the Apple TV for a code prompt, enter {} when asked.", receiver::PIN);
    logln!("Recording... press Ctrl+C (or Stop) to finish. Max {}s.\n", opts.max_seconds);

    let started = Instant::now();
    let mut served_shots = 0u32;
    while started.elapsed() < Duration::from_secs(opts.max_seconds) {
        if controls.stop.load(Ordering::SeqCst) {
            logln!("[rec] stop requested.");
            break;
        }
        let wanted = controls.shot_requests.load(Ordering::SeqCst);
        while served_shots < wanted {
            served_shots += 1;
            let snap = current_snapshot(&shared);
            let path = match snap {
                Some((data, codec)) => tokio::task::spawn_blocking(move || capture::take_screenshot(&data, codec))
                    .await
                    .ok()
                    .flatten(),
                None => {
                    logln!("[shot] no live decoder yet — start a recording first.");
                    None
                }
            };
            controls.shots.lock().unwrap().push(path);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // ---- shut down: close files before the authoritative re-decode -------
    let inst = shared.current.lock().unwrap().clone();
    if let Some(inst) = inst {
        let mut s = inst.lock().unwrap();
        s.stopping = true;
        if let Some(mut d) = s.live_dec.take() {
            let n = d.frames_ok;
            d.close();
            logln!("[decode] live preview: {n} frames decrypted during the session.");
        }
        if let Some(mut f) = s.video_file.take() {
            use std::io::Write;
            let _ = f.flush();
        }
        if let Some(mut f) = s.audio_file.take() {
            use std::io::Write;
            let _ = f.flush();
            logln!("[audio] captured {} raw audio bytes -> audio_stream.bin", s.audio_bytes);
        }
        if let Some(mut f) = s.mdc_file.take() {
            use std::io::Write;
            let _ = f.flush();
            logln!("[audio] MediaDataControl: {} bytes -> audio_mdc.bin", s.mdc_bytes);
        }
        if s.audio_seed.is_some() {
            logln!(
                "[AUDIO] result: MediaDataControl {}B, RTP audio {}B ({}; {}).",
                s.mdc_bytes,
                s.audio_bytes,
                if s.mdc_bytes > 0 { "TV CONNECTED to MDC" } else { "TV did NOT connect to MDC" },
                if s.audio_bytes > 0 { "AUDIO RECEIVED" } else { "no RTP audio" }
            );
        }
    }
    // Closing every connection makes the TV tear down its reverse-mirror
    // session instead of leaving it half-open (which breaks the next run).
    server.abort();
    for t in shared.tasks.lock().unwrap().drain(..) {
        t.abort();
    }
    conn.shutdown().await;
    // Give the OS a moment to free the port before the next recording binds it.
    tokio::time::sleep(Duration::from_millis(600)).await;
    if let Some(lv) = &live_view {
        lv.stop();
    }

    let result = tokio::task::spawn_blocking(move || finalize(&stamp)).await?;
    logln!("\nDone.");
    Ok(result)
}

fn current_snapshot(shared: &Shared) -> Option<(Vec<u8>, &'static str)> {
    let inst = shared.current.lock().unwrap().clone()?;
    let s = inst.lock().unwrap();
    let d = s.live_dec.as_ref()?;
    Some((d.snapshot_annexb(), d.codec))
}

/// Decrypt the full raw capture (authoritative pass), mux, save to captures/.
fn finalize(stamp: &str) -> Option<PathBuf> {
    finalize_decode();
    match capture::save_to_captures(stamp) {
        Some(saved) => {
            logln!("\nSaved this recording to: {}", saved.display());
            // The raw capture is only useful for decoding THIS session.
            let _ = std::fs::remove_file(app_file("mirror_stream.bin"));
            Some(saved)
        }
        None => {
            logln!("\nNo video was saved -- keeping the raw capture + keys so you can retry with: polyverso-cli decode");
            None
        }
    }
}

fn finalize_decode() {
    let (sec, cap) = (app_file("atv_secrets.json"), app_file("mirror_stream.bin"));
    if !sec.exists() || !cap.exists() {
        return;
    }
    let (s, buf) = match (read_secrets(&sec), std::fs::read(&cap)) {
        (Ok(s), Ok(b)) => (s, b),
        (Err(e), _) => {
            logln!("[decode] skipped: {e}");
            return;
        }
        (_, Err(e)) => {
            logln!("[decode] skipped: {e}");
            return;
        }
    };
    if buf.len() < 4000 {
        logln!("[decode] little/no video captured; nothing to decrypt.");
        return;
    }
    let Some(scid) = s.video_scid else {
        logln!("[decode] no video streamConnectionID captured; cannot key.");
        return;
    };
    logln!("\n[decode] decrypting mirror_stream.bin with the verified key ...");
    let (out, st, key) = md::decode_stream(&buf, &s.shared_key, scid);
    if st.video_ok == 0 {
        logln!("[decode] 0 frames authenticated -- unexpected; keeping raw capture.");
        return;
    }
    let es = app_file("out.h264");
    if let Err(e) = std::fs::write(&es, &out) {
        logln!("[decode] could not write out.h264: {e}");
        return;
    }
    logln!("[decode] *** DECRYPTED ***  key={}", hex::encode(key));
    logln!(
        "[decode] frames ok={} bad={} skipped={} config={} codec={} fps={}",
        st.video_ok,
        st.video_bad,
        st.skipped,
        st.config,
        st.codec.to_uppercase(),
        crate::util::fps_arg(st.fps)
    );
    logln!("[decode] wrote out.h264 ({} bytes)", out.len());
    match capture::mux_mp4(&es, st.fps, st.codec) {
        Some(mp4) => {
            let audio = app_file("audio_stream.bin");
            if audio.exists() {
                capture::add_audio_track(&mp4, &audio, &s, "[audio]");
            }
            logln!("[decode] muxed -> {}", mp4.display());
        }
        None => logln!("[decode] play it:  drag out.h264 into VLC  (install ffmpeg to auto-make an .mp4)"),
    }
}
