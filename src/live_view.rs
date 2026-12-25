//! Optional "watch the TV on the PC" window, built for the lowest delay.
//!
//! Decoded frames are not handed to a media player (ffplay schedules frames
//! against a playback clock, and the Apple TV's mirror has an irregular frame
//! rate, which kept the picture seconds behind). Instead:
//!
//! ```text
//! decoder (Annex-B) -> queue -> ffmpeg (decode + scale, raw BGR0 out) -> newest-frame slot -> window
//! ```
//!
//! ffmpeg runs with no probing delay and frame threading off, every frame is
//! followed by an access-unit delimiter so the parser never waits for the next
//! frame to start, and the window simply shows the newest picture the moment
//! it is decoded — no clock, no display queue. The recording is never slowed
//! down: the feeding queue drops the oldest frames if ffmpeg can't keep up.

use std::collections::VecDeque;
use std::io::{BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use crate::logln;
use crate::mirror_decode::Preview;
use crate::util::{hidden_command, which_tool};

/// Size of the preview picture (the window scales it, keeping the aspect).
const W: usize = 1280;
const H: usize = 720;
const TITLE: &str = "PolyVerso - Live view (recording continues)";

/// Access-unit delimiters appended after each frame (see module docs).
pub const AUD_H264: &[u8] = &[0, 0, 0, 1, 0x09, 0xF0];
pub const AUD_HEVC: &[u8] = &[0, 0, 0, 1, 0x46, 0x01, 0x50];

/// The newest decoded picture, shared by the ffmpeg reader and the window.
struct Frame {
    seq: u64,
    pixels: Vec<u32>,
}

struct Shared {
    frame: Mutex<Frame>,
    new_frame: Condvar,
    /// Set when the user closes the window or the session stops.
    closed: AtomicBool,
    dropped: AtomicU64,
}

/// One ffmpeg decoder process and its feeding queue.
struct Decoder {
    queue: Mutex<VecDeque<Vec<u8>>>,
    ready: Condvar,
    cap: usize,
    stop: AtomicBool,
    child: Mutex<Option<Child>>,
    codec: &'static str,
}

pub struct LiveView {
    fps: u32,
    shared: Arc<Shared>,
    decoder: Mutex<Option<Arc<Decoder>>>,
    window_started: AtomicBool,
}

fn ffmpeg_args(codec: &str) -> Vec<String> {
    let vf = format!("scale={W}:{H}:force_original_aspect_ratio=decrease,pad={W}:{H}:(ow-iw)/2:(oh-ih)/2");
    [
        "-hide_banner", "-loglevel", "error",
        // No probing delay, no frame-threading delay, skip broken frames.
        "-flags", "low_delay", "-probesize", "32", "-analyzeduration", "0",
        "-fflags", "discardcorrupt",
        "-f", if codec == "hevc" { "hevc" } else { "h264" }, "-i", "-",
        "-vf", &vf, "-pix_fmt", "bgr0",
        // One output picture per decoded frame, as soon as it is decoded.
        "-fps_mode", "passthrough", "-f", "rawvideo", "-",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

impl LiveView {
    pub fn new(fps: u32) -> Self {
        LiveView {
            fps: if fps == 0 { 30 } else { fps },
            shared: Arc::new(Shared {
                frame: Mutex::new(Frame { seq: 0, pixels: vec![0; W * H] }),
                new_frame: Condvar::new(),
                closed: AtomicBool::new(false),
                dropped: AtomicU64::new(0),
            }),
            decoder: Mutex::new(None),
            window_started: AtomicBool::new(false),
        }
    }

    /// Start decoding for `codec` (replacing any decoder already running) and
    /// open the window the first time.
    pub fn start(&self, codec: &'static str) -> bool {
        self.close_decoder();
        let Some(ff) = which_tool("ffmpeg") else {
            logln!("[live] ffmpeg not found. Recording only, no live window. Install ffmpeg to enable live view.");
            return false;
        };
        let mut cmd = Command::new(ff);
        cmd.args(ffmpeg_args(codec))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match hidden_command(&mut cmd).spawn() {
            Ok(c) => c,
            Err(e) => {
                logln!("[live] couldn't start ffmpeg: {e}. Recording only.");
                return false;
            }
        };
        let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        if let Some(err) = stderr {
            // ffmpeg's own error messages (e.g. an option this version lacks).
            thread::spawn(move || {
                use std::io::BufRead;
                for l in std::io::BufReader::new(err).lines().map_while(Result::ok) {
                    if !l.trim().is_empty() {
                        logln!("[live] ffmpeg: {l}");
                    }
                }
            });
        }
        logln!("[live] decoding the live view with ffmpeg ({}).", codec.to_uppercase());
        let dec = Arc::new(Decoder {
            queue: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
            // ~2 s of slack: dropping encoded frames corrupts the picture until
            // the next keyframe, so only do it if ffmpeg really can't keep up.
            cap: (self.fps as usize * 2).max(30),
            stop: AtomicBool::new(false),
            child: Mutex::new(Some(child)),
            codec,
        });
        let d = dec.clone();
        thread::spawn(move || pump(d, stdin));
        if let Some(out) = stdout {
            let sh = self.shared.clone();
            thread::spawn(move || read_frames(out, sh));
        }
        *self.decoder.lock().unwrap() = Some(dec);
        if !self.window_started.swap(true, Ordering::SeqCst) {
            let sh = self.shared.clone();
            let spawned = thread::Builder::new().name("live-window".into()).spawn(move || window_loop(sh));
            if let Err(e) = spawned {
                logln!("[live] couldn't start the live-view window: {e}");
            }
        }
        true
    }

    /// A handle the decoder can feed.
    pub fn feeder(self: &Arc<Self>) -> Box<dyn Preview> {
        Box::new(Feeder(self.clone()))
    }

    fn close_decoder(&self) {
        if let Some(d) = self.decoder.lock().unwrap().take() {
            d.stop.store(true, Ordering::SeqCst);
            d.ready.notify_all();
            if let Some(mut c) = d.child.lock().unwrap().take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    pub fn stop(&self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        self.shared.new_frame.notify_all();
        self.close_decoder();
        let d = self.shared.dropped.load(Ordering::SeqCst);
        if d > 0 {
            logln!("[live] preview dropped {d} frame(s) to stay real-time (recording was unaffected).");
        }
    }
}

struct Feeder(Arc<LiveView>);

impl Preview for Feeder {
    fn set_codec(&mut self, codec: &'static str) {
        let lv = &self.0;
        if lv.shared.closed.load(Ordering::SeqCst) {
            return;
        }
        let current = lv.decoder.lock().unwrap().as_ref().map(|d| d.codec);
        if current.is_some() && current != Some(codec) {
            logln!("[live] the TV is sending {}; restarting the live view for it.", codec.to_uppercase());
            lv.start(codec);
        }
    }

    fn feed(&mut self, blob: &[u8]) {
        if self.0.shared.closed.load(Ordering::Relaxed) || blob.is_empty() {
            return;
        }
        let Some(d) = self.0.decoder.lock().unwrap().clone() else { return };
        if d.stop.load(Ordering::Relaxed) {
            return;
        }
        let mut q = d.queue.lock().unwrap();
        if q.len() >= d.cap {
            q.pop_front();
            self.0.shared.dropped.fetch_add(1, Ordering::Relaxed);
        }
        q.push_back(blob.to_vec());
        d.ready.notify_one();
    }
}

/// Feed queued Annex-B units to ffmpeg's stdin.
fn pump(d: Arc<Decoder>, stdin: Option<ChildStdin>) {
    let Some(mut pipe) = stdin else { return };
    loop {
        if d.stop.load(Ordering::SeqCst) {
            break;
        }
        let blob = {
            let mut q = d.queue.lock().unwrap();
            if q.is_empty() {
                q = d.ready.wait_timeout(q, Duration::from_millis(500)).unwrap().0;
            }
            q.pop_front()
        };
        let Some(blob) = blob else { continue };
        if pipe.write_all(&blob).and_then(|_| pipe.flush()).is_err() {
            break;
        }
    }
}

/// Read raw BGR0 pictures from ffmpeg; keep only the newest.
fn read_frames(out: ChildStdout, sh: Arc<Shared>) {
    let mut reader = BufReader::with_capacity(W * H * 4, out);
    let mut bytes = vec![0u8; W * H * 4];
    // Test hook: with POLYVERSO_LIVE_TRACE set, log when each picture is ready.
    let mut trace = std::env::var_os("POLYVERSO_LIVE_TRACE").and_then(|p| std::fs::File::create(p).ok());
    let mut first = true;
    while reader.read_exact(&mut bytes).is_ok() {
        if first {
            logln!("[live] first live picture decoded.");
            first = false;
        }
        if let Some(t) = trace.as_mut() {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
            let _ = writeln!(t, "{:.6}", now.as_secs_f64());
        }
        let mut f = sh.frame.lock().unwrap();
        for (px, c) in f.pixels.iter_mut().zip(bytes.chunks_exact(4)) {
            *px = u32::from_le_bytes([c[0], c[1], c[2], 0]);
        }
        f.seq += 1;
        drop(f);
        sh.new_frame.notify_all();
    }
}

/// The window: shows the newest picture as soon as it exists.
fn window_loop(sh: Arc<Shared>) {
    if std::env::var_os("POLYVERSO_LIVE_HEADLESS").is_some() {
        return; // test hook: decode only, no window
    }
    let opts = minifb::WindowOptions {
        resize: true,
        scale_mode: minifb::ScaleMode::AspectRatioStretch,
        ..minifb::WindowOptions::default()
    };
    let mut window = match minifb::Window::new(TITLE, W, H, opts) {
        Ok(w) => w,
        Err(e) => {
            logln!("[live] couldn't open the live-view window: {e}. Recording continues.");
            return;
        }
    };
    window.set_target_fps(0); // never sleep in update: show frames immediately
    logln!("[live] live-view window opened ({W}x{H}). Watch the TV here; recording still saves. Close the window (or Stop) to end.");
    let mut shown = 0u64;
    let mut buf = vec![0u32; W * H];
    while window.is_open() && !sh.closed.load(Ordering::SeqCst) {
        let fresh = {
            let f = sh.frame.lock().unwrap();
            let f = if f.seq == shown {
                sh.new_frame.wait_timeout(f, Duration::from_millis(8)).unwrap().0
            } else {
                f
            };
            if f.seq != shown {
                shown = f.seq;
                buf.copy_from_slice(&f.pixels);
                true
            } else {
                false
            }
        };
        if fresh {
            let _ = window.update_with_buffer(&buf, W, H);
        } else {
            window.update(); // keep the window responsive
        }
    }
    if !sh.closed.swap(true, Ordering::SeqCst) {
        logln!("[live] live-view window closed (recording continues).");
    }
}
