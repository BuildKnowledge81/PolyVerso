//! Optional "watch the TV on the PC" window: decoded frames are teed into an
//! ffplay window. It must never slow the recording down, so frames go through
//! a small queue on their own thread; when ffplay falls behind, the OLDEST
//! queued frame is dropped (for the preview only — the recording is complete).

use std::collections::VecDeque;
use std::io::Write;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use crate::logln;
use crate::mirror_decode::Preview;
use crate::util::{hidden_command, which_tool};

struct Inner {
    queue: Mutex<VecDeque<Vec<u8>>>,
    ready: Condvar,
    cap: usize,
    stop: AtomicBool,
    enabled: AtomicBool,
    dropped: AtomicU64,
}

pub struct LiveView {
    inner: Arc<Inner>,
    fps: u32,
    codec: &'static str,
    child: Mutex<Option<Child>>,
}

fn ffplay_args(fps: u32, codec: &str) -> Vec<String> {
    [
        "-hide_banner", "-loglevel", "quiet",
        "-f", if codec == "hevc" { "hevc" } else { "h264" },
        // Real frame rate: a raw pipe carries no timestamps.
        "-framerate", &fps.to_string(),
        "-fflags", "nobuffer+discardcorrupt",
        "-flags", "low_delay",
        "-avioflags", "direct",
        // Sync to the wall clock and drop late frames so lag never builds up.
        "-framedrop", "-sync", "ext",
        "-probesize", "32", "-analyzeduration", "0", "-an",
        "-window_title", "PolyVerso - Live view (recording continues)",
        "-i", "-",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

impl LiveView {
    pub fn new(fps: u32, codec: &'static str) -> Self {
        let fps = if fps == 0 { 30 } else { fps };
        LiveView {
            inner: Arc::new(Inner {
                queue: Mutex::new(VecDeque::new()),
                ready: Condvar::new(),
                cap: (fps as usize / 2).max(10),
                stop: AtomicBool::new(false),
                enabled: AtomicBool::new(false),
                dropped: AtomicU64::new(0),
            }),
            fps,
            codec,
            child: Mutex::new(None),
        }
    }

    pub fn start(&self) -> bool {
        let Some(ff) = which_tool("ffplay") else {
            logln!("[live] ffplay not found (it ships with ffmpeg). Recording only, no live window. Install ffmpeg to enable live view.");
            return false;
        };
        let mut cmd = Command::new(ff);
        cmd.args(ffplay_args(self.fps, self.codec))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = match hidden_command(&mut cmd).spawn() {
            Ok(c) => c,
            Err(e) => {
                logln!("[live] couldn't start ffplay: {e}. Recording only.");
                return false;
            }
        };
        let stdin = child.stdin.take();
        *self.child.lock().unwrap() = Some(child);
        self.inner.enabled.store(true, Ordering::SeqCst);
        let inner = self.inner.clone();
        thread::spawn(move || pump(inner, stdin));
        logln!("[live] live-view window opened. Watch the TV here; recording still saves. Close the window (or Stop) to end.");
        true
    }

    /// A handle the decoder can feed.
    pub fn feeder(&self) -> Box<dyn Preview> {
        Box::new(Feeder(self.inner.clone()))
    }

    pub fn stop(&self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        self.inner.ready.notify_all();
        if let Some(mut c) = self.child.lock().unwrap().take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let d = self.inner.dropped.load(Ordering::SeqCst);
        if d > 0 {
            logln!("[live] preview dropped {d} frame(s) to stay real-time (recording was unaffected).");
        }
    }
}

struct Feeder(Arc<Inner>);

impl Preview for Feeder {
    fn feed(&mut self, blob: &[u8]) {
        let inner = &self.0;
        if !inner.enabled.load(Ordering::Relaxed) || inner.stop.load(Ordering::Relaxed) || blob.is_empty() {
            return;
        }
        let mut q = inner.queue.lock().unwrap();
        if q.len() >= inner.cap {
            q.pop_front(); // discard the stalest frame, keep the live edge
            inner.dropped.fetch_add(1, Ordering::Relaxed);
        }
        q.push_back(blob.to_vec());
        inner.ready.notify_one();
    }
}

fn pump(inner: Arc<Inner>, stdin: Option<ChildStdin>) {
    let Some(mut pipe) = stdin else { return };
    loop {
        if inner.stop.load(Ordering::SeqCst) {
            break;
        }
        let blob = {
            let mut q = inner.queue.lock().unwrap();
            if q.is_empty() {
                q = inner.ready.wait_timeout(q, Duration::from_millis(500)).unwrap().0;
            }
            q.pop_front()
        };
        let Some(blob) = blob else { continue };
        if pipe.write_all(&blob).and_then(|_| pipe.flush()).is_err() {
            break; // window closed / pipe broke
        }
    }
    inner.enabled.store(false, Ordering::SeqCst);
}
