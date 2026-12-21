//! Optional "watch the TV on the PC" window: decoded frames are teed into an
//! ffplay window. It must never slow the recording down, so frames go through
//! a small queue on their own thread; when ffplay falls behind, the OLDEST
//! queued frame is dropped (for the preview only — the recording is complete).
//!
//! The window is started with a best guess of the codec (HEVC at 4K, H.264
//! otherwise) and restarted automatically if the stream turns out to be the
//! other one.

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

/// One running ffplay window and its feeding queue.
struct Player {
    queue: Mutex<VecDeque<Vec<u8>>>,
    ready: Condvar,
    cap: usize,
    stop: AtomicBool,
    enabled: AtomicBool,
    child: Mutex<Option<Child>>,
    codec: &'static str,
}

pub struct LiveView {
    fps: u32,
    player: Mutex<Option<Arc<Player>>>,
    stopped: AtomicBool,
    dropped: Arc<AtomicU64>,
}

fn ffplay_args(fps: u32, codec: &str) -> Vec<String> {
    [
        "-hide_banner", "-loglevel", "quiet",
        "-f", if codec == "hevc" { "hevc" } else { "h264" },
        // Real frame rate: a raw pipe carries no timestamps.
        "-framerate", &fps.to_string(),
        // NOT "nobuffer": measured, it makes ffplay sit 0.5-2 s behind the
        // live edge. With just a tiny probe the first frame shows within ~1 frame.
        "-fflags", "discardcorrupt",
        "-flags", "low_delay",
        // NOT "-avioflags direct": ffplay peeks at the first bytes of the
        // stream and must be able to rewind them; unbuffered reads on a pipe
        // lose them (the SPS), so ffplay couldn't decode until the TV resent
        // its parameter sets — and then played the backlog seconds behind.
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
    pub fn new(fps: u32) -> Self {
        LiveView {
            fps: if fps == 0 { 30 } else { fps },
            player: Mutex::new(None),
            stopped: AtomicBool::new(false),
            dropped: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Open the window for `codec` (replacing any window already open).
    pub fn start(&self, codec: &'static str) -> bool {
        self.close_player();
        let Some(ff) = which_tool("ffplay") else {
            logln!("[live] ffplay not found (it ships with ffmpeg). Recording only, no live window. Install ffmpeg to enable live view.");
            return false;
        };
        let mut cmd = Command::new(ff);
        cmd.args(ffplay_args(self.fps, codec))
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
        let player = Arc::new(Player {
            queue: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
            cap: (self.fps as usize / 2).max(10),
            stop: AtomicBool::new(false),
            enabled: AtomicBool::new(true),
            child: Mutex::new(Some(child)),
            codec,
        });
        let p = player.clone();
        thread::spawn(move || pump(p, stdin));
        *self.player.lock().unwrap() = Some(player);
        logln!("[live] live-view window opened. Watch the TV here; recording still saves. Close the window (or Stop) to end.");
        true
    }

    /// A handle the decoder can feed.
    pub fn feeder(self: &Arc<Self>) -> Box<dyn Preview> {
        Box::new(Feeder(self.clone()))
    }

    fn close_player(&self) {
        if let Some(p) = self.player.lock().unwrap().take() {
            p.stop.store(true, Ordering::SeqCst);
            p.ready.notify_all();
            if let Some(mut c) = p.child.lock().unwrap().take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.close_player();
        let d = self.dropped.load(Ordering::SeqCst);
        if d > 0 {
            logln!("[live] preview dropped {d} frame(s) to stay real-time (recording was unaffected).");
        }
    }
}

struct Feeder(Arc<LiveView>);

impl Preview for Feeder {
    fn set_codec(&mut self, codec: &'static str) {
        let lv = &self.0;
        if lv.stopped.load(Ordering::SeqCst) {
            return;
        }
        let current = lv.player.lock().unwrap().as_ref().map(|p| p.codec);
        if current.is_some() && current != Some(codec) {
            logln!("[live] the TV is sending {}; reopening the live view for it.", codec.to_uppercase());
            lv.start(codec);
        }
    }

    fn feed(&mut self, blob: &[u8]) {
        let Some(p) = self.0.player.lock().unwrap().clone() else { return };
        if !p.enabled.load(Ordering::Relaxed) || p.stop.load(Ordering::Relaxed) || blob.is_empty() {
            return;
        }
        let mut q = p.queue.lock().unwrap();
        if q.len() >= p.cap {
            q.pop_front(); // discard the stalest frame, keep the live edge
            self.0.dropped.fetch_add(1, Ordering::Relaxed);
        }
        q.push_back(blob.to_vec());
        p.ready.notify_one();
    }
}

fn pump(p: Arc<Player>, stdin: Option<ChildStdin>) {
    let Some(mut pipe) = stdin else { return };
    loop {
        if p.stop.load(Ordering::SeqCst) {
            break;
        }
        let blob = {
            let mut q = p.queue.lock().unwrap();
            if q.is_empty() {
                q = p.ready.wait_timeout(q, Duration::from_millis(500)).unwrap().0;
            }
            q.pop_front()
        };
        let Some(blob) = blob else { continue };
        if pipe.write_all(&blob).and_then(|_| pipe.flush()).is_err() {
            break; // window closed / pipe broke
        }
    }
    p.enabled.store(false, Ordering::SeqCst);
}
