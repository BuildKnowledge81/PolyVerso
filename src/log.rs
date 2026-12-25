//! Session log: every line is timestamped (`HH:MM:SS.mmm`) and copied to the
//! console, to the transcript file (`atv_capture.txt`) and, in the window app,
//! to the Activity panel.

use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

type Sink = Box<dyn Fn(&str) + Send + Sync>;

static FILE: Mutex<Option<File>> = Mutex::new(None);
static SINK: Mutex<Option<Sink>> = Mutex::new(None);
static CONSOLE: Mutex<bool> = Mutex::new(true);

/// Start (or restart) the transcript file.
pub fn start_transcript(path: &Path) {
    if let Ok(f) = File::create(path) {
        *FILE.lock().unwrap() = Some(f);
    }
}

pub fn set_sink(sink: Option<Sink>) {
    *SINK.lock().unwrap() = sink;
}

pub fn set_console(on: bool) {
    *CONSOLE.lock().unwrap() = on;
}

/// Log a message; each non-empty line gets its own timestamp.
pub fn line(msg: &str) {
    let now = chrono::Local::now();
    let stamp = now.format("%H:%M:%S%.3f ").to_string();
    let mut text = String::new();
    for l in msg.split('\n') {
        if l.trim().is_empty() {
            text.push('\n');
        } else {
            text.push_str(&stamp);
            text.push_str(l);
            text.push('\n');
        }
    }
    if *CONSOLE.lock().unwrap() {
        print!("{text}");
        let _ = std::io::stdout().flush();
    }
    if let Some(f) = FILE.lock().unwrap().as_mut() {
        let _ = f.write_all(text.as_bytes());
        let _ = f.flush();
    }
    if let Some(s) = SINK.lock().unwrap().as_ref() {
        s(&text);
    }
}

/// Log any panic (in any thread) to the transcript, so a failure in a
/// background thread — invisible in the window app — still shows up.
pub fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current().name().unwrap_or("unnamed").to_string();
        line(&format!("[error] internal error in thread '{thread}': {info}"));
        default(info);
    }));
}

#[macro_export]
macro_rules! logln {
    ($($arg:tt)*) => { $crate::log::line(&format!($($arg)*)) };
}
