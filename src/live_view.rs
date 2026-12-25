//! Optional "watch the TV on the PC" window, built for the lowest delay.
//!
//! Decoded frames are not handed to a media player (ffplay schedules frames
//! against a playback clock, and the Apple TV's mirror has an irregular frame
//! rate, which kept the picture seconds behind). Instead:
//!
//! ```text
//! H.264: queue -> OpenH264, in this process                 -> newest-frame slot -> window
//! HEVC:  queue -> ffmpeg (decode + scale, raw BGR0 out)     -> newest-frame slot -> window
//! ```
//!
//! H.264 (what the TV sends up to 1080p) is decoded in-process: one frame in,
//! one picture out, straight away. That matters because the ffmpeg command-line
//! tool holds the newest picture back until the NEXT frame arrives — and the TV
//! goes quiet whenever the screen is still, so the live view would keep showing
//! an old picture. HEVC (4K) still goes through ffmpeg. The window simply shows
//! the newest picture the moment it is decoded: no clock, no display queue. The
//! recording is never slowed down: the feeding queue drops the oldest frames if
//! the decoder can't keep up.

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

/// Access-unit delimiters appended after each frame on the ffmpeg route.
const AUD_H264: &[u8] = &[0, 0, 0, 1, 0x09, 0xF0];
const AUD_HEVC: &[u8] = &[0, 0, 0, 1, 0x46, 0x01, 0x50];

/// The newest decoded picture, shared by the ffmpeg reader and the window.
struct Frame {
    seq: u64,
    w: usize,
    h: usize,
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
                frame: Mutex::new(Frame { seq: 0, w: W, h: H, pixels: vec![0; W * H] }),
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
        if codec == "h264" {
            let dec = Arc::new(Decoder {
                queue: Mutex::new(VecDeque::new()),
                ready: Condvar::new(),
                cap: (self.fps as usize * 2).max(30),
                stop: AtomicBool::new(false),
                child: Mutex::new(None),
                codec,
            });
            let (d, sh) = (dec.clone(), self.shared.clone());
            thread::spawn(move || decode_h264(d, sh));
            *self.decoder.lock().unwrap() = Some(dec);
            logln!("[live] decoding the live view in-process (H264).");
            self.open_window();
            return true;
        }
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
        self.open_window();
        true
    }

    fn open_window(&self) {
        if !self.window_started.swap(true, Ordering::SeqCst) {
            let sh = self.shared.clone();
            let spawned = thread::Builder::new().name("live-window".into()).spawn(move || window_loop(sh));
            if let Err(e) = spawned {
                logln!("[live] couldn't start the live-view window: {e}");
            }
        }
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
        let mut unit = blob.to_vec();
        if d.child.lock().unwrap().is_some() {
            // ffmpeg route only: end the frame with an access-unit delimiter so
            // ffmpeg's parser hands it to the decoder at once instead of waiting
            // for the next frame to begin. (OpenH264 must NOT get these: it
            // stops returning pictures.)
            unit.extend_from_slice(if d.codec == "hevc" { AUD_HEVC } else { AUD_H264 });
        }
        let mut q = d.queue.lock().unwrap();
        if q.len() >= d.cap {
            q.pop_front();
            self.0.shared.dropped.fetch_add(1, Ordering::Relaxed);
        }
        q.push_back(unit);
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
    let mut pixels = vec![0u32; W * H];
    let mut tracer = Tracer::new();
    while reader.read_exact(&mut bytes).is_ok() {
        for (px, c) in pixels.iter_mut().zip(bytes.chunks_exact(4)) {
            *px = u32::from_le_bytes([c[0], c[1], c[2], 0]);
        }
        publish(&sh, W, H, &mut pixels, &mut tracer);
    }
}

/// Notes the first picture in the log, and (test hook) with
/// POLYVERSO_LIVE_TRACE set, writes when each picture became ready.
struct Tracer {
    first: bool,
    file: Option<std::fs::File>,
}

impl Tracer {
    fn new() -> Self {
        let file = std::env::var_os("POLYVERSO_LIVE_TRACE").and_then(|p| {
            std::fs::OpenOptions::new().create(true).append(true).open(p).ok()
        });
        Tracer { first: true, file }
    }
    fn tick(&mut self) {
        if self.first {
            logln!("[live] first live picture decoded.");
            self.first = false;
        }
        if let Some(t) = self.file.as_mut() {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
            let _ = writeln!(t, "{:.6}", now.as_secs_f64());
        }
    }
}

/// Hand a finished picture to the window (swaps buffers; no copy).
fn publish(sh: &Shared, w: usize, h: usize, pixels: &mut Vec<u32>, tracer: &mut Tracer) {
    tracer.tick();
    let mut f = sh.frame.lock().unwrap();
    std::mem::swap(&mut f.pixels, pixels);
    f.w = w;
    f.h = h;
    f.seq += 1;
    drop(f);
    sh.new_frame.notify_all();
    if pixels.len() != w * h {
        pixels.resize(w * h, 0);
    }
}

/// In-process H.264 decoding with OpenH264: each frame comes back at once.
fn decode_h264(d: Arc<Decoder>, sh: Arc<Shared>) {
    use openh264::formats::YUVSource;
    let mut dec = match openh264::decoder::Decoder::new() {
        Ok(x) => x,
        Err(e) => {
            logln!("[live] couldn't start the H.264 decoder: {e}");
            return;
        }
    };
    let mut pixels: Vec<u32> = Vec::new();
    let mut tracer = Tracer::new();
    let mut errors = 0u64;
    let mut color = ColorInfo { matrix: 2, full_range: false };
    loop {
        if d.stop.load(Ordering::SeqCst) || sh.closed.load(Ordering::SeqCst) {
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
        if let Some(c) = find_sps(&blob).and_then(sps_color) {
            if c != color {
                logln!("[live] stream colours: matrix {} ({}), {} range", c.matrix,
                    match c.matrix { 1 => "BT.709", 5 | 6 => "BT.601", _ => "unspecified" },
                    if c.full_range { "full" } else { "limited" });
                color = c;
            }
        }
        match dec.decode(&blob) {
            Ok(Some(yuv)) => {
                let (w, h) = yuv.dimensions();
                let (ys, us, vs) = yuv.strides();
                pixels.resize(w * h, 0);
                yuv420_to_rgb(yuv.y(), yuv.u(), yuv.v(), ys, us, vs, w, h, color, &mut pixels);
                publish(&sh, w, h, &mut pixels, &mut tracer);
            }
            Ok(None) => {}
            Err(e) => {
                errors += 1;
                if errors <= 3 {
                    logln!("[live] H.264 decode error (picture skipped until the next good frame): {e}");
                }
            }
        }
    }
}

/// How the stream says its YUV maps to RGB (from the SPS's VUI).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ColorInfo {
    /// H.264 matrix_coefficients: 1 = BT.709, 5/6 = BT.601, 2 = unspecified.
    pub matrix: u8,
    pub full_range: bool,
}

/// Read colour signalling from an H.264 SPS NAL (header byte included).
/// None if the SPS is malformed. Absent VUI fields read as "unspecified".
pub fn sps_color(nal: &[u8]) -> Option<ColorInfo> {
    // Remove emulation-prevention bytes (00 00 03 -> 00 00).
    let mut rbsp = Vec::with_capacity(nal.len());
    let mut zeros = 0;
    for &b in nal.get(1..)? {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        rbsp.push(b);
    }
    struct Bits<'a> {
        d: &'a [u8],
        pos: usize,
    }
    impl Bits<'_> {
        fn bit(&mut self) -> Option<u32> {
            let byte = *self.d.get(self.pos / 8)?;
            let v = (byte >> (7 - self.pos % 8)) & 1;
            self.pos += 1;
            Some(v as u32)
        }
        fn bits(&mut self, n: u32) -> Option<u32> {
            let mut v = 0;
            for _ in 0..n {
                v = (v << 1) | self.bit()?;
            }
            Some(v)
        }
        fn ue(&mut self) -> Option<u32> {
            let mut zeros = 0;
            while self.bit()? == 0 {
                zeros += 1;
                if zeros > 31 {
                    return None;
                }
            }
            Some((1u32 << zeros) - 1 + self.bits(zeros)?)
        }
        fn se(&mut self) -> Option<i32> {
            let k = self.ue()?;
            Some(if k % 2 == 1 { k.div_ceil(2) as i32 } else { -((k / 2) as i32) })
        }
    }
    let mut b = Bits { d: &rbsp, pos: 0 };
    let profile = b.bits(8)?;
    b.bits(16)?; // constraint flags + level
    b.ue()?; // sps id
    if matches!(profile, 100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135) {
        let chroma = b.ue()?;
        if chroma == 3 {
            b.bit()?;
        }
        b.ue()?;
        b.ue()?; // bit depths
        b.bit()?; // qpprime
        if b.bit()? == 1 {
            for i in 0..(if chroma == 3 { 12 } else { 8 }) {
                if b.bit()? == 1 {
                    let size = if i < 6 { 16 } else { 64 };
                    let (mut last, mut next) = (8i32, 8i32);
                    for _ in 0..size {
                        if next != 0 {
                            next = (last + b.se()? + 256) % 256;
                        }
                        if next != 0 {
                            last = next;
                        }
                    }
                }
            }
        }
    }
    b.ue()?; // log2_max_frame_num
    match b.ue()? {
        0 => {
            b.ue()?;
        }
        1 => {
            b.bit()?;
            b.se()?;
            b.se()?;
            for _ in 0..b.ue()? {
                b.se()?;
            }
        }
        _ => {}
    }
    b.ue()?; // max refs
    b.bit()?; // gaps allowed
    b.ue()?;
    b.ue()?; // size in macroblocks
    if b.bit()? == 0 {
        b.bit()?; // mb_adaptive_frame_field
    }
    b.bit()?; // direct_8x8
    if b.bit()? == 1 {
        for _ in 0..4 {
            b.ue()?; // cropping
        }
    }
    let unspecified = ColorInfo { matrix: 2, full_range: false };
    if b.bit()? == 0 {
        return Some(unspecified); // no VUI
    }
    if b.bit()? == 1 && b.bits(8)? == 255 {
        b.bits(32)?; // extended sample aspect ratio
    }
    if b.bit()? == 1 {
        b.bit()?; // overscan
    }
    if b.bit()? == 0 {
        return Some(unspecified); // no video signal type
    }
    b.bits(3)?; // video_format
    let full_range = b.bit()? == 1;
    let matrix = if b.bit()? == 1 {
        b.bits(8)?;
        b.bits(8)?; // primaries, transfer
        b.bits(8)? as u8
    } else {
        2
    };
    Some(ColorInfo { matrix, full_range })
}

/// Find the SPS in an Annex-B blob, if there is one.
fn find_sps(blob: &[u8]) -> Option<&[u8]> {
    let mut i = 0;
    let mut start = None;
    while i + 3 <= blob.len() {
        if blob[i..i + 3] == [0, 0, 1] {
            if let Some(s) = start {
                return Some(&blob[s..i]);
            }
            if blob.get(i + 3).map(|b| b & 0x1F) == Some(7) {
                start = Some(i + 3);
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    start.map(|s| &blob[s..])
}

/// YUV 4:2:0 to 0RGB, using the matrix and range the stream signals
/// (unspecified: BT.709 for HD, BT.601 below 720 lines, like most players).
#[allow(clippy::too_many_arguments)]
pub fn yuv420_to_rgb(y: &[u8], u: &[u8], v: &[u8], ys: usize, us: usize, vs: usize, w: usize, h: usize, color: ColorInfo, out: &mut [u32]) {
    let bt709 = match color.matrix {
        1 => true,
        5 | 6 => false,
        _ => h >= 720,
    };
    let (kr, kb) = if bt709 { (0.2126f64, 0.0722f64) } else { (0.299f64, 0.114f64) };
    let kg = 1.0 - kr - kb;
    // Limited range: luma 16..235, chroma 16..240. Full range: 0..255.
    let (ky, kc, yoff) = if color.full_range { (1.0, 1.0, 0) } else { (255.0 / 219.0, 255.0 / 224.0, 16) };
    let fx = |x: f64| (x * 65536.0).round() as i32;
    let cy = fx(ky);
    let cr_r = fx(2.0 * (1.0 - kr) * kc);
    let cb_g = fx(2.0 * kb * (1.0 - kb) / kg * kc);
    let cr_g = fx(2.0 * kr * (1.0 - kr) / kg * kc);
    let cb_b = fx(2.0 * (1.0 - kb) * kc);
    let clamp = |x: i32| (x >> 16).clamp(0, 255) as u32;
    for row in 0..h {
        let yrow = &y[row * ys..row * ys + w];
        let urow = &u[(row / 2) * us..];
        let vrow = &v[(row / 2) * vs..];
        let orow = &mut out[row * w..row * w + w];
        for col in 0..w {
            let l = cy * (yrow[col] as i32 - yoff) + 32768;
            let du = urow[col / 2] as i32 - 128;
            let dv = vrow[col / 2] as i32 - 128;
            let r = clamp(l + cr_r * dv);
            let g = clamp(l - cb_g * du - cr_g * dv);
            let b = clamp(l + cb_b * du);
            orow[col] = (r << 16) | (g << 8) | b;
        }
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
    let (mut bw, mut bh) = (W, H);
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
                buf.clear();
                buf.extend_from_slice(&f.pixels);
                (bw, bh) = (f.w, f.h);
                true
            } else {
                false
            }
        };
        if fresh {
            let _ = window.update_with_buffer(&buf, bw, bh);
        } else {
            window.update(); // keep the window responsive
        }
    }
    if !sh.closed.swap(true, Ordering::SeqCst) {
        logln!("[live] live-view window closed (recording continues).");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn px(y: u8, u: u8, v: u8, color: ColorInfo) -> (u32, u32, u32) {
        let mut out = [0u32; 4];
        yuv420_to_rgb(&[y; 4], &[u], &[v], 2, 1, 1, 2, 2, color, &mut out);
        ((out[0] >> 16) & 255, (out[0] >> 8) & 255, out[0] & 255)
    }

    #[test]
    fn limited_range_white_black_and_709_red() {
        let c = ColorInfo { matrix: 1, full_range: false };
        assert_eq!(px(235, 128, 128, c), (255, 255, 255));
        assert_eq!(px(16, 128, 128, c), (0, 0, 0));
        // BT.709 limited-range pure red is Y=63 U=102 V=240.
        let (r, g, b) = px(63, 102, 240, c);
        assert!(r >= 253 && g <= 2 && b <= 2, "{r} {g} {b}");
        // BT.601 pure red is Y=81 U=90 V=240.
        let (r, g, b) = px(81, 90, 240, ColorInfo { matrix: 6, full_range: false });
        assert!(r >= 253 && g <= 2 && b <= 2, "{r} {g} {b}");
    }

    /// SPS samples encoded by x264 with each colour tag.
    #[test]
    fn reads_colour_tags_from_sps() {
        let sps = |h: &str| sps_color(&hex::decode(h).unwrap());
        assert_eq!(sps("6764001facd9405005bb016a02020280000003008000001e078c18cb"), Some(ColorInfo { matrix: 1, full_range: false }));
        assert_eq!(sps("6764001facd9405005bb016a0c0c0c80000003008000001e078c18cb"), Some(ColorInfo { matrix: 6, full_range: false }));
        assert_eq!(sps("6764001facd9405005bb016e02020280000003008000001e078c18cb"), Some(ColorInfo { matrix: 1, full_range: true }));
        assert_eq!(sps("6764001facd9405005bb0110000003001000000303c0f1831960"), Some(ColorInfo { matrix: 2, full_range: false }));
        let blob = [&[0u8, 0, 0, 1][..], &hex::decode("6764001facd9405005bb016a0c0c0c80000003008000001e078c18cb").unwrap(), &[0, 0, 0, 1, 0x68, 0xEE]].concat();
        assert_eq!(find_sps(&blob).and_then(sps_color).map(|c| c.matrix), Some(6));
    }
}
