//! The window: a tao window hosting a wry (WebView2) view of ui.html, plus
//! the `Api` the page calls through a tiny `window.pywebview.api` bridge.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::{json, Value};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::WindowBuilder;
use wry::WebViewBuilder;

use polyverso::airplay;
use polyverso::session::{self, Controls, SessionOptions};
use polyverso::util::open_with_default_app;

const UI_HTML: &str = include_str!("../assets/ui.html");

/// Replaces pywebview's bridge: `window.pywebview.api.<name>(...)` returns a
/// promise; the call goes to Rust over IPC and the answer comes back through
/// `window.__pvResolve(id, result)`.
const BRIDGE_JS: &str = r#"
(function () {
  let next = 1;
  const pending = new Map();
  window.__pvResolve = function (id, result) {
    const p = pending.get(id);
    if (p) { pending.delete(id); p(result); }
  };
  const api = new Proxy({}, {
    get: (_, method) => (...args) => new Promise((resolve) => {
      const id = next++;
      pending.set(id, resolve);
      window.ipc.postMessage(JSON.stringify({ id, method, args }));
    }),
  });
  window.pywebview = { api };
})();
"#;

#[derive(Default)]
struct State {
    logbuf: String,
    status: Option<String>,
    devices: Option<Value>,
    done: Option<String>,
    error: Option<String>,
    pin_pending: bool,
    pin_tx: Option<mpsc::Sender<String>>,
    controls: Option<Controls>,
    shots_seen: usize,
    output_path: Option<PathBuf>,
}

type Shared = Arc<Mutex<State>>;

enum UserEvent {
    Reply(u64, Value),
}

pub fn run() {
    let state: Shared = Arc::new(Mutex::new(State::default()));
    {
        let st = state.clone();
        polyverso::log::set_console(false);
        polyverso::log::set_sink(Some(Box::new(move |text: &str| {
            st.lock().unwrap().logbuf.push_str(text);
        })));
    }

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let window = WindowBuilder::new()
        .with_title("PolyVerso")
        .with_inner_size(LogicalSize::new(840.0, 700.0))
        .with_min_inner_size(LogicalSize::new(720.0, 580.0))
        .build(&event_loop)
        .expect("could not create the window");

    let st = state.clone();
    let webview = WebViewBuilder::new()
        .with_html(UI_HTML)
        .with_initialization_script(BRIDGE_JS)
        .with_background_color((0xf5, 0xf5, 0xf7, 0xff))
        .with_ipc_handler(move |req| {
            let Ok(msg) = serde_json::from_str::<Value>(req.body()) else { return };
            let id = msg["id"].as_u64().unwrap_or(0);
            let method = msg["method"].as_str().unwrap_or("");
            let args = msg["args"].as_array().cloned().unwrap_or_default();
            let result = dispatch(&st, method, &args);
            let _ = proxy.send_event(UserEvent::Reply(id, result));
        })
        .build(&window);
    let webview = match webview {
        Ok(w) => w,
        Err(e) => {
            fatal(&format!(
                "PolyVerso could not open its window ({e}).\n\n\
                 It needs the Microsoft Edge WebView2 Runtime, which Windows 10/11 \
                 usually already has. Install it from Microsoft's website, or use \
                 polyverso-cli.exe (the console version) instead."
            ));
            return;
        }
    };

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(UserEvent::Reply(id, result)) => {
                let _ = webview.evaluate_script(&format!("window.__pvResolve({id}, {result})"));
            }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                // Ask a running recording to stop so the TV's mirror is torn down.
                if let Some(c) = state.lock().unwrap().controls.as_ref() {
                    c.stop.store(true, Ordering::SeqCst);
                }
                *control_flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}

fn fatal(msg: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    unsafe {
        MessageBoxW(std::ptr::null_mut(), wide(msg).as_ptr(), wide("PolyVerso").as_ptr(), MB_OK | MB_ICONERROR);
    }
}

fn arg_str(args: &[Value], i: usize) -> String {
    match args.get(i) {
        Some(Value::String(s)) => s.clone(),
        Some(v) if !v.is_null() => v.to_string(),
        _ => String::new(),
    }
}

fn arg_u32(args: &[Value], i: usize, default: u32) -> u32 {
    args.get(i).and_then(|v| v.as_u64()).map(|v| v as u32).unwrap_or(default)
}

fn arg_bool(args: &[Value], i: usize) -> bool {
    args.get(i).and_then(|v| v.as_bool()).unwrap_or(false)
}

/// Every method returns immediately.
fn dispatch(st: &Shared, method: &str, args: &[Value]) -> Value {
    match method {
        "poll" => poll(st),
        "scan" => {
            let st = st.clone();
            thread::spawn(move || scan_worker(st));
            json!({"ok": true})
        }
        "start" => {
            let ip = arg_str(args, 0);
            let (w, h, fps) = (arg_u32(args, 1, 1920), arg_u32(args, 2, 1080), arg_u32(args, 3, 30));
            let (live, audio) = (arg_bool(args, 4), arg_bool(args, 5));
            let controls = Controls::default();
            {
                let mut s = st.lock().unwrap();
                s.output_path = None;
                s.shots_seen = 0;
                s.controls = Some(controls.clone());
            }
            let st = st.clone();
            thread::spawn(move || record_worker(st, ip, w, h, fps, live, audio, controls));
            json!({"ok": true})
        }
        "stop" => {
            if let Some(c) = st.lock().unwrap().controls.as_ref() {
                c.stop.store(true, Ordering::SeqCst);
            }
            json!({"ok": true})
        }
        "screenshot" => {
            if let Some(c) = st.lock().unwrap().controls.as_ref() {
                c.shot_requests.fetch_add(1, Ordering::SeqCst);
            }
            json!({"ok": true})
        }
        "submit_pin" => {
            let pin = arg_str(args, 0).trim().to_string();
            if let Some(tx) = st.lock().unwrap().pin_tx.take() {
                let _ = tx.send(pin);
            }
            json!({"ok": true})
        }
        "open_video" => {
            if let Some(p) = st.lock().unwrap().output_path.clone() {
                open_with_default_app(&p);
            }
            json!({"ok": true})
        }
        _ => json!({"ok": false}),
    }
}

/// Whatever changed since the last poll (and clear it).
fn poll(st: &Shared) -> Value {
    let mut s = st.lock().unwrap();
    let mut out = serde_json::Map::new();
    if !s.logbuf.is_empty() {
        out.insert("log".into(), json!(std::mem::take(&mut s.logbuf)));
    }
    if let Some(v) = s.status.take() {
        out.insert("status".into(), json!(v));
    }
    if let Some(v) = s.devices.take() {
        out.insert("devices".into(), v);
    }
    if let Some(v) = s.done.take() {
        out.insert("done".into(), json!(v));
    }
    if let Some(v) = s.error.take() {
        out.insert("error".into(), json!(v));
    }
    if s.pin_pending {
        s.pin_pending = false;
        out.insert("pin".into(), json!(true));
    }
    let shots: Option<Vec<Option<PathBuf>>> = s.controls.as_ref().map(|c| c.shots.lock().unwrap().clone());
    if let Some(shots) = shots {
        if shots.len() > s.shots_seen {
            let new = &shots[s.shots_seen..];
            let latest = new.iter().rev().flatten().next().map(|p| p.display().to_string()).unwrap_or_default();
            s.shots_seen = shots.len();
            out.insert("shot".into(), json!(latest));
        }
    }
    Value::Object(out)
}

fn scan_worker(st: Shared) {
    match airplay::find_apple_tvs(5) {
        Ok(tvs) => {
            let items: Vec<Value> = tvs
                .iter()
                .map(|t| json!({"name": t.name, "ip": t.address, "model": t.model}))
                .collect();
            st.lock().unwrap().devices = Some(Value::Array(items));
        }
        Err(e) => {
            let mut s = st.lock().unwrap();
            s.devices = Some(json!([]));
            s.status = Some(format!("Scan failed: {e}"));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_worker(st: Shared, ip: String, w: u32, h: u32, fps: u32, live: bool, audio: bool, controls: Controls) {
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            st.lock().unwrap().error = Some(format!("Recording failed: {e}"));
            return;
        }
    };
    let st2 = st.clone();
    let result = rt.block_on(async move {
        let mut db = airplay::load_creds();
        let creds = match db.get(&ip) {
            Some(c) => c.clone(),
            None => {
                st2.lock().unwrap().status = Some("Pairing — enter the PIN shown on the TV".into());
                let (tx, rx) = mpsc::channel::<String>();
                {
                    let mut s = st2.lock().unwrap();
                    s.pin_tx = Some(tx);
                    s.pin_pending = true;
                }
                let c = airplay::pair(&ip, move || rx.recv().unwrap_or_else(|_| "0000".into())).await?;
                db.insert(ip.clone(), c.clone());
                airplay::save_creds(&db)?;
                c
            }
        };
        st2.lock().unwrap().status =
            Some("Recording… (if the TV asks for a code, enter 1111). Click Stop when done.".into());
        let mut opts = SessionOptions::new(&ip, &creds);
        opts.width = w;
        opts.height = h;
        opts.fps = fps;
        opts.live_view = live;
        opts.audio = audio;
        session::run_session(opts, controls).await
    });
    rt.shutdown_background();
    let mut s = st.lock().unwrap();
    match result {
        Ok(path) => {
            s.done = Some(path.as_ref().map(|p| p.display().to_string()).unwrap_or_default());
            s.output_path = path;
        }
        Err(e) => s.error = Some(format!("Recording failed: {e:#}")),
    }
    s.pin_tx = None;
}
