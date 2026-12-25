//! The AirPlay receiver the Apple TV connects back to once it has been asked
//! to mirror its screen. It completes pairing as the receiver (PIN 1111),
//! answers `/info`, `fp-setup`, `SETUP` and `RECORD`, opens the stream
//! channels, and captures + live-decrypts the video.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::{SocketAddr, UdpSocket as StdUdp};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use plist::Value;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

use crate::crypto::HapSession;
use crate::live_view::LiveView;
use crate::logln;
use crate::mirror_decode::LiveMirrorDecoder;
use crate::pairing::{ReceiverAuth, ReceiverEvent};
use crate::rtsp::{int_of, parse_request, plist_binary, plist_brief, plist_from, Request, Response};

pub const PIN: u32 = 1111;

/// Settings and resources shared by every connection of one session.
pub struct Shared {
    pub tv_info: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub want_audio: bool,
    pub dir: PathBuf,
    pub live_view: Option<Arc<LiveView>>,
    /// Every task this session spawned (aborted when the session ends).
    pub tasks: Mutex<Vec<JoinHandle<()>>>,
    /// The most recent control connection's state (what Stop/Screenshot use).
    pub current: Mutex<Option<Arc<Mutex<RxState>>>>,
}

impl Shared {
    fn spawn<F: std::future::Future<Output = ()> + Send + 'static>(&self, f: F) {
        self.tasks.lock().unwrap().push(tokio::spawn(f));
    }
}

/// Per-connection receiver state (Python's `ReverseReceiver` instance).
pub struct RxState {
    pub auth: ReceiverAuth,
    pub tv_ip: Option<String>,
    pub video_file: Option<BufWriter<File>>,
    pub video_bytes: u64,
    pub audio_file: Option<BufWriter<File>>,
    pub audio_bytes: u64,
    pub mdc_file: Option<BufWriter<File>>,
    pub mdc_bytes: u64,
    pub video_scid: Option<i128>,
    pub audio_scid: Option<i128>,
    pub audio_seed: Option<i128>,
    pub audio_params: Option<serde_json::Value>,
    ekey: Option<Vec<u8>>,
    eiv: Option<Vec<u8>>,
    shk: Option<Vec<u8>>,
    secrets_written: bool,
    pub live_dec: Option<LiveMirrorDecoder>,
    live_failed: bool,
    pub stopping: bool,
    info_dumped: bool,
    last_t3: [u8; 8],
    last_t4: [u8; 8],
    timing_got: bool,
    /// TV clock minus our clock, from the latest NTP timing reply (seconds).
    clock_offset: Option<f64>,
    delay_logged: Option<std::time::Instant>,
}

impl RxState {
    fn new() -> Self {
        RxState {
            auth: ReceiverAuth::new(PIN),
            tv_ip: None,
            video_file: None,
            video_bytes: 0,
            audio_file: None,
            audio_bytes: 0,
            mdc_file: None,
            mdc_bytes: 0,
            video_scid: None,
            audio_scid: None,
            audio_seed: None,
            audio_params: None,
            ekey: None,
            eiv: None,
            shk: None,
            secrets_written: false,
            live_dec: None,
            live_failed: false,
            stopping: false,
            info_dumped: false,
            last_t3: [0; 8],
            last_t4: [0; 8],
            timing_got: false,
            clock_offset: None,
            delay_logged: None,
        }
    }
}

type St = Arc<Mutex<RxState>>;

fn jnum(v: Option<i128>) -> serde_json::Value {
    match v {
        None => serde_json::Value::Null,
        Some(x) if x >= 0 => json!(x as u64),
        Some(x) => json!(x as i64),
    }
}

fn plist_to_json(v: Option<&Value>) -> serde_json::Value {
    match v {
        None => serde_json::Value::Null,
        Some(Value::Integer(_)) => jnum(int_of(v)),
        Some(Value::Real(r)) => json!(r),
        Some(Value::Boolean(b)) => json!(b),
        Some(Value::String(s)) => json!(s),
        Some(other) => json!(plist_brief(other, false)),
    }
}

/// Persist the live key material so the stream can be decrypted later. Local
/// file only (pair-verify secret + stream ids); never sent anywhere.
fn dump_secrets(s: &mut RxState, shared: &Shared) {
    let Some(sk) = s.auth.shared_key else { return };
    let data = json!({
        "shared_key": hex::encode(sk),
        "output_key": hex::encode(s.auth.output_key.unwrap_or_default()),
        "input_key": hex::encode(s.auth.input_key.unwrap_or_default()),
        "video_scid": jnum(s.video_scid),
        "audio_scid": jnum(s.audio_scid),
        "audio_seed": jnum(s.audio_seed),
        "ekey": s.ekey.as_ref().map(hex::encode),
        "eiv": s.eiv.as_ref().map(hex::encode),
        "shk": s.shk.as_ref().map(hex::encode),
        "audio_params": s.audio_params.clone().unwrap_or(serde_json::Value::Null),
    });
    match std::fs::write(shared.dir.join("atv_secrets.json"), data.to_string()) {
        Ok(_) => {
            if !s.secrets_written {
                logln!("[keys] wrote atv_secrets.json (local only: pair-verify secret + stream ids/seed)");
            }
            s.secrets_written = true;
        }
        Err(e) => logln!("[keys] secrets dump failed: {e}"),
    }
}

fn ntp_now() -> [u8; 8] {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let sec = (now.as_secs() + 2_208_988_800) as u32;
    let frac = (((now.subsec_nanos() as u64) << 32) / 1_000_000_000) as u32;
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&sec.to_be_bytes());
    out[4..].copy_from_slice(&frac.to_be_bytes());
    out
}

/// 8-byte NTP timestamp (big-endian seconds + fraction) as seconds.
fn ntp_secs(b: &[u8; 8]) -> f64 {
    let sec = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as f64;
    let frac = u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as f64;
    sec + frac / 4294967296.0
}

/// Every ~5 s, log how long after the TV captured a frame it reached this PC
/// (Wi-Fi plus the TV's encoder). This is the part of any live-view delay
/// PolyVerso cannot remove. Only logged when the timestamps are comparable.
fn log_stream_delay(s: &mut RxState) {
    let (Some(offset), Some(ts)) = (s.clock_offset, s.live_dec.as_ref().and_then(|d| d.last_ts)) else {
        return;
    };
    if s.delay_logged.is_some_and(|t| t.elapsed() < Duration::from_secs(5)) {
        return;
    }
    let captured_tv = ts as f64 / 4294967296.0; // NTP 32.32, TV clock
    let now = ntp_secs(&ntp_now());
    let delay = now - (captured_tv - offset);
    s.delay_logged = Some(std::time::Instant::now());
    if (-0.5..30.0).contains(&delay) {
        logln!(
            "[latency] frames reach this PC ~{:.0} ms after the Apple TV captured them (Wi-Fi + the TV's encoder)",
            delay.max(0.0) * 1000.0
        );
    }
}

fn dump_info(label: &str, raw: &[u8]) {
    let mut text = format!("\n----- {label} ({} bytes) -----\n", raw.len());
    match plist_from(raw) {
        Ok(Value::Dictionary(d)) => {
            let mut keys: Vec<&String> = d.keys().collect();
            keys.sort();
            for k in keys {
                text.push_str(&format!("  {k} = {}\n", plist_brief(&d[k], false)));
            }
        }
        _ => text.push_str(&format!("  (not a plist) {}\n", hex::encode(&raw[..raw.len().min(200)]))),
    }
    text.push_str(&"-".repeat(label.len() + 14));
    logln!("{text}");
}

pub fn dump_tv_info(raw: &[u8]) {
    dump_info("TV's own /info (its advertised capabilities)", raw);
}

/// Replay the TV's /info but advertise OUR receiver identity and a display.
fn build_info(shared: &Shared, auth: &ReceiverAuth) -> Result<plist::Dictionary> {
    let mut info = match plist_from(&shared.tv_info)? {
        Value::Dictionary(d) => d,
        _ => anyhow::bail!("TV /info is not a dictionary"),
    };
    info.insert("pk".into(), Value::Data(auth.auth_pub().to_vec()));
    info.insert("name".into(), Value::String("PolyVerso".into()));
    // We ARE the screen-stream sink, so say we can record it.
    info.insert("canRecordScreenStream".into(), Value::Boolean(true));
    // A Mac/Valeria receiver identity: the modern flow that reliably streams.
    info.insert("model".into(), Value::String("MacBookAir10,1".into()));
    let uid = String::from_utf8_lossy(&auth.unique_id).to_string();
    if info.contains_key("pi") {
        info.insert("pi".into(), Value::String(uid.clone()));
    }
    if info.contains_key("psi") {
        info.insert("psi".into(), Value::String(uid));
    }
    // A receiver MUST advertise its screen geometry or the TV has no canvas to
    // target. A smaller canvas / lower maxFPS = lower bitrate = less Wi-Fi
    // contention for what the TV is also streaming.
    let mut disp = plist::Dictionary::new();
    let i = |v: i64| Value::Integer(v.into());
    disp.insert("uuid".into(), Value::String("e0ff8a27-6738-3d56-8a16-cc53aacee925".into()));
    disp.insert("widthPhysical".into(), i(0));
    disp.insert("heightPhysical".into(), i(0));
    disp.insert("width".into(), i(shared.width as i64));
    disp.insert("height".into(), i(shared.height as i64));
    disp.insert("widthPixels".into(), i(shared.width as i64));
    disp.insert("heightPixels".into(), i(shared.height as i64));
    disp.insert("rotation".into(), Value::Boolean(false));
    disp.insert("refreshRate".into(), Value::Real(1.0 / 60.0));
    disp.insert("maxFPS".into(), i(shared.fps as i64));
    disp.insert("overscanned".into(), Value::Boolean(false));
    disp.insert("features".into(), i(14));
    info.insert("displays".into(), Value::Array(vec![Value::Dictionary(disp)]));
    Ok(info)
}

// ------------------------------------------------------------ FairPlay -----

const FP_REPLY: [&str; 4] = [
    "46504c59030102000000008202000f9f3f9e0a2521dbdf312ab2bfb29e8d232b6376a8c818701d22ae93d82737feaf9db4fdf41c2dba9d1f49caaabf6591ac1f7bc6f7e0663d21afe01565953eab81f418ceed095adb7c3d0e254909a79831d49c3982973434facb42c63a1cd911a6fe941a8a6d4a743b46c3a7649e44c78955e49d8155009549c4e2f7a3f6d5ba",
    "46504c5903010200000000820201cf32a25714b2524f8aa0ad7af164e37bcf4424e200047efc0ad67afcd95ded1c2730bb591b962ed63a9c4ded88ba8fc78de64d91ccfd5c7b56da88e31f5cceafc7431995a01665a54e1939d25b94db64b9e45d8d063e1e6af07e9656162b0efa404275ea5a44d9591c7256b9fbe6513898b80227721988571650942ad946688a",
    "46504c5903010200000000820202c169a352eeed35b18cdd9c58d64f16c1519a89eb5317bd0d4336cd68f638ff9d016a5b52b7fa9216b2b65482c78444118121a2c7fed83db7119e9182aad7d18c7063e2a457555910af9e0efc76347d164043807f581ee4fbe42ca9dedc1b5eb2a3aa3d2ecd59e7eee70b3629f22afd161d877353ddb99adc8e07006e56f850ce",
    "46504c59030102000000008202039001e1727e0f57f9f5880db104a6257a23f5cfff1abbe1e93045251afb97eb9fc0011ebe0f3a81df5b691d76acb2f7a5c708e3d328f56bb39dbde5f29c8a17f481487e3ae863c678325422e6f78e166d18aa7fd636258bce28726f661f738893ce44311e4be6c0535193e5ef72e8686233729c227d820c999445d89246c8c359",
];
const FP_HEADER: [u8; 12] = [0x46, 0x50, 0x4c, 0x59, 0x03, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x14];

/// The minimal FairPlay setup reply (canned messages; no keys involved).
fn fairplay_setup(req: &[u8]) -> Result<Vec<u8>, ()> {
    if req.len() < 15 || req[4] != 3 {
        return Ok(Vec::new()); // unsupported version: empty reply
    }
    match (req[5], req[6]) {
        (1, 1) => {
            let mode = req[14] as usize;
            let hexs: String = FP_REPLY.get(mode).ok_or(())?.chars().filter(|c| !c.is_whitespace()).collect();
            hex::decode(hexs).map_err(|_| ())
        }
        (1, 3) => {
            let mut out = FP_HEADER.to_vec();
            out.extend_from_slice(&req[req.len().saturating_sub(20)..]);
            Ok(out)
        }
        (1, _) => Err(()),
        _ => Ok(Vec::new()),
    }
}

// ----------------------------------------------------- control channel -----

/// Serve one control connection from the Apple TV.
pub async fn serve_connection(stream: TcpStream, peer: SocketAddr, shared: Arc<Shared>) {
    let st: St = Arc::new(Mutex::new(RxState::new()));
    st.lock().unwrap().tv_ip = Some(peer.ip().to_string());
    *shared.current.lock().unwrap() = Some(st.clone());
    logln!("\n==== [conn] Apple TV connected from {peer} ====");

    let hb = tokio::spawn(async {
        let mut n = 0u64;
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            n += 1;
            logln!("[hb] {n}s since connect, control channel still open");
        }
    });

    let (mut rd, mut wr) = stream.into_split();
    let mut hap: Option<HapSession> = None;
    let mut client_encryption = false;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 65536];
    let result: Result<()> = async {
        loop {
            let n = rd.read(&mut chunk).await?;
            if n == 0 {
                return Ok(());
            }
            let data = match hap.as_mut() {
                Some(h) => {
                    client_encryption = true;
                    h.decrypt(&chunk[..n])?
                }
                None => chunk[..n].to_vec(),
            };
            buf.extend_from_slice(&data);
            loop {
                let (resp, event) = match parse_request(&buf) {
                    Ok(None) => break,
                    Ok(Some((req, used))) => {
                        buf.drain(..used);
                        handle_request(&req, client_encryption, &st, &shared)
                    }
                    Err(e) => {
                        buf.clear();
                        logln!("[handler ERROR] {e:#}");
                        let r = Response {
                            protocol: "HTTP".into(),
                            version: "1.1".into(),
                            code: 500,
                            message: "Internal server error".into(),
                            headers: crate::rtsp::Headers(vec![]),
                            body: e.to_string().into_bytes(),
                        };
                        (r, None)
                    }
                };
                let mut out = resp.format();
                if client_encryption {
                    if let Some(h) = hap.as_mut() {
                        out = h.encrypt(&out);
                    }
                }
                wr.write_all(&out).await?;
                if let Some(ReceiverEvent::EnableEncryption(o, i)) = event {
                    logln!("\n*** PAIRING COMPLETE - encryption enabled. The TV now trusts this PC as a receiver. ***\n");
                    hap = Some(HapSession::new(o, i));
                }
            }
        }
    }
    .await;
    hb.abort();
    match result {
        Ok(()) => logln!("[conn] closed (None)"),
        Err(e) => logln!("[conn] closed ({e})"),
    }
}

fn handle_request(req: &Request, enc: bool, st: &St, shared: &Arc<Shared>) -> (Response, Option<ReceiverEvent>) {
    let cseq = req.headers.get("CSeq").unwrap_or("?").to_string();
    logln!(
        "\n[REQ]{} {} {} (CSeq {cseq}, HKP {})",
        if enc { " [encrypted]" } else { "" },
        req.method,
        req.path,
        req.headers.get("X-Apple-HKP").unwrap_or("-")
    );
    let hdrs: Vec<String> = req.headers.0.iter().map(|(k, v)| format!("{k}={v}")).collect();
    logln!("      headers: {}", hdrs.join(", "));
    if !req.body.is_empty() {
        match plist_from(&req.body) {
            Ok(v) => logln!("      plist: {}", plist_brief(&v, false)),
            Err(_) => logln!("      bytes ({}): full hex: {}", req.body.len(), hex::encode(&req.body)),
        }
    }
    let result = route(req, st, shared);
    match result {
        Ok(Some((resp, ev))) => {
            logln!("[RESP] {} {} ({}B body)", resp.code, resp.message, resp.body.len());
            (resp, ev)
        }
        Ok(None) => {
            logln!("[RESP] (no route matched -> nothing sent)");
            let r = Response {
                protocol: "HTTP".into(),
                version: "1.1".into(),
                code: 404,
                message: "File not found".into(),
                headers: crate::rtsp::Headers(vec![]),
                body: b"Not found".to_vec(),
            };
            (r, None)
        }
        Err(e) => {
            logln!("[handler ERROR] {e:#}");
            let cs = req.headers.get("CSeq").unwrap_or("1").to_string();
            (Response::new(req, 500, "Error", vec![("CSeq", cs)], Vec::new()), None)
        }
    }
}

type Routed = Result<Option<(Response, Option<ReceiverEvent>)>>;

fn route(req: &Request, st: &St, shared: &Arc<Shared>) -> Routed {
    let cseq = req.headers.get("CSeq").unwrap_or("1").to_string();
    let ok = |headers: Vec<(&str, String)>, body: Vec<u8>| Response::new(req, 200, "OK", headers, body);
    let hkp = req.headers.get("X-Apple-HKP");
    match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/pair-pin-start") => {
            logln!("\n{}\n   ENTER THIS CODE ON YOUR APPLE TV:   {PIN}\n{}\n", "=".repeat(52), "=".repeat(52));
            Ok(Some((ok(vec![("CSeq", cseq)], Vec::new()), None)))
        }
        ("POST", "/pair-setup") => {
            let transient = match hkp {
                Some("3") | Some("5") => false,
                Some("4") => true,
                _ => {
                    return Ok(Some((Response::new(req, 501, "Not implemented", vec![("CSeq", cseq)], Vec::new()), None)))
                }
            };
            let (tlv, ev) = st.lock().unwrap().auth.pair_setup(&req.body, transient)?;
            Ok(Some((
                ok(vec![("CSeq", cseq), ("Content-Type", "application/x-apple-binary-plist".into())], tlv),
                ev,
            )))
        }
        ("POST", "/pair-verify") => {
            // The TV uses HKP 5 here; accept any.
            let (tlv, ev) = st.lock().unwrap().auth.pair_verify(&req.body)?;
            Ok(Some((ok(vec![("CSeq", cseq), ("Content-Type", "application/octet-stream".into())], tlv), ev)))
        }
        ("GET", "/info") => {
            let mut s = st.lock().unwrap();
            let payload = match build_info(shared, &s.auth) {
                Ok(d) => {
                    let p = plist_binary(&Value::Dictionary(d));
                    if !s.info_dumped {
                        dump_info("OUR /info reply to the TV", &p);
                        s.info_dumped = true;
                    }
                    p
                }
                Err(e) => {
                    logln!("[info] rewrite skipped: {e}");
                    shared.tv_info.clone()
                }
            };
            Ok(Some((ok(vec![("CSeq", cseq), ("Content-Type", "application/x-apple-binary-plist".into())], payload), None)))
        }
        ("POST", "/fp-setup") => match fairplay_setup(&req.body) {
            Ok(body) => Ok(Some((ok(vec![("CSeq", cseq)], body), None))),
            Err(()) => anyhow::bail!("unexpected FairPlay setup message"),
        },
        ("OPTIONS", _) => {
            if let Some(chal) = req.headers.get("Apple-Challenge") {
                logln!("[OPTIONS] *** Apple-Challenge present: {chal} *** (classic auth -- may need Apple-Response)");
            }
            Ok(Some((
                ok(
                    vec![
                        ("CSeq", cseq),
                        (
                            "Public",
                            "ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, TEARDOWN, OPTIONS, GET_PARAMETER, SET_PARAMETER, POST, GET, PUT".into(),
                        ),
                        ("Server", "AirTunes/220.68".into()),
                        ("Content-Length", "0".into()),
                    ],
                    Vec::new(),
                ),
                None,
            )))
        }
        ("SETUP", _) => Ok(Some((handle_setup(req, st, shared), None))),
        ("RECORD", _) => Ok(Some((
            ok(
                vec![
                    ("CSeq", cseq),
                    ("Audio-Latency", "11025".into()),
                    ("Audio-Jack-Status", "connected; type=analog".into()),
                    ("Server", "AirTunes/220.68".into()),
                ],
                Vec::new(),
            ),
            None,
        ))),
        ("POST" | "SET_PARAMETER" | "GET_PARAMETER" | "TEARDOWN" | "FLUSH" | "GET" | "ANNOUNCE" | "PUT" | "PAUSE", _) => {
            Ok(Some((ok(vec![("CSeq", cseq)], Vec::new()), None)))
        }
        _ => Ok(None),
    }
}

fn capture_keys(s: &mut RxState, data: &Value, shared: &Shared) {
    fn scan(s: &mut RxState, d: &Value) {
        let Some(dict) = d.as_dictionary() else { return };
        for kk in ["ekey", "eiv", "shk"] {
            if let Some(Value::Data(val)) = dict.get(kk) {
                match kk {
                    "ekey" if s.ekey.is_none() => {
                        logln!("\n*** GOT ekey ({}B) in SETUP -- CLASSIC FLOW! hex={} ***", val.len(), hex::encode(val));
                        s.ekey = Some(val.clone());
                    }
                    "eiv" if s.eiv.is_none() => {
                        logln!("*** GOT eiv ({}B) hex={} ***", val.len(), hex::encode(val));
                        s.eiv = Some(val.clone());
                    }
                    "shk" if s.shk.is_none() => {
                        logln!("*** GOT shk ({}B) -- AUDIO stream key! hex={} ***", val.len(), hex::encode(val));
                        s.shk = Some(val.clone());
                    }
                    _ => {}
                }
            }
        }
        if let Some(Value::Array(streams)) = dict.get("streams") {
            for stv in streams {
                scan(s, stv);
            }
        }
    }
    scan(s, data);
    if s.ekey.is_some() || s.eiv.is_some() {
        s.secrets_written = false;
        dump_secrets(s, shared);
    }
}

fn handle_setup(req: &Request, st: &St, shared: &Arc<Shared>) -> Response {
    let data = plist_from(&req.body).unwrap_or(Value::Dictionary(plist::Dictionary::new()));
    let empty = plist::Dictionary::new();
    let dict = data.as_dictionary().unwrap_or(&empty);
    let mut s = st.lock().unwrap();
    capture_keys(&mut s, &data, shared);
    logln!("[SETUP] plist: {}", plist_brief(&data, true));

    let payload = if let Some(Value::Array(streams)) = dict.get("streams") {
        let mut resp_streams = Vec::new();
        let mut stream_conn_id: Option<i128> = None;
        for stv in streams {
            let Some(sd) = stv.as_dictionary() else { continue };
            let t = sd.get("type").cloned().unwrap_or(Value::Integer(0.into()));
            let t_num = int_of(Some(&t)).unwrap_or(-1);
            if sd.contains_key("streamConnectionID") {
                stream_conn_id = int_of(sd.get("streamConnectionID"));
            }
            if t_num == 96 {
                // tvOS "Valeria" mirror AUDIO. The TV asks for RTP (UDP audio),
                // RTCP (UDP control) and a MediaDataControl TCP channel that
                // carries start/anchor/flush commands. Offering MDC makes the
                // TV start sending audio, but we don't speak its protocol yet,
                // so the TV drops the mirror after a few seconds: only offer it
                // when the user opted in to (experimental) audio.
                s.audio_scid = int_of(sd.get("streamConnectionID"));
                let sc = sd.get("streamConnections").and_then(|v| v.as_dictionary());
                let mdc = sc.and_then(|c| c.get("streamConnectionTypeMediaDataControl")).and_then(|v| v.as_dictionary());
                let rtp = sc.and_then(|c| c.get("streamConnectionTypeRTP")).and_then(|v| v.as_dictionary());
                let seed = mdc.and_then(|m| int_of(m.get("streamConnectionKeyEncryptionSeed")));
                s.audio_params = Some(json!({
                    "scid": jnum(s.audio_scid),
                    "ct": plist_to_json(sd.get("ct")),
                    "sr": plist_to_json(sd.get("sr")),
                    "spf": plist_to_json(sd.get("spf")),
                    "audioFormat": plist_to_json(sd.get("audioFormat")),
                    "audioMode": plist_to_json(sd.get("audioMode")),
                    "encryptionSeed": jnum(seed),
                    "useStreamEncryptionKey": plist_to_json(rtp.and_then(|r| r.get("streamConnectionKeyUseStreamEncryptionKey"))),
                }));
                s.secrets_written = false;
                dump_secrets(&mut s, shared);
                if let Some(seed) = seed {
                    s.audio_seed = Some(seed);
                    logln!("[AUDIO] encryptionSeed={seed} (unsigned {})", (seed as i64) as u64);
                }
                let dport = open_udp_audio("AUDIO", st, shared);
                let cport = open_udp_audio("AUDIO-RTCP", st, shared);
                let mut conns = plist::Dictionary::new();
                let port_dict = |p: u16| {
                    let mut d = plist::Dictionary::new();
                    d.insert("streamConnectionKeyPort".into(), Value::Integer((p as i64).into()));
                    Value::Dictionary(d)
                };
                conns.insert("streamConnectionTypeRTP".into(), port_dict(dport));
                conns.insert("streamConnectionTypeRTCP".into(), port_dict(cport));
                let extra = if shared.want_audio {
                    let mport = open_tcp("AUDIO-MDC", st, shared);
                    conns.insert("streamConnectionTypeMediaDataControl".into(), port_dict(mport));
                    format!("MediaDataControl(tcp){mport} [+MDC: EXPERIMENTAL]")
                } else {
                    "[no MDC -> stable mirror, no audio]".to_string()
                };
                logln!(
                    "[SETUP] AUDIO type=96 -> RTP(udp){dport} RTCP(udp){cport} {extra} (scid={}, ct={}, sr={}, spf={})",
                    s.audio_scid.map(|v| v.to_string()).unwrap_or("None".into()),
                    plist_to_json(sd.get("ct")),
                    plist_to_json(sd.get("sr")),
                    plist_to_json(sd.get("spf"))
                );
                let mut r = plist::Dictionary::new();
                r.insert("type".into(), t);
                r.insert("streamConnections".into(), Value::Dictionary(conns));
                resp_streams.push(Value::Dictionary(r));
                continue;
            }
            if t_num == 110 {
                s.video_scid = int_of(sd.get("streamConnectionID"));
            }
            let dport = open_tcp("DATA", st, shared);
            logln!(
                "[SETUP] stream type={t_num} -> dataPort {dport} (streamConnectionID={})",
                stream_conn_id.map(|v| v.to_string()).unwrap_or("None".into())
            );
            let mut r = plist::Dictionary::new();
            r.insert("type".into(), t);
            r.insert("dataPort".into(), Value::Integer((dport as i64).into()));
            resp_streams.push(Value::Dictionary(r));
        }
        dump_secrets(&mut s, shared);
        let mut top = plist::Dictionary::new();
        top.insert("streams".into(), Value::Array(resp_streams));
        plist_binary(&Value::Dictionary(top))
    } else {
        // Mirror mode: eventPort 0, and we run an NTP timing CLIENT against the
        // sender's timingPort right away (AirPlay 2 won't stream until timing
        // is healthy).
        let timing_rport = int_of(dict.get("timingPort")).unwrap_or(0) as u16;
        let tport = match (&s.tv_ip, timing_rport) {
            (Some(ip), p) if p > 0 => start_timing(ip.clone(), p, st, shared),
            _ => 0,
        };
        let mut resp = plist::Dictionary::new();
        resp.insert("eventPort".into(), Value::Integer(0.into()));
        resp.insert("timingPort".into(), Value::Integer((tport as i64).into()));
        // tvOS "combined" flow: capabilities requested inside the control SETUP.
        if matches!(dict.get("combinedGetInfoWithControlSetup"), Some(Value::Boolean(true))) {
            match build_info(shared, &s.auth) {
                Ok(info) => {
                    resp.insert("info".into(), Value::Dictionary(info));
                    logln!("[SETUP] combined -> embedding receiver /info in reply");
                }
                Err(e) => logln!("[SETUP] info embed skipped: {e}"),
            }
        }
        // Deliberately NO streams here: a real receiver waits for the TV's own
        // streams SETUP, which carries the streamConnectionID video is keyed with.
        logln!("[SETUP] session -> timingPort {tport} (NTP client -> TV:{timing_rport}), eventPort 0");
        plist_binary(&Value::Dictionary(resp))
    };
    let cseq = req.headers.get("CSeq").unwrap_or("1").to_string();
    Response::new(req, 200, "OK", vec![("CSeq", cseq), ("Content-Type", "application/x-apple-binary-plist".into())], payload)
}

// ------------------------------------------------------------- timing ------

fn start_timing(tv_ip: String, rport: u16, st: &St, shared: &Arc<Shared>) -> u16 {
    let sock = match StdUdp::bind("0.0.0.0:0").and_then(|s| {
        s.set_nonblocking(true)?;
        Ok(s)
    }) {
        Ok(s) => s,
        Err(e) => {
            logln!("[TIMING] could not open a UDP socket: {e}");
            return 0;
        }
    };
    let lport = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let Ok(sock) = UdpSocket::from_std(sock) else { return 0 };
    let sock = Arc::new(sock);

    let (rs, rst) = (sock.clone(), st.clone());
    shared.spawn(async move {
        let mut buf = [0u8; 128];
        loop {
            match rs.recv(&mut buf).await {
                Ok(n) if n >= 32 => {
                    let mut s = rst.lock().unwrap();
                    s.last_t4 = ntp_now();
                    s.last_t3.copy_from_slice(&buf[24..32]);
                    s.clock_offset = Some(ntp_secs(&s.last_t3) - ntp_secs(&s.last_t4));
                    if !s.timing_got {
                        logln!("[TIMING] reply from TV ({n}B, type_t={}) -- timing is live", buf[1] & !0x80);
                        s.timing_got = true;
                    }
                }
                Ok(_) => {}
                // e.g. Windows' ICMP "port unreachable" -> ConnectionReset: keep going.
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        }
    });
    let st = st.clone();
    shared.spawn(async move {
        let mut count = 0u32;
        loop {
            let mut req = [0u8; 32];
            req[0] = 0x80;
            req[1] = 0xD2; // timing request
            req[3] = 0x07;
            {
                let s = st.lock().unwrap();
                req[8..16].copy_from_slice(&s.last_t3);
                req[16..24].copy_from_slice(&s.last_t4);
            }
            req[24..32].copy_from_slice(&ntp_now());
            if let Err(e) = sock.send_to(&req, (tv_ip.as_str(), rport)).await {
                logln!("[TIMING] send error: {e}");
                break;
            }
            count += 1;
            if count == 1 {
                logln!("[TIMING] NTP requests -> {tv_ip}:{rport}");
            }
            tokio::time::sleep(Duration::from_millis(if count < 8 { 250 } else { 3000 })).await;
        }
    });
    lport
}

// ------------------------------------------------------ stream channels ----

fn open_tcp(label: &'static str, st: &St, shared: &Arc<Shared>) -> u16 {
    let std_l = match std::net::TcpListener::bind("0.0.0.0:0").and_then(|l| {
        l.set_nonblocking(true)?;
        Ok(l)
    }) {
        Ok(l) => l,
        Err(e) => {
            logln!("[{label}] could not open a TCP port: {e}");
            return 0;
        }
    };
    let port = std_l.local_addr().map(|a| a.port()).unwrap_or(0);
    let Ok(listener) = TcpListener::from_std(std_l) else { return 0 };
    let (st, sh) = (st.clone(), shared.clone());
    shared.spawn(async move {
        loop {
            let Ok((conn, addr)) = listener.accept().await else { break };
            logln!("[{label}] TV connected from {addr}");
            // A big receive buffer absorbs our processing jitter so the TV
            // never sees a full TCP window (which would stall its mirror and
            // make what you're watching buffer).
            let sref = socket2::SockRef::from(&conn);
            let _ = sref.set_recv_buffer_size(8 * 1024 * 1024);
            let _ = conn.set_nodelay(true);
            let (st2, sh2) = (st.clone(), sh.clone());
            sh.spawn(read_channel(conn, label, st2, sh2));
        }
    });
    port
}

async fn read_channel(mut conn: TcpStream, label: &'static str, st: St, shared: Arc<Shared>) {
    let mut total = 0u64;
    let mut first = true;
    let mut buf = vec![0u8; 262_144];
    loop {
        let n = match conn.read(&mut buf).await {
            Ok(0) | Err(_) => {
                logln!("[{label}] closed after {total} bytes");
                break;
            }
            Ok(n) => n,
        };
        total += n as u64;
        let data = &buf[..n];
        let mut s = st.lock().unwrap();
        match label {
            "DATA" => on_video(&mut s, data, first, &shared),
            "AUDIO" => on_audio_tcp(&mut s, data, first, &shared),
            "AUDIO-MDC" => on_mdc(&mut s, data, first, &shared),
            _ => logln!("[{label}] {}B: {}", data.len(), hex::encode(&data[..data.len().min(48)])),
        }
        first = false;
    }
}

fn open_writer(shared: &Shared, name: &str) -> Option<BufWriter<File>> {
    File::create(shared.dir.join(name)).ok().map(|f| BufWriter::with_capacity(1 << 20, f))
}

fn on_video(s: &mut RxState, data: &[u8], first: bool, shared: &Shared) {
    if s.stopping {
        return; // late chunks after Stop closed our files
    }
    if s.video_file.is_none() {
        s.video_file = open_writer(shared, "mirror_stream.bin");
        logln!("\n>>> VIDEO ARRIVING from Apple TV! writing raw (encrypted) bytes to mirror_stream.bin <<<\n");
    }
    // Buffered writes; no per-chunk flush (that would stall the reader and
    // back-pressure the TV, making the content you're watching buffer).
    if let Some(f) = s.video_file.as_mut() {
        let _ = f.write_all(data);
    }
    let prev = s.video_bytes;
    s.video_bytes += data.len() as u64;
    const EIGHT_MB: u64 = 8 * 1024 * 1024;
    if s.video_bytes / EIGHT_MB != prev / EIGHT_MB {
        if let Some(f) = s.video_file.as_mut() {
            let _ = f.flush();
        }
    }
    if first {
        logln!("[DATA] first chunk {}B header: {}", data.len(), hex::encode(&data[..data.len().min(32)]));
        dump_secrets(s, shared);
    }
    live_decrypt(s, data, shared);
    log_stream_delay(s);
    if s.video_bytes % 200_000 < data.len() as u64 {
        let n = s.live_dec.as_ref().map(|d| d.frames_ok).unwrap_or(0);
        logln!("[DATA] received ~{} bytes so far ({n} frames decrypted live)", s.video_bytes);
    }
}

fn live_decrypt(s: &mut RxState, data: &[u8], shared: &Shared) {
    if s.live_failed {
        return;
    }
    if s.live_dec.is_none() {
        let (Some(sk), Some(scid)) = (s.auth.shared_key, s.video_scid) else {
            return; // keys not ready yet; raw bytes are safe in mirror_stream.bin
        };
        let preview = shared.live_view.as_ref().map(|lv| lv.feeder());
        match LiveMirrorDecoder::new(&sk, scid as i64 as u64, &shared.dir.join("out.h264"), preview, Box::new(crate::log::line)) {
            Ok(d) => {
                logln!("\n>>> LIVE DECRYPT on: key={} -> out.h264 <<<\n", hex::encode(d.key));
                s.live_dec = Some(d);
            }
            Err(e) => {
                s.live_failed = true;
                logln!("[decode] live decrypt error ({e}); will decode from mirror_stream.bin at the end instead.");
                return;
            }
        }
    }
    if let Some(d) = s.live_dec.as_mut() {
        d.feed(data);
    }
}

fn on_mdc(s: &mut RxState, data: &[u8], first: bool, shared: &Shared) {
    if s.stopping {
        return;
    }
    if s.mdc_file.is_none() {
        s.mdc_file = open_writer(shared, "audio_mdc.bin");
        logln!("\n>>> MediaDataControl: the TV CONNECTED to the audio control channel! writing -> audio_mdc.bin  (watch for [AUDIO] RTP next) <<<\n");
    }
    if let Some(f) = s.mdc_file.as_mut() {
        let _ = f.write_all(data);
    }
    s.mdc_bytes += data.len() as u64;
    if first {
        logln!("[AUDIO-MDC] first chunk {}B: {}", data.len(), hex::encode(&data[..data.len().min(48)]));
    }
    if s.mdc_bytes % 20_000 < data.len() as u64 {
        logln!("[AUDIO-MDC] received ~{} control bytes", s.mdc_bytes);
    }
}

fn on_audio_tcp(s: &mut RxState, data: &[u8], first: bool, shared: &Shared) {
    if s.stopping {
        return;
    }
    if s.audio_file.is_none() {
        s.audio_file = open_writer(shared, "audio_stream.bin");
        logln!("\n>>> AUDIO ARRIVING over TCP! The TV connected to the audio DataStream port -- writing raw bytes to audio_stream.bin <<<\n");
    }
    if let Some(f) = s.audio_file.as_mut() {
        let _ = f.write_all(data);
    }
    s.audio_bytes += data.len() as u64;
    if first {
        logln!("[AUDIO] first chunk {}B header: {}", data.len(), hex::encode(&data[..data.len().min(32)]));
    }
    if s.audio_bytes % 100_000 < data.len() as u64 {
        logln!("[AUDIO] received ~{} bytes so far", s.audio_bytes);
    }
}

fn open_udp_audio(label: &'static str, st: &St, shared: &Arc<Shared>) -> u16 {
    let sock = (|| -> std::io::Result<StdUdp> {
        let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
        let _ = s.set_recv_buffer_size(4 * 1024 * 1024);
        s.bind(&"0.0.0.0:0".parse::<SocketAddr>().unwrap().into())?;
        s.set_nonblocking(true)?;
        Ok(s.into())
    })();
    let Ok(sock) = sock else {
        logln!("[{label}] could not open a UDP port");
        return 0;
    };
    let port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let Ok(sock) = UdpSocket::from_std(sock) else { return 0 };
    let st = st.clone();
    let sh = shared.clone();
    shared.spawn(async move {
        let mut buf = vec![0u8; 8192];
        let mut npkt = 0u64;
        loop {
            let (n, addr) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => continue, // ICMP resets on Windows are harmless
            };
            let data = &buf[..n];
            let mut s = st.lock().unwrap();
            if s.stopping {
                continue;
            }
            npkt += 1;
            if label == "AUDIO" {
                if s.audio_file.is_none() {
                    s.audio_file = open_writer(&sh, "audio_stream.bin");
                    logln!("\n>>> AUDIO arriving over UDP (RTP) -> audio_stream.bin (length-prefixed datagrams) <<<\n");
                }
                if let Some(f) = s.audio_file.as_mut() {
                    let _ = f.write_all(&(n as u32).to_le_bytes());
                    let _ = f.write_all(data);
                }
                s.audio_bytes += n as u64;
                if npkt <= 10 && n >= 12 {
                    logln!(
                        "[{label}] pkt#{npkt} {n}B from {addr} v={} pt={} seq={} ts={} ssrc={:08x} head={}",
                        data[0] >> 6,
                        data[1] & 0x7F,
                        u16::from_be_bytes([data[2], data[3]]),
                        u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
                        u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
                        hex::encode(&data[..n.min(16)])
                    );
                }
            } else if npkt <= 20 {
                logln!("[{label}] ctrl pkt#{npkt} {n}B from {addr} head={}", hex::encode(&data[..n.min(16)]));
            }
        }
    });
    port
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fairplay_replies_match_pyatv() {
        let mut req = vec![0x46, 0x50, 0x4c, 0x59, 3, 1, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0];
        let r = fairplay_setup(&req).unwrap();
        assert_eq!(r.len(), 142);
        assert_eq!(&r[..14], &[0x46, 0x50, 0x4c, 0x59, 3, 1, 2, 0, 0, 0, 0, 0x82, 2, 2]);
        req[6] = 3;
        req.extend_from_slice(&[9u8; 30]);
        let r = fairplay_setup(&req).unwrap();
        assert_eq!(r.len(), 32);
        assert_eq!(&r[12..], &[9u8; 20]);
    }
}
