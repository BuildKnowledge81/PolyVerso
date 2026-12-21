//! Minimal RTSP/HTTP messages as AirPlay uses them, an RTSP client for the
//! control channel to the Apple TV, and binary-plist helpers.

use std::io::Cursor;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use plist::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::crypto::HapSession;

pub const AIRPLAY_UA: &str = "AirPlay/381.13";
/// Default `Server:` header on our replies (the value the Python build sent).
pub const SERVER_NAME: &str = "pyatv-www/0.18.0";

// --------------------------------------------------------------- plist -----

pub fn plist_from(bytes: &[u8]) -> Result<Value> {
    Value::from_reader(Cursor::new(bytes)).context("not a plist")
}

/// Sort dictionary keys recursively (Python's plistlib does this on write).
pub fn sorted(v: Value) -> Value {
    match v {
        Value::Dictionary(d) => {
            let mut items: Vec<(String, Value)> = d.into_iter().collect();
            items.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = plist::Dictionary::new();
            for (k, v) in items {
                out.insert(k, sorted(v));
            }
            Value::Dictionary(out)
        }
        Value::Array(a) => Value::Array(a.into_iter().map(sorted).collect()),
        other => other,
    }
}

pub fn plist_binary(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    sorted(v.clone())
        .to_writer_binary(&mut out)
        .expect("writing a plist to memory cannot fail");
    out
}

/// Readable one-line rendering of a plist value (for the session log).
pub fn plist_brief(v: &Value, bytes_as_len: bool) -> String {
    match v {
        Value::Dictionary(d) => {
            let inner: Vec<String> = d.iter().map(|(k, v)| format!("'{k}': {}", plist_brief(v, bytes_as_len))).collect();
            format!("{{{}}}", inner.join(", "))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(|x| plist_brief(x, bytes_as_len)).collect::<Vec<_>>().join(", ")),
        Value::Data(d) if bytes_as_len => format!("'<{}B>'", d.len()),
        Value::Data(d) => format!("<{} bytes> {}", d.len(), hex::encode(&d[..d.len().min(40)])),
        Value::String(s) => format!("'{s}'"),
        Value::Boolean(b) => if *b { "True".into() } else { "False".into() },
        Value::Integer(i) => i.to_string(),
        Value::Real(r) => format!("{r}"),
        Value::Date(d) => format!("{d:?}"),
        Value::Uid(u) => format!("Uid({})", u.get()),
        _ => "?".into(),
    }
}

/// A plist integer as i128 (covers both signed and unsigned 64-bit ranges).
pub fn int_of(v: Option<&Value>) -> Option<i128> {
    match v? {
        Value::Integer(i) => i.as_signed().map(i128::from).or_else(|| i.as_unsigned().map(i128::from)),
        _ => None,
    }
}

// ------------------------------------------------------------ messages -----

#[derive(Debug, Clone)]
pub struct Headers(pub Vec<(String, String)>);

impl Headers {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.as_str())
    }
    fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub protocol: String,
    pub version: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub protocol: String,
    pub version: String,
    pub code: u16,
    pub message: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(req: &Request, code: u16, message: &str, headers: Vec<(&str, String)>, body: Vec<u8>) -> Self {
        Response {
            protocol: req.protocol.clone(),
            version: req.version.clone(),
            code,
            message: message.to_string(),
            headers: Headers(headers.into_iter().map(|(k, v)| (k.to_string(), v)).collect()),
            body,
        }
    }

    pub fn format(&self) -> Vec<u8> {
        let mut out = format!("{}/{} {} {}\r\n", self.protocol, self.version, self.code, self.message);
        if !self.headers.has("Server") {
            out.push_str(&format!("Server: {SERVER_NAME}\r\n"));
        }
        for (k, v) in &self.headers.0 {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        if !self.body.is_empty() {
            out.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(b"\r\n");
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

/// Split a complete message off the front of `buf`: (first line, headers,
/// body, bytes consumed). None if more data is needed.
fn split_message(buf: &[u8]) -> Option<(String, Headers, Vec<u8>, usize)> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("").to_string();
    let headers = Headers(
        lines
            .filter(|l| !l.is_empty())
            .map(|l| match l.split_once(": ") {
                Some((k, v)) => (k.to_string(), v.to_string()),
                None => (l.trim_end_matches(':').to_string(), String::new()),
            })
            .collect(),
    );
    let len: usize = headers.get("Content-Length").and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    let body_start = end + 4;
    if buf.len() < body_start + len {
        return None;
    }
    Some((first, headers, buf[body_start..body_start + len].to_vec(), body_start + len))
}

pub fn parse_request(buf: &[u8]) -> Result<Option<(Request, usize)>> {
    let Some((first, headers, body, used)) = split_message(buf) else { return Ok(None) };
    let mut parts = first.splitn(3, ' ');
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let proto = parts.next().unwrap_or("");
    let (protocol, version) = proto
        .split_once('/')
        .ok_or_else(|| anyhow!("bad first line: {first}"))?;
    if method.is_empty() || !method.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
        bail!("bad first line: {first}");
    }
    Ok(Some((
        Request { method, path, protocol: protocol.to_string(), version: version.to_string(), headers, body },
        used,
    )))
}

pub fn parse_response(buf: &[u8]) -> Result<Option<(Response, usize)>> {
    let Some((first, headers, body, used)) = split_message(buf) else { return Ok(None) };
    // <protocol>/<version> <code> <message>
    let (pv, rest) = first.split_once(' ').ok_or_else(|| anyhow!("bad first line: {first}"))?;
    let (protocol, version) = pv.split_once('/').ok_or_else(|| anyhow!("bad first line: {first}"))?;
    let (code, message) = rest.split_once(' ').unwrap_or((rest, ""));
    Ok(Some((
        Response {
            protocol: protocol.to_string(),
            version: version.to_string(),
            code: code.parse().map_err(|_| anyhow!("bad status code in: {first}"))?,
            message: message.to_string(),
            headers,
            body,
        },
        used,
    )))
}

// -------------------------------------------------------------- client -----

/// RTSP connection to the Apple TV's AirPlay port (7000), optionally
/// encrypted after pair-verify.
pub struct RtspClient {
    stream: TcpStream,
    session: Option<HapSession>,
    buf: Vec<u8>,
}

impl RtspClient {
    pub async fn connect(address: &str, port: u16) -> Result<Self> {
        let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((address, port)))
            .await
            .map_err(|_| anyhow!("timed out connecting to {address}:{port}"))?
            .with_context(|| format!("could not connect to {address}:{port}"))?;
        stream.set_nodelay(true).ok();
        Ok(RtspClient { stream, session: None, buf: Vec::new() })
    }

    pub fn enable_encryption(&mut self, out_key: [u8; 32], in_key: [u8; 32]) {
        self.session = Some(HapSession::new(out_key, in_key));
    }

    /// Send one request and wait (10 s) for its response.
    pub async fn send_and_receive(
        &mut self,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<Response> {
        let mut msg = format!("{method} {uri} RTSP/1.0");
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("User-Agent")) {
            msg.push_str(&format!("\r\nUser-Agent: {SERVER_NAME}"));
        }
        if !body.is_empty() {
            msg.push_str(&format!("\r\nContent-Length: {}", body.len()));
        }
        for (k, v) in headers {
            msg.push_str(&format!("\r\n{k}: {v}"));
        }
        msg.push_str("\r\n\r\n");
        let mut out = msg.into_bytes();
        out.extend_from_slice(body);
        if let Some(s) = self.session.as_mut() {
            out = s.encrypt(&out);
        }
        self.stream.write_all(&out).await?;

        let read = async {
            let mut chunk = vec![0u8; 65536];
            loop {
                if let Some((resp, used)) = parse_response(&self.buf)? {
                    self.buf.drain(..used);
                    return Ok::<Response, anyhow::Error>(resp);
                }
                let n = self.stream.read(&mut chunk).await?;
                if n == 0 {
                    bail!("the Apple TV closed the connection");
                }
                let data = match self.session.as_mut() {
                    Some(s) => s.decrypt(&chunk[..n])?,
                    None => chunk[..n].to_vec(),
                };
                self.buf.extend_from_slice(&data);
            }
        };
        tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .map_err(|_| anyhow!("no reply from the Apple TV to {method} {uri}"))?
    }

    pub async fn shutdown(mut self) {
        let _ = self.stream.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrip() {
        let raw = b"SETUP rtsp://1.2.3.4/123 RTSP/1.0\r\nCSeq: 3\r\nContent-Length: 4\r\n\r\nabcdEXTRA";
        let (req, used) = parse_request(raw).unwrap().unwrap();
        assert_eq!(req.method, "SETUP");
        assert_eq!(req.path, "rtsp://1.2.3.4/123");
        assert_eq!(req.headers.get("cseq"), Some("3"));
        assert_eq!(req.body, b"abcd");
        assert_eq!(&raw[used..], b"EXTRA");
        let resp = Response::new(&req, 200, "OK", vec![("CSeq", "3".into())], b"xy".to_vec());
        let bytes = resp.format();
        let (back, _) = parse_response(&bytes).unwrap().unwrap();
        assert_eq!(back.code, 200);
        assert_eq!(back.body, b"xy");
        assert_eq!(back.headers.get("Server"), Some(SERVER_NAME));
    }

    #[test]
    fn partial_message_waits() {
        assert!(parse_request(b"GET /info RTSP/1.0\r\nContent-Length: 5\r\n\r\nab").unwrap().is_none());
    }

    #[test]
    fn big_unsigned_integer_survives() {
        let mut d = plist::Dictionary::new();
        d.insert("features".into(), Value::Integer(13264234843941620608u64.into()));
        let bytes = plist_binary(&Value::Dictionary(d));
        let back = plist_from(&bytes).unwrap();
        assert_eq!(int_of(back.as_dictionary().unwrap().get("features")), Some(13264234843941620608));
    }
}
