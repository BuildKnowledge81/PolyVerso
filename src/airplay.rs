//! Talking to the Apple TV as an AirPlay client: discovery, PIN pairing,
//! pair-verify (encrypted control channel), `GET /info`, and the APValeria
//! `/command` that asks the TV to mirror its own screen back to us.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use plist::Value;

use crate::logln;
use crate::pairing::{ClientPairSetup, ClientPairVerify, Credentials};
use crate::rtsp::{plist_binary, RtspClient, AIRPLAY_UA};
use crate::util::app_file;

pub const AIRPLAY_PORT: u16 = 7000;
const PAIR_HEADERS: [(&str, &str); 3] = [
    ("User-Agent", AIRPLAY_UA),
    ("X-Apple-HKP", "3"),
    ("Content-Type", "application/octet-stream"),
];

// ------------------------------------------------------------ discovery ----

#[derive(Debug, Clone)]
pub struct AppleTv {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub model: String,
}

/// Scan the LAN (mDNS `_airplay._tcp`) for `seconds` and list what answered.
pub fn find_apple_tvs(seconds: u64) -> Result<Vec<AppleTv>> {
    let mdns = mdns_sd::ServiceDaemon::new().context("could not start network discovery (mDNS)")?;
    let rx = mdns.browse("_airplay._tcp.local.").context("could not browse for AirPlay devices")?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut found: BTreeMap<String, AppleTv> = BTreeMap::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(mdns_sd::ServiceEvent::ServiceResolved(info)) => {
                let full = info.get_fullname().to_string();
                let name = full.strip_suffix("._airplay._tcp.local.").unwrap_or(&full).to_string();
                let mut addrs: Vec<IpAddr> = info.get_addresses().iter().map(|a| a.to_ip_addr()).collect();
                addrs.sort_by_key(|a| (!a.is_ipv4(), a.to_string()));
                let Some(addr) = addrs.first() else { continue };
                let model = info.get_property_val_str("model").unwrap_or("").to_string();
                found.insert(
                    name.clone(),
                    AppleTv { name, address: addr.to_string(), port: info.get_port(), model },
                );
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let _ = mdns.stop_browse("_airplay._tcp.local.");
    let _ = mdns.shutdown();
    Ok(found.into_values().collect())
}

// ---------------------------------------------------------- saved pairs ----

/// `atv_creds.json`: `{ "<tv ip>": "<credentials>" }` (same file as the
/// Python build, so its pairings carry over).
pub fn load_creds() -> BTreeMap<String, String> {
    std::fs::read(app_file("atv_creds.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn save_creds(map: &BTreeMap<String, String>) -> Result<()> {
    let text = serde_json::to_string_pretty(map)?;
    std::fs::write(app_file("atv_creds.json"), text).context("could not save atv_creds.json")
}

// -------------------------------------------------------------- pairing ----

fn check(resp: &crate::rtsp::Response, what: &str) -> Result<()> {
    if resp.code >= 400 {
        bail!("{what} failed: the Apple TV answered {} {}", resp.code, resp.message);
    }
    Ok(())
}

/// PIN pairing. `pin_provider` is called once the TV shows the PIN (it may
/// block, e.g. waiting for the user to type it). Returns credentials.
pub async fn pair<F>(address: &str, pin_provider: F) -> Result<String>
where
    F: FnOnce() -> String + Send + 'static,
{
    logln!("\nConnecting to {address}:{AIRPLAY_PORT} ...");
    let mut conn = RtspClient::connect(address, AIRPLAY_PORT).await?;
    let mut setup = ClientPairSetup::new();
    logln!("Asking the TV to show the pairing PIN...");
    let r = conn.send_and_receive("POST", "/pair-pin-start", &PAIR_HEADERS, &[]).await?;
    check(&r, "pair-pin-start")?;
    let m2 = conn.send_and_receive("POST", "/pair-setup", &PAIR_HEADERS, &setup.m1()).await?;
    check(&m2, "pair-setup")?;

    let pin = tokio::task::spawn_blocking(pin_provider).await?;
    let pin = format!("{:0>4}", pin.trim());

    let m3 = setup.m3(&m2.body, &pin)?;
    let m4 = conn.send_and_receive("POST", "/pair-setup", &PAIR_HEADERS, &m3).await?;
    check(&m4, "pair-setup (proof)")?;
    setup.check_m4(&m4.body)?;
    let m6 = conn.send_and_receive("POST", "/pair-setup", &PAIR_HEADERS, &setup.m5("PolyVerso")).await?;
    check(&m6, "pair-setup (exchange)")?;
    let creds = setup.finish(&m6.body)?;
    conn.shutdown().await;
    logln!("Pairing succeeded.");
    Ok(creds.to_string())
}

/// Connect and run pair-verify; the returned client is encrypted.
pub async fn open_encrypted(address: &str, creds: &str) -> Result<RtspClient> {
    let creds = Credentials::parse(creds)?;
    let mut conn = RtspClient::connect(address, AIRPLAY_PORT).await?;
    let mut v = ClientPairVerify::new();
    let m2 = conn.send_and_receive("POST", "/pair-verify", &PAIR_HEADERS, &v.m1()).await?;
    check(&m2, "pair-verify")?;
    let m3 = v.m3(&creds, &m2.body)?;
    let m4 = conn.send_and_receive("POST", "/pair-verify", &PAIR_HEADERS, &m3).await?;
    check(&m4, "pair-verify (finish)")?;
    let (out_key, in_key) = v.control_keys()?;
    conn.enable_encryption(out_key, in_key);
    Ok(conn)
}

pub async fn fetch_tv_info(conn: &mut RtspClient) -> Result<Vec<u8>> {
    let r = conn
        .send_and_receive("GET", "/info", &[("User-Agent", AIRPLAY_UA), ("X-Apple-HKP", "3")], &[])
        .await?;
    check(&r, "GET /info")?;
    Ok(r.body)
}

// ------------------------------------------------- reverse-mirror ask ------

/// The APValeria `/command` body: "mirror your screen to me on `port`".
///
/// "Valeria" is Apple's AirPlay-to-Mac receiver feature; presenting the
/// params a Valeria-capable Mac sends is what makes the TV stream back. Only
/// the network port and three per-run identifiers change.
pub fn build_command(port: u16) -> Vec<u8> {
    let uid = || uuid::Uuid::new_v4().to_string().to_uppercase();
    let mut p = plist::Dictionary::new();
    let i = |v: i64| Value::Integer(v.into());
    p.insert("isGroupLeader".into(), Value::Boolean(false));
    p.insert("compressionTypes".into(), i(15));
    p.insert("IsValeria".into(), Value::Boolean(true));
    p.insert("groupID".into(), Value::String(uid()));
    p.insert("systemFlags".into(), i(516));
    p.insert("airTunesProtocolVersion".into(), i(65537));
    p.insert("deviceName".into(), Value::String("PolyVerso".into()));
    p.insert("rfc2617DigestAuthKey".into(), Value::Boolean(true));
    p.insert("accessControlLevelHK".into(), i(0));
    p.insert("accessControlType".into(), i(0));
    p.insert("metadataTypes".into(), i(7));
    p.insert("clientPID".into(), i(12345));
    p.insert("groupContainsDiscoverableLeader".into(), Value::Boolean(false));
    p.insert("protocolVersion".into(), Value::String("1.1".into()));
    p.insert("NetworkPort".into(), i(port as i64));
    p.insert("publicCUSystemPairingIdentity".into(), Value::String(uid()));
    p.insert("deviceID".into(), Value::String(uid()));
    p.insert("transportTypes".into(), Value::String("UDP".into()));
    p.insert("airPlayVersion".into(), Value::String("770.8.1".into()));
    p.insert("encryptionTypes".into(), i(41));
    p.insert("featuresEx".into(), Value::String("AMp/StBrbbb".into()));
    p.insert("deviceModel".into(), Value::String("MacBookAir10,1".into()));
    p.insert("accessoryType".into(), i(4));
    p.insert("features".into(), Value::Integer(13264234843941620608u64.into()));
    let mut top = plist::Dictionary::new();
    top.insert("type".into(), Value::String("APValeria".into()));
    top.insert("params".into(), Value::Dictionary(p));
    plist_binary(&Value::Dictionary(top))
}

pub async fn send_mirror_command(conn: &mut RtspClient, port: u16) -> Result<crate::rtsp::Response> {
    let body = build_command(port);
    conn.send_and_receive(
        "POST",
        "/command",
        &[
            ("User-Agent", AIRPLAY_UA),
            ("X-Apple-HKP", "3"),
            ("Content-Type", "application/x-apple-binary-plist"),
        ],
        &body,
    )
    .await
}
