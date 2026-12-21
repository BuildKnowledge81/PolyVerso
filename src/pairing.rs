//! HomeKit-style (HAP) pairing used by AirPlay 2, in both roles:
//!
//! * **client** — the PC pairs with the Apple TV with the PIN the TV shows,
//!   then runs pair-verify on every connection to get the encrypted channel;
//! * **receiver** — when the TV connects back to mirror its screen, it pairs
//!   with the PC (PIN 1111) and runs pair-verify the other way round.
//!
//! The SRP-6a arithmetic deliberately reproduces `srptools` 1.0.1 (what the
//! Python build used through pyatv), including its habit of hashing numbers
//! with leading zero bytes dropped, so both sides agree with the Apple TV
//! exactly as before.

use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use num_bigint::BigUint;
use rand::RngCore;
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

use crate::crypto::{hkdf_expand, nonce_label, open, seal, tlv8};

// ---------------------------------------------------------------- SRP ------

const PRIME_3072_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
);
const SRP_USER: &str = "Pair-Setup";

struct Srp {
    n: BigUint,
    g: BigUint,
    k: BigUint,
}

/// Minimal big-endian bytes (srptools `int_to_bytes`: zero becomes one 0x00).
fn ib(v: &BigUint) -> Vec<u8> {
    v.to_bytes_be()
}

fn h(parts: &[&[u8]]) -> Vec<u8> {
    let mut d = Sha512::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().to_vec()
}

fn hint(parts: &[&[u8]]) -> BigUint {
    BigUint::from_bytes_be(&h(parts))
}

impl Srp {
    fn new() -> Self {
        let n = BigUint::parse_bytes(PRIME_3072_HEX.as_bytes(), 16).expect("valid prime");
        let g = BigUint::from(5u32);
        let mut s = Srp { n, g, k: BigUint::default() };
        s.k = hint(&[&ib(&s.n), &s.pad(&s.g)]);
        s
    }
    fn pad(&self, v: &BigUint) -> Vec<u8> {
        let len = ib(&self.n).len();
        let raw = ib(v);
        let mut out = vec![0u8; len.saturating_sub(raw.len())];
        out.extend_from_slice(&raw);
        out
    }
    /// x = H(s | H(I ":" P))
    fn password_hash(&self, salt: &[u8], pin: &str) -> BigUint {
        let inner = h(&[format!("{SRP_USER}:{pin}").as_bytes()]);
        hint(&[salt, &inner])
    }
    /// u = H(PAD(A) | PAD(B))
    fn u(&self, a_pub: &BigUint, b_pub: &BigUint) -> BigUint {
        hint(&[&self.pad(a_pub), &self.pad(b_pub)])
    }
    /// M = H(H(N) xor H(g) | H(I) | s | A | B | K), every number minimal-length.
    fn proof(&self, key: &[u8], salt: &[u8], a_pub: &BigUint, b_pub: &BigUint) -> Vec<u8> {
        let hn = hint(&[&ib(&self.n)]);
        let hg = hint(&[&ib(&self.g)]);
        let hu = hint(&[SRP_USER.as_bytes()]);
        h(&[&ib(&(hn ^ hg)), &ib(&hu), salt, &ib(a_pub), &ib(b_pub), key])
    }
    /// H(A | M | K)
    fn proof_hash(&self, key: &[u8], m: &[u8], a_pub: &BigUint) -> Vec<u8> {
        h(&[&ib(a_pub), m, key])
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

fn sign_key(seed: &[u8]) -> Result<SigningKey> {
    let seed: [u8; 32] = seed.try_into().map_err(|_| anyhow!("signing key must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// OPACK encoding of `{"name": name}` (the optional display-name TLV).
fn opack_name(name: &str) -> Vec<u8> {
    fn s(v: &str) -> Vec<u8> {
        let b = v.as_bytes();
        let mut out = if b.len() <= 0x20 {
            vec![0x40 + b.len() as u8]
        } else {
            vec![0x61, b.len().min(255) as u8]
        };
        out.extend_from_slice(&b[..b.len().min(255)]);
        out
    }
    let mut out = vec![0xE1];
    out.extend(s("name"));
    out.extend(s(name));
    out
}

// -------------------------------------------------------- credentials ------

/// A saved pairing with one Apple TV. Stored as
/// `ltpk:ltsk:atv_id:client_id` (hex), the same format the Python build wrote
/// to `atv_creds.json`, so existing pairings keep working.
#[derive(Clone, Debug)]
pub struct Credentials {
    pub ltpk: Vec<u8>,
    pub ltsk: Vec<u8>,
    pub atv_id: Vec<u8>,
    pub client_id: Vec<u8>,
}

impl Credentials {
    pub fn parse(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.trim().split(':').collect();
        if parts.len() != 4 {
            bail!("saved pairing is not in the expected format");
        }
        Ok(Credentials {
            ltpk: hex::decode(parts[0])?,
            ltsk: hex::decode(parts[1])?,
            atv_id: hex::decode(parts[2])?,
            client_id: hex::decode(parts[3])?,
        })
    }
}

impl std::fmt::Display for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}:{}",
            hex::encode(&self.ltpk),
            hex::encode(&self.ltsk),
            hex::encode(&self.atv_id),
            hex::encode(&self.client_id)
        )
    }
}

// ------------------------------------------------- client: pair-setup ------

/// PC → Apple TV pair-setup (the TV shows a PIN, the user types it here).
pub struct ClientPairSetup {
    srp: Srp,
    signing: SigningKey,
    pairing_id: Vec<u8>,
    srp_key: Vec<u8>,
    session_key: [u8; 32],
}

impl Default for ClientPairSetup {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientPairSetup {
    pub fn new() -> Self {
        ClientPairSetup {
            srp: Srp::new(),
            signing: SigningKey::from_bytes(&random_bytes::<32>()),
            pairing_id: uuid::Uuid::new_v4().to_string().into_bytes(),
            srp_key: Vec::new(),
            session_key: [0; 32],
        }
    }

    pub fn m1(&self) -> Vec<u8> {
        tlv8::write(&[(tlv8::METHOD, &[0]), (tlv8::SEQ_NO, &[1])])
    }

    /// Takes the TV's M2 (salt + B) and the PIN; returns the M3 body.
    pub fn m3(&mut self, m2: &[u8], pin: &str) -> Result<Vec<u8>> {
        let t = tlv8::read(m2);
        if let Some(e) = t.get(tlv8::ERROR) {
            bail!("the Apple TV refused to start pairing (error {e:?})");
        }
        let salt = t.need(tlv8::SALT)?.to_vec();
        let b_pub = BigUint::from_bytes_be(t.need(tlv8::PUBLIC_KEY)?);
        let srp = &self.srp;
        if (&b_pub % &srp.n) == BigUint::default() {
            bail!("the Apple TV sent an invalid SRP public key");
        }
        let a = BigUint::from_bytes_be(&self.signing.to_bytes());
        let a_pub = srp.g.modpow(&a, &srp.n);
        let x = srp.password_hash(&salt, pin);
        let v = srp.g.modpow(&x, &srp.n);
        let u = srp.u(&a_pub, &b_pub);
        let kv = (&srp.k * &v) % &srp.n;
        let base = ((&b_pub % &srp.n) + &srp.n - kv) % &srp.n;
        let s = base.modpow(&(&a + &u * &x), &srp.n);
        let key = h(&[&ib(&s)]);
        let m = srp.proof(&key, &salt, &a_pub, &b_pub);
        self.session_key = hkdf_expand("Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info", &key);
        self.srp_key = key;
        Ok(tlv8::write(&[
            (tlv8::SEQ_NO, &[3]),
            (tlv8::PUBLIC_KEY, &ib(&a_pub)),
            (tlv8::PROOF, &m),
        ]))
    }
}

impl ClientPairSetup {
    /// Check the TV's M4 (proof) for an error such as a wrong PIN.
    pub fn check_m4(&self, m4: &[u8]) -> Result<()> {
        let t = tlv8::read(m4);
        if t.get(tlv8::ERROR).is_some() {
            bail!("wrong PIN (the Apple TV rejected the pairing proof)");
        }
        Ok(())
    }

    pub fn m5(&self, display_name: &str) -> Vec<u8> {
        let key = &self.srp_key;
        let ios_device_x = hkdf_expand(
            "Pair-Setup-Controller-Sign-Salt",
            "Pair-Setup-Controller-Sign-Info",
            key,
        );
        let public = self.signing.verifying_key().to_bytes();
        let mut info = ios_device_x.to_vec();
        info.extend_from_slice(&self.pairing_id);
        info.extend_from_slice(&public);
        let sig = self.signing.sign(&info).to_bytes();
        let name = opack_name(display_name);
        let inner = tlv8::write(&[
            (tlv8::IDENTIFIER, &self.pairing_id),
            (tlv8::PUBLIC_KEY, &public),
            (tlv8::SIGNATURE, &sig),
            (tlv8::NAME, &name),
        ]);
        let enc = seal(&self.session_key, &nonce_label("PS-Msg05"), &inner, &[]);
        tlv8::write(&[(tlv8::SEQ_NO, &[5]), (tlv8::ENCRYPTED_DATA, &enc)])
    }

    pub fn finish(&self, m6: &[u8]) -> Result<Credentials> {
        let t = tlv8::read(m6);
        if t.get(tlv8::ERROR).is_some() {
            bail!("the Apple TV rejected the pairing (wrong PIN?)");
        }
        let enc = t.need(tlv8::ENCRYPTED_DATA)?;
        let plain = open(&self.session_key, &nonce_label("PS-Msg06"), enc, &[])
            .context("could not decrypt the Apple TV's pairing reply")?;
        let inner = tlv8::read(&plain);
        Ok(Credentials {
            ltpk: inner.need(tlv8::PUBLIC_KEY)?.to_vec(),
            ltsk: self.signing.to_bytes().to_vec(),
            atv_id: inner.need(tlv8::IDENTIFIER)?.to_vec(),
            client_id: self.pairing_id.clone(),
        })
    }
}

// ------------------------------------------------ client: pair-verify ------

/// PC → Apple TV pair-verify with a saved pairing; yields the control keys.
pub struct ClientPairVerify {
    secret: StaticSecret,
    public: [u8; 32],
    shared: Option<[u8; 32]>,
}

impl Default for ClientPairVerify {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientPairVerify {
    pub fn new() -> Self {
        let secret = StaticSecret::from(random_bytes::<32>());
        let public = XPublic::from(&secret).to_bytes();
        ClientPairVerify { secret, public, shared: None }
    }

    pub fn m1(&self) -> Vec<u8> {
        tlv8::write(&[(tlv8::SEQ_NO, &[1]), (tlv8::PUBLIC_KEY, &self.public)])
    }

    pub fn m3(&mut self, creds: &Credentials, m2: &[u8]) -> Result<Vec<u8>> {
        let t = tlv8::read(m2);
        if t.get(tlv8::ERROR).is_some() {
            bail!("the Apple TV rejected pair-verify (the saved pairing may be stale)");
        }
        let tv_pub: [u8; 32] = t
            .need(tlv8::PUBLIC_KEY)?
            .try_into()
            .map_err(|_| anyhow!("bad pair-verify public key"))?;
        let encrypted = t.need(tlv8::ENCRYPTED_DATA)?;
        let shared = self.secret.diffie_hellman(&XPublic::from(tv_pub)).to_bytes();
        let session_key = hkdf_expand("Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info", &shared);
        let inner = tlv8::read(
            &open(&session_key, &nonce_label("PV-Msg02"), encrypted, &[])
                .context("pair-verify: could not decrypt the Apple TV's reply")?,
        );
        let identifier = inner.need(tlv8::IDENTIFIER)?;
        let signature = inner.need(tlv8::SIGNATURE)?;
        if identifier != creds.atv_id.as_slice() {
            bail!("pair-verify: incorrect device response (a different Apple TV?)");
        }
        let mut info = tv_pub.to_vec();
        info.extend_from_slice(identifier);
        info.extend_from_slice(&self.public);
        let ltpk: [u8; 32] = creds
            .ltpk
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("saved pairing has a bad public key"))?;
        VerifyingKey::from_bytes(&ltpk)?
            .verify(&info, &Signature::from_slice(signature)?)
            .map_err(|_| anyhow!("pair-verify: signature error"))?;

        let mut dev_info = self.public.to_vec();
        dev_info.extend_from_slice(&creds.client_id);
        dev_info.extend_from_slice(&tv_pub);
        let sig = sign_key(&creds.ltsk)?.sign(&dev_info).to_bytes();
        let inner = tlv8::write(&[(tlv8::IDENTIFIER, &creds.client_id), (tlv8::SIGNATURE, &sig)]);
        let enc = seal(&session_key, &nonce_label("PV-Msg03"), &inner, &[]);
        self.shared = Some(shared);
        Ok(tlv8::write(&[(tlv8::SEQ_NO, &[3]), (tlv8::ENCRYPTED_DATA, &enc)]))
    }

    /// (output_key, input_key) for the encrypted control channel.
    pub fn control_keys(&self) -> Result<([u8; 32], [u8; 32])> {
        let shared = self.shared.ok_or_else(|| anyhow!("pair-verify not finished"))?;
        Ok((
            hkdf_expand("Control-Salt", "Control-Write-Encryption-Key", &shared),
            hkdf_expand("Control-Salt", "Control-Read-Encryption-Key", &shared),
        ))
    }
}

// ---------------------------------------------------- receiver side --------

/// The receiver's fixed identity. These are the same constants pyatv's
/// server used, so an Apple TV that already trusts the Python build trusts
/// this one too.
pub const SERVER_IDENTIFIER: &str = "5D797FD3-3538-427E-A47B-A32FC6CF3A6A";
const SERVER_SEED: [u8; 32] = [0xAA; 32];

pub struct ReceiverAuth {
    pub pin: u32,
    pub unique_id: Vec<u8>,
    signing: SigningKey,
    verify_secret: StaticSecret,
    srp: Srp,
    srp_salt: Vec<u8>,
    srp_verifier: BigUint,
    srp_b_pub: BigUint,
    srp_key: Vec<u8>,
    /// X25519 secret from the latest pair-verify: what the streams are keyed with.
    pub shared_key: Option<[u8; 32]>,
    pub input_key: Option<[u8; 32]>,
    pub output_key: Option<[u8; 32]>,
}

pub enum ReceiverEvent {
    /// Encryption must be switched on (output_key, input_key).
    EnableEncryption([u8; 32], [u8; 32]),
}

impl ReceiverAuth {
    pub fn new(pin: u32) -> Self {
        ReceiverAuth {
            pin,
            unique_id: SERVER_IDENTIFIER.as_bytes().to_vec(),
            signing: SigningKey::from_bytes(&SERVER_SEED),
            verify_secret: StaticSecret::from(SERVER_SEED),
            srp: Srp::new(),
            srp_salt: Vec::new(),
            srp_verifier: BigUint::default(),
            srp_b_pub: BigUint::default(),
            srp_key: Vec::new(),
            shared_key: None,
            input_key: None,
            output_key: None,
        }
    }

    /// Ed25519 public key advertised as `pk` in /info.
    pub fn auth_pub(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Handle one pair-setup message. `transient` selects HKP 4 behaviour.
    pub fn pair_setup(&mut self, body: &[u8], transient: bool) -> Result<(Vec<u8>, Option<ReceiverEvent>)> {
        let t = tlv8::read(body);
        let seq = t.need(tlv8::SEQ_NO)?.first().copied().unwrap_or(0);
        match seq {
            1 => {
                let pin = if transient { "3939".to_string() } else { self.pin.to_string() };
                let mut salt = random_bytes::<16>();
                if salt[0] == 0 {
                    salt[0] = 1;
                }
                self.srp_salt = salt.to_vec();
                let x = self.srp.password_hash(&self.srp_salt, &pin);
                self.srp_verifier = self.srp.g.modpow(&x, &self.srp.n);
                let b = BigUint::from_bytes_be(&SERVER_SEED);
                self.srp_b_pub = ((&self.srp.k * &self.srp_verifier) + self.srp.g.modpow(&b, &self.srp.n))
                    % &self.srp.n;
                Ok((
                    tlv8::write(&[
                        (tlv8::SEQ_NO, &[2]),
                        (tlv8::SALT, &self.srp_salt),
                        (tlv8::PUBLIC_KEY, &ib(&self.srp_b_pub)),
                    ]),
                    None,
                ))
            }
            3 => {
                let srp = &self.srp;
                let a_pub = BigUint::from_bytes_be(t.need(tlv8::PUBLIC_KEY)?);
                if (&a_pub % &srp.n) == BigUint::default() {
                    bail!("invalid SRP public key from the Apple TV");
                }
                let u = srp.u(&a_pub, &self.srp_b_pub);
                let b = BigUint::from_bytes_be(&SERVER_SEED);
                let s = (&a_pub * self.srp_verifier.modpow(&u, &srp.n)).modpow(&b, &srp.n);
                let key = h(&[&ib(&s)]);
                let m = srp.proof(&key, &self.srp_salt, &a_pub, &self.srp_b_pub);
                let ok = t.get(tlv8::PROOF) == Some(m.as_slice());
                let reply = if ok {
                    let hamk = srp.proof_hash(&key, &m, &a_pub);
                    tlv8::write(&[(tlv8::PROOF, &hamk), (tlv8::SEQ_NO, &[4])])
                } else {
                    tlv8::write(&[(tlv8::ERROR, &[2]), (tlv8::SEQ_NO, &[4])])
                };
                self.srp_key = key.clone();
                let mut event = None;
                if transient {
                    self.shared_key = Some(key[..32].try_into().unwrap_or([0; 32]));
                    let input = hkdf_expand("Control-Salt", "Control-Write-Encryption-Key", &key);
                    let output = hkdf_expand("Control-Salt", "Control-Read-Encryption-Key", &key);
                    self.input_key = Some(input);
                    self.output_key = Some(output);
                    event = Some(ReceiverEvent::EnableEncryption(output, input));
                }
                Ok((reply, event))
            }
            5 => {
                let session_key = hkdf_expand("Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info", &self.srp_key);
                let acc_x = hkdf_expand(
                    "Pair-Setup-Accessory-Sign-Salt",
                    "Pair-Setup-Accessory-Sign-Info",
                    &self.srp_key,
                );
                // The TV's own identity (M5 contents) is not needed by us.
                let _ = open(&session_key, &nonce_label("PS-Msg05"), t.need(tlv8::ENCRYPTED_DATA)?, &[]);
                let pubkey = self.auth_pub();
                let mut info = acc_x.to_vec();
                info.extend_from_slice(&self.unique_id);
                info.extend_from_slice(&pubkey);
                let sig = self.signing.sign(&info).to_bytes();
                let inner = tlv8::write(&[
                    (tlv8::IDENTIFIER, &self.unique_id),
                    (tlv8::PUBLIC_KEY, &pubkey),
                    (tlv8::SIGNATURE, &sig),
                ]);
                let enc = seal(&session_key, &nonce_label("PS-Msg06"), &inner, &[]);
                Ok((tlv8::write(&[(tlv8::SEQ_NO, &[6]), (tlv8::ENCRYPTED_DATA, &enc)]), None))
            }
            other => bail!("unexpected pair-setup step M{other}"),
        }
    }

    /// Handle one pair-verify message from the TV.
    pub fn pair_verify(&mut self, body: &[u8]) -> Result<(Vec<u8>, Option<ReceiverEvent>)> {
        let t = tlv8::read(body);
        let seq = t.need(tlv8::SEQ_NO)?.first().copied().unwrap_or(0);
        match seq {
            1 => {
                let client_pub: [u8; 32] = t
                    .need(tlv8::PUBLIC_KEY)?
                    .try_into()
                    .map_err(|_| anyhow!("bad pair-verify public key"))?;
                let server_pub = XPublic::from(&self.verify_secret).to_bytes();
                let shared = self.verify_secret.diffie_hellman(&XPublic::from(client_pub)).to_bytes();
                let session_key = hkdf_expand("Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info", &shared);
                let mut info = server_pub.to_vec();
                info.extend_from_slice(&self.unique_id);
                info.extend_from_slice(&client_pub);
                let sig = self.signing.sign(&info).to_bytes();
                let inner = tlv8::write(&[(tlv8::IDENTIFIER, &self.unique_id), (tlv8::SIGNATURE, &sig)]);
                let enc = seal(&session_key, &nonce_label("PV-Msg02"), &inner, &[]);
                self.shared_key = Some(shared);
                self.input_key = Some(hkdf_expand("Control-Salt", "Control-Write-Encryption-Key", &shared));
                self.output_key = Some(hkdf_expand("Control-Salt", "Control-Read-Encryption-Key", &shared));
                Ok((
                    tlv8::write(&[
                        (tlv8::SEQ_NO, &[2]),
                        (tlv8::PUBLIC_KEY, &server_pub),
                        (tlv8::ENCRYPTED_DATA, &enc),
                    ]),
                    None,
                ))
            }
            3 => {
                let (o, i) = (
                    self.output_key.ok_or_else(|| anyhow!("pair-verify M3 before M1"))?,
                    self.input_key.ok_or_else(|| anyhow!("pair-verify M3 before M1"))?,
                );
                Ok((tlv8::write(&[(tlv8::SEQ_NO, &[4])]), Some(ReceiverEvent::EnableEncryption(o, i))))
            }
            other => bail!("unexpected pair-verify step M{other}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Our client pairs with our receiver, then pair-verifies with the result.
    #[test]
    fn client_and_receiver_agree() {
        let mut rx = ReceiverAuth::new(1111);
        let mut cl = ClientPairSetup::new();
        let (m2, _) = rx.pair_setup(&cl.m1(), false).unwrap();
        let m3 = cl.m3(&m2, "1111").unwrap();
        let (m4, _) = rx.pair_setup(&m3, false).unwrap();
        cl.check_m4(&m4).unwrap();
        let (m6, _) = rx.pair_setup(&cl.m5("PolyVerso"), false).unwrap();
        let creds = cl.finish(&m6).unwrap();
        assert_eq!(creds.atv_id, SERVER_IDENTIFIER.as_bytes());

        let mut v = ClientPairVerify::new();
        let (m2, _) = rx.pair_verify(&v.m1()).unwrap();
        let m3 = v.m3(&creds, &m2).unwrap();
        let (_, ev) = rx.pair_verify(&m3).unwrap();
        let (out, inp) = v.control_keys().unwrap();
        match ev {
            Some(ReceiverEvent::EnableEncryption(o, i)) => {
                // Client's output key is the receiver's input key and vice versa.
                assert_eq!(out, i);
                assert_eq!(inp, o);
            }
            None => panic!("no encryption event"),
        }
        let parsed = Credentials::parse(&creds.to_string()).unwrap();
        assert_eq!(parsed.ltsk, creds.ltsk);
    }

    #[test]
    fn wrong_pin_is_rejected() {
        let mut rx = ReceiverAuth::new(1111);
        let mut cl = ClientPairSetup::new();
        let (m2, _) = rx.pair_setup(&cl.m1(), false).unwrap();
        let m3 = cl.m3(&m2, "2222").unwrap();
        let (m4, _) = rx.pair_setup(&m3, false).unwrap();
        assert!(cl.check_m4(&m4).is_err());
    }
}
