//! Small crypto building blocks shared by pairing, the encrypted control
//! channel and the stream decoders.
//!
//! Everything here mirrors what the original Python build got from pyatv and
//! the `cryptography` package, byte for byte, so the Apple TV sees exactly the
//! same handshake it already accepts.

use anyhow::{anyhow, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha512;

/// HKDF-SHA512 with string salt/info, 32-byte output (pyatv's `hkdf_expand`).
pub fn hkdf_expand(salt: &str, info: &str, secret: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha512>::new(Some(salt.as_bytes()), secret);
    let mut out = [0u8; 32];
    hk.expand(info.as_bytes(), &mut out)
        .expect("32 bytes is a valid HKDF-SHA512 length");
    out
}

/// Plain HKDF-SHA512 with byte salt/info and arbitrary length (the stream-key
/// recipe from `mirror_decode.py`).
pub fn hkdf_sha512(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    type HmacSha512 = Hmac<Sha512>;
    let mut mac = <HmacSha512 as Mac>::new_from_slice(salt).expect("any key length");
    mac.update(ikm);
    let prk = mac.finalize().into_bytes();
    let mut okm = Vec::with_capacity(length + 64);
    let mut t: Vec<u8> = Vec::new();
    let mut i: u8 = 1;
    while okm.len() < length {
        let mut m = <HmacSha512 as Mac>::new_from_slice(&prk).expect("any key length");
        m.update(&t);
        m.update(info);
        m.update(&[i]);
        t = m.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&t);
        i = i.wrapping_add(1);
    }
    okm.truncate(length);
    okm
}

/// A 12-byte ChaCha20-Poly1305 nonce: 4 zero bytes then 8 bytes, as pyatv pads
/// short nonces such as `b"PV-Msg02"` or a little-endian counter.
pub fn nonce_from_8(eight: &[u8; 8]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(eight);
    n
}

pub fn nonce_counter(counter: u64) -> [u8; 12] {
    nonce_from_8(&counter.to_le_bytes())
}

pub fn nonce_label(label: &str) -> [u8; 12] {
    let b = label.as_bytes();
    let mut eight = [0u8; 8];
    eight.copy_from_slice(&b[..8]);
    nonce_from_8(&eight)
}

pub fn seal(key: &[u8], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let c = ChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    c.encrypt(nonce.into(), Payload { msg: plaintext, aad })
        .expect("encryption cannot fail")
}

pub fn open(key: &[u8], nonce: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let c = ChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("bad key length"))?;
    c.decrypt(nonce.into(), Payload { msg: ciphertext, aad })
        .map_err(|_| anyhow!("authentication failed"))
}

/// TLV8 as used by HomeKit/AirPlay pairing. Order is preserved; values longer
/// than 255 bytes are split into consecutive chunks with the same tag.
pub mod tlv8 {
    pub const METHOD: u8 = 0x00;
    pub const IDENTIFIER: u8 = 0x01;
    pub const SALT: u8 = 0x02;
    pub const PUBLIC_KEY: u8 = 0x03;
    pub const PROOF: u8 = 0x04;
    pub const ENCRYPTED_DATA: u8 = 0x05;
    pub const SEQ_NO: u8 = 0x06;
    pub const ERROR: u8 = 0x07;
    pub const SIGNATURE: u8 = 0x0A;
    pub const NAME: u8 = 0x11;

    pub fn write(items: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (tag, value) in items {
            for chunk in value.chunks(255) {
                out.push(*tag);
                out.push(chunk.len() as u8);
                out.extend_from_slice(chunk);
            }
        }
        out
    }

    /// Parse into (tag, value) pairs, merging consecutive chunks of one tag.
    pub fn read(data: &[u8]) -> Tlv {
        let mut items: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut pos = 0;
        while pos + 2 <= data.len() {
            let tag = data[pos];
            let len = data[pos + 1] as usize;
            let end = (pos + 2 + len).min(data.len());
            let value = &data[pos + 2..end];
            if let Some(existing) = items.iter_mut().find(|(t, _)| *t == tag) {
                existing.1.extend_from_slice(value);
            } else {
                items.push((tag, value.to_vec()));
            }
            pos += 2 + len;
        }
        Tlv(items)
    }

    #[derive(Debug, Clone)]
    pub struct Tlv(pub Vec<(u8, Vec<u8>)>);

    impl Tlv {
        pub fn get(&self, tag: u8) -> Option<&[u8]> {
            self.0.iter().find(|(t, _)| *t == tag).map(|(_, v)| v.as_slice())
        }
        pub fn need(&self, tag: u8) -> anyhow::Result<&[u8]> {
            self.get(tag)
                .ok_or_else(|| anyhow::anyhow!("pairing message is missing TLV tag {tag:#04x}"))
        }
    }
}

/// HAP-over-IP framing for the encrypted AirPlay control channel: 1024-byte
/// frames, each `len(2, LE) || ChaCha20-Poly1305(frame, aad = len) || tag`,
/// with independent little-endian counters per direction.
pub struct HapSession {
    out_key: [u8; 32],
    in_key: [u8; 32],
    out_counter: u64,
    in_counter: u64,
    pending: Vec<u8>,
}

impl HapSession {
    pub const FRAME_LENGTH: usize = 1024;
    const TAG: usize = 16;

    pub fn new(out_key: [u8; 32], in_key: [u8; 32]) -> Self {
        Self { out_key, in_key, out_counter: 0, in_counter: 0, pending: Vec::new() }
    }

    pub fn encrypt(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 64);
        for frame in data.chunks(Self::FRAME_LENGTH) {
            let len = (frame.len() as u16).to_le_bytes();
            let ct = seal(&self.out_key, &nonce_counter(self.out_counter), frame, &len);
            self.out_counter += 1;
            out.extend_from_slice(&len);
            out.extend_from_slice(&ct);
        }
        out
    }

    /// Feed raw bytes; returns every complete decrypted frame so far.
    pub fn decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.pending.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.pending.len() < 2 {
                break;
            }
            let len = u16::from_le_bytes([self.pending[0], self.pending[1]]) as usize;
            let block = len + Self::TAG;
            if self.pending.len() < 2 + block {
                break;
            }
            let aad = [self.pending[0], self.pending[1]];
            let pt = open(&self.in_key, &nonce_counter(self.in_counter), &self.pending[2..2 + block], &aad)?;
            self.in_counter += 1;
            out.extend_from_slice(&pt);
            self.pending.drain(..2 + block);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tlv_roundtrip_with_long_value() {
        let long = vec![7u8; 600];
        let bytes = tlv8::write(&[(tlv8::SEQ_NO, &[1]), (tlv8::PUBLIC_KEY, &long)]);
        let t = tlv8::read(&bytes);
        assert_eq!(t.get(tlv8::SEQ_NO).unwrap(), &[1]);
        assert_eq!(t.get(tlv8::PUBLIC_KEY).unwrap(), long.as_slice());
    }

    #[test]
    fn hap_session_roundtrip() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let mut tx = HapSession::new(a, b);
        let mut rx = HapSession::new(b, a);
        let msg = vec![42u8; 3000];
        let wire = tx.encrypt(&msg);
        let (p1, p2) = wire.split_at(1500);
        let mut got = rx.decrypt(p1).unwrap();
        got.extend(rx.decrypt(p2).unwrap());
        assert_eq!(got, msg);
    }
}
