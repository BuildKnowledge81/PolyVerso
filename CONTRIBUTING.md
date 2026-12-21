# Contributing to PolyVerso

Thanks for your interest! PolyVerso is a reverse‑engineering / interoperability
project for **your own** Apple TV. Please keep contributions in that spirit — it
is not, and will not become, a DRM‑circumvention tool.

## Dev setup

```bash
git clone https://github.com/BuildKnowledge81/PolyVerso.git
cd PolyVerso
cargo test                     # decoder + pairing tests (no Apple TV needed)
cargo build --release          # PolyVerso.exe (window) + polyverso-cli.exe (console)
```

Plus ffmpeg on PATH for .mp4 / audio / live view / screenshots. You need a real
Apple TV on your LAN to exercise the full path; the decoders can be tested
offline against a saved `mirror_stream.bin` + `atv_secrets.json` with
`polyverso-cli decode`. You can also cross-compile the Windows build from Linux
(`rustup target add x86_64-pc-windows-gnu`, install mingw-w64, then
`cargo build --release --target x86_64-pc-windows-gnu`; that build needs
`WebView2Loader.dll` next to `PolyVerso.exe`, the MSVC build does not).

## Architecture at a glance

| Layer | File | Responsibility |
|---|---|---|
| Discovery + pairing | `src/airplay.rs`, `src/pairing.rs` | mDNS scan, HAP PIN pairing (SRP‑6a, Ed25519, X25519) in both roles (device appears as **PolyVerso**). |
| Trigger | `src/airplay.rs` | Builds/sends the `APValeria` `/command` that starts reverse mirroring. |
| Session | `src/receiver.rs`, `src/session.rs` | Acts as the AirPlay receiver: answers `/info`, `SETUP`, `RECORD`; captures the TCP video stream and UDP audio; drives live decode + mux. |
| Video decode | `src/mirror_decode.rs` | HKDF‑SHA512 key derivation, ChaCha20‑Poly1305, avcC/hvcC → Annex‑B, codec auto‑detect. **This is the verified core.** |
| Audio decode | `src/audio_decode.rs` | AAC‑ELD decrypt, RFC‑2198 de‑redundancy, minimal MP4 muxer. |
| Front‑ends | `src/gui.rs` + `assets/ui.html`, `src/bin/cli.rs` | Window and console apps. |
| Reference | `python/` | The original Python version the port was checked against. |

The crypto is **self‑verifying** (Poly1305 tags), so when hacking on the decoders
you'll know immediately if a change breaks a key/nonce/AAD assumption — frames
simply stop authenticating, and `cargo test` fails.

## Good first areas

- **Audio stability** — the big one. Audio decrypts correctly, but the Apple TV
  tears the mirror down after a few seconds because we accept its
  `MediaDataControl` channel without speaking its control protocol back. Decrypt
  that channel (HKDF with the `encryptionSeed`) and answer its `strt`/`anch`/`fshb`
  commands to keep the stream alive.
- **A "gentle" low‑bitrate mirror mode** to reduce Wi‑Fi contention.
- **Hardware reports** — run the Rust build against your Apple TV and share the
  `atv_capture.txt` log if anything fails (remove anything you consider private first).

## Guidelines

- Keep dependencies minimal and justified (see the README's dependency table).
- Never commit key material or captures — `.gitignore` already blocks
  `atv_creds.json`, `atv_secrets.json`, `*.bin`, `captures/`, etc. Double‑check
  before pushing.
- Match the existing style; keep comments explaining *why*, not just *what*.
