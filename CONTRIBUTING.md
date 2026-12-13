# Contributing to PolyVerso

Thanks for your interest! PolyVerso is a reverse‑engineering / interoperability
project for **your own** Apple TV. Please keep contributions in that spirit — it
is not, and will not become, a DRM‑circumvention tool.

## Dev setup

```bash
git clone https://github.com/BuildKnowledge81/PolyVerso.git
cd PolyVerso
pip install -r requirements.txt     # cryptography, pyatv, srptools==1.0.1, pywebview
# plus ffmpeg on PATH for .mp4 / audio / live view / screenshots
```

Run the console flow with `py record.py` or the GUI with `py gui.py`. You need a
real Apple TV on your LAN to exercise the full path; the decoders can be tested
offline against a saved `mirror_stream.bin` + `atv_secrets.json` via
`py decode_capture.py`.

## Architecture at a glance

| Layer | File | Responsibility |
|---|---|---|
| Discovery + pairing | `atv_trigger.py` | mDNS scan, HAP PIN pairing (device appears as **PolyVerso**). |
| Trigger | `atv_mirror.py` | Builds/sends the `APValeria` `/command` that starts reverse mirroring. |
| Session | `atv_receiver.py` | Acts as the AirPlay receiver: answers `/info`, `SETUP`, `RECORD`; captures the TCP video stream and UDP audio; drives live decode + mux. |
| Video decode | `mirror_decode.py` | HKDF‑SHA512 key derivation, ChaCha20‑Poly1305, avcC/hvcC → Annex‑B, codec auto‑detect. **This is the verified core.** |
| Audio decode | `audio_decode.py` | AAC‑ELD decrypt, RFC‑2198 de‑redundancy, minimal MP4 muxer. |
| Front‑ends | `gui.py` + `ui.html`, `record.py` | Window and console UIs. |

The crypto is **self‑verifying** (Poly1305 tags), so when hacking on the decoders
you'll know immediately if a change breaks a key/nonce/AAD assumption — frames
simply stop authenticating.

## Good first areas

- **Audio stability** — the big one. Audio decrypts correctly, but the Apple TV
  tears the mirror down after a few seconds because we accept its
  `MediaDataControl` channel without speaking its control protocol back. Decrypt
  that channel (HKDF with the `encryptionSeed`) and answer its `strt`/`anch`/`fshb`
  commands to keep the stream alive.
- **A "gentle" low‑bitrate mirror mode** to reduce Wi‑Fi contention.
- **Packaging** a standalone `.exe` (PyInstaller).

## Guidelines

- Keep dependencies minimal and justified (see the README's dependency table).
- Never commit key material or captures — `.gitignore` already blocks
  `atv_creds.json`, `atv_secrets.json`, `*.bin`, `captures/`, etc. Double‑check
  before pushing.
- Match the existing style; keep comments explaining *why*, not just *what*.
