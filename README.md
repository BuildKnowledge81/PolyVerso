# PolyVerso

**Mirror your own Apple TV's screen to a Windows PC and record it — as two small
native Windows apps written in Rust.** No Mac, no jailbreak, no FairPlay key
extraction, no capture card, no Python install.

> **Status:** this is a full Rust rewrite of the original Python project (kept in
> [`python/`](python/)). Recording and the live view have been confirmed on a real
> Apple TV, and every build is also tested end to end on Windows against a
> simulated Apple TV. If something fails on your hardware, the `atv_capture.txt`
> log next to the app shows where.

> **Video works great; audio is not working yet.** The audio *decryption* has
> been figured out, but enabling it currently makes the Apple TV drop the mirror
> after a few seconds, so it isn't a usable feature — see
> [Audio — not working yet](#audio--not-working-yet). Everything below is about
> **video**, which is solid.

*The name is a wink at what it does: **Poly**1305 (the cipher authentication the
project reverse‑engineered) + **verso** (Latin for the reverse/back side of a page)
— i.e. the Poly1305‑secured **reverse** mirror. On the Apple TV it pairs and
appears as **PolyVerso**.*

---

## What it is

PolyVerso turns a Windows PC into an AirPlay‑2 **receiver** and then does something
most tools don't: it asks the Apple TV to **mirror its own screen back to the PC**
(the "Valeria" / `canRecordScreenStream` flow that modern screen‑recorder apps
use), captures the encrypted H.264/HEVC video stream, **decrypts it in real
time**, and saves a normal `.mp4`. (Audio is a separate, still‑unfinished effort —
see below.)

Everything runs locally on your LAN. Nothing is uploaded anywhere.

> ### ⚖️ Scope — your own hardware
> This is an interoperability / reverse‑engineering project for **devices you
> own and can pair with** (you physically approve the pairing on the TV with a
> PIN). It records what the Apple TV draws to **its own** screen. It is **not** a
> DRM‑removal tool and does not defeat FairPlay — protected apps (Netflix, etc.)
> render black, exactly as they do for any screen recorder.

---

## Why this is interesting

The modern AirPlay‑2 reverse‑mirror stream is **fully encrypted** and Apple
publishes no spec for it. The hard part — and the thing this project actually
solved — was working out the encryption from scratch:

- **Video** is `ChaCha20‑Poly1305`, keyed by `HKDF‑SHA512` from the pair‑verify
  shared secret and the stream's connection id. No FairPlay key is ever sent.
- **Audio** (AAC‑ELD) turned out to use the *same* key recipe (with the audio
  stream id), and the raw packets **do** decrypt and authenticate — but it isn't a
  working feature yet: the Apple TV only sends audio after the receiver answers a
  separate **`MediaDataControl`** channel, and we don't yet speak that channel's
  control protocol, so the TV tears the mirror down after a few seconds.

The video decode was reverse‑engineered against a real Apple TV and is
**self‑verifying**: every frame's Poly1305 authentication tag must check out, so a
correct decode is provably correct.

---

## Features

| | |
|---|---|
| 🎥 **Video capture** | Live decrypt to `.mp4` — H.264 up to 1080p, **HEVC at 4K**. |
| 🔇 **Audio** | **Not working yet.** Decryption is solved, but it drops the mirror — see [Audio — not working yet](#audio--not-working-yet). |
| 👁 **Live view** | Watch the TV on your PC *while* recording. PolyVerso decodes H.264 itself and its own window shows each frame the moment it arrives (~15–20 ms in testing, no drift, and the newest frame shows even when the screen goes still). At 4K (HEVC) it goes through ffmpeg and is a little slower. The log reports how long frames take to get from the TV to your PC (`[latency]` lines). |
| 📸 **Screenshots** | One‑click PNG of the current frame while recording. |
| 🪟 **Native apps** | A clean window (`PolyVerso.exe`) *and* a console version (`polyverso-cli.exe`). |
| ⏱ **True timing** | Frame rate is read from the stream's NTP timestamps, so playback speed is correct. |

---

## Screenshot

![The PolyVerso window](docs/screenshot.png)

---

## How it works (end to end)

```
   WINDOWS PC (PolyVerso)                              APPLE TV
   ────────────────────                              ────────
 1 │ mDNS: "any Apple TVs?"  ───────────────────▶   discover (mDNS)          
   │ ◀───────────  "Living Room @ 192.168.x.x"
 2 │ pair-setup (PIN, first time) + pair-verify ◀▶  PAIRING → X25519 shared secret
   │ fp-setup (FairPlay)                        ◀▶  encryption ON
 3 │ POST /command  "mirror your screen to me,  ─▶  the reverse ask
   │     I'm listening on TCP 7101"
   │ ◀───────────────────────────  200 OK
   ═══════ roles flip: the PC is now the RECEIVER ═══════
 4 │ ◀───────────  TV connects to PC:7101           control channel
   │ GET /info, pair-verify, SETUP, RECORD      ◀▶
 5 │ SETUP video (type 110) → "send to TCP 64466"─▶
   │ ◀════════  encrypted H.264 / HEVC frames  ══   VIDEO  ✅
 6 │ per-stream key = HKDF-SHA512(shared secret,…)
   │ ChaCha20-Poly1305 decrypt → NAL → Annex-B  ──▶ out.h264
 7 │ (optional) answer MediaDataControl channel ◀▶  → TV streams AAC-ELD audio 🔊
 8 │ ffmpeg mux → captures\Recording_*.mp4
```

Everything — discovery, HAP pairing (SRP‑6a, Ed25519, X25519), the encrypted
RTSP control channel, the receiver, key derivation and decryption — is this
project's own Rust code (see [Project layout](#project-layout)).

---

## Dependencies

**To run it:** nothing to install except, optionally, **ffmpeg**.

| | Needed for | |
|---|---|---|
| **ffmpeg** | `.mp4` output, screenshots, live view, audio | *Optional but strongly recommended.* Without it you still get a raw `.h264` that plays in VLC. Install with `winget install Gyan.FFmpeg`, or drop `ffmpeg.exe` next to `PolyVerso.exe`. |
| **WebView2 Runtime** | the window app | Already part of Windows 10/11 (it's what Edge uses). The console app doesn't need it. |

**To build it:** the Rust toolchain. The main crates, and why:

| Crate | Why |
|---|---|
| `chacha20poly1305`, `hkdf`, `sha2`, `hmac` | The crypto core: ChaCha20‑Poly1305 decrypts video, audio and the control channel; HKDF‑SHA512 derives every key. |
| `x25519-dalek`, `ed25519-dalek`, `num-bigint` | HAP pairing: X25519 key exchange, Ed25519 signatures, and SRP‑6a big‑number math (PIN pairing). |
| `tokio`, `socket2` | Networking: the receiver, the stream channels, NTP timing. |
| `mdns-sd` | Finding Apple TVs on your network. |
| `plist`, `serde_json` | AirPlay's binary‑plist messages; the saved pairing and session files. |
| `wry`, `tao` | The window app: shows `assets/ui.html` in a native WebView2 window. |
| `openh264`, `minifb` | The live view: in-process H.264 decoding (Cisco's OpenH264, compiled in) and a lightweight window that shows the newest picture. |

---

## Setup

Requires Windows 10/11.

**Download:** get **`PolyVerso-windows-x64.zip`** from the
[latest release](https://github.com/BuildKnowledge81/PolyVerso/releases/latest),
unzip it anywhere, and run `PolyVerso.exe` (keep `WebView2Loader.dll` next to it).
Windows may say the app is from an unknown publisher, because it isn't
code‑signed: choose **More info → Run anyway**. Recommended: install ffmpeg for
`.mp4` files and screenshots:

```bash
winget install Gyan.FFmpeg      # then open a NEW terminal
```

**Or build it yourself** (needs [Rust](https://rustup.rs)):

```bash
git clone https://github.com/BuildKnowledge81/PolyVerso.git
cd PolyVerso
cargo build --release           # -> target\release\PolyVerso.exe and polyverso-cli.exe
```

## Usage

**Window (easiest):** double‑click **`PolyVerso.exe`** → **Scan** → pick your TV →
**Start Recording** → **Stop** → **Open video**. Toggles for **Live view**,
**Audio** (experimental), a quality selector (4K / 1080p / 720p / 540p / 480p),
and a **Screenshot** button.

**Console:** run **`polyverso-cli.exe`** and follow the prompts. Other commands:

```bash
polyverso-cli pair 192.168.1.50      # pair by IP if scanning can't find the TV
polyverso-cli record 192.168.1.50    # record from a TV you've already paired with
polyverso-cli decode                 # re-decode a kept mirror_stream.bin + atv_secrets.json
```

- **First run pairs:** the **TV shows a 4‑digit PIN**, you type it on the PC.
  Saved to `atv_creds.json` next to the app; you won't be asked again. Pairings
  made by the Python version keep working if you copy that file over.
- If the Apple TV ever pops a code prompt during recording, type **`1111` on the
  TV**.
- Recordings land in **`captures\Recording_YYYYMMDD_hhmmssAM.mp4`**, screenshots in
  **`screenshots\Screenshot_*.png`**, both next to the app.
- The first time, Windows Firewall may ask whether PolyVerso can use the network:
  allow it on **private** networks, or the Apple TV can't connect back.

---

## Project layout

| Path | Role |
|---|---|
| `src/main.rs`, `src/gui.rs`, `assets/ui.html` | The window app (WebView2; pull‑only bridge so it never freezes). |
| `src/bin/cli.rs` | The console app (`record` / `pair` / `decode`). |
| `src/airplay.rs` | Discovery, PIN pairing, pair‑verify, and the APValeria `/command` that starts reverse mirroring (the device appears as **PolyVerso**). |
| `src/pairing.rs` | HAP pairing in both roles: SRP‑6a, Ed25519, X25519. |
| `src/rtsp.rs`, `src/crypto.rs` | RTSP messages, the encrypted control channel, TLV8, HKDF, ChaCha20‑Poly1305. |
| `src/receiver.rs` | The heart: answers the TV's `/info`, `SETUP`, `RECORD`, opens the stream channels, captures and live‑decrypts. |
| `src/session.rs` | One recording, from start to saved `.mp4`. |
| `src/mirror_decode.rs` | **Video decoder** — HKDF + ChaCha20‑Poly1305, avcC/hvcC → Annex‑B, codec auto‑detect. |
| `src/audio_decode.rs` | **Audio decoder** — AAC‑ELD decrypt, RFC‑2198 redundancy, minimal MP4 muxer. |
| `src/live_view.rs`, `src/capture.rs` | Low-latency live window (OpenH264 in-process for H.264, ffmpeg for HEVC → newest frame on screen); muxing, screenshots, saving to `captures\`. |
| `tests/` | Decoder regression tests on synthetic captures, plus `tests/e2e/` — a fake Apple TV (pyatv) used by the Windows end‑to‑end CI job. |
| `python/` | The original Python version — the reference the Rust port was checked against. |

**Runtime files (git‑ignored, never commit):** `atv_creds.json` (long‑term
pairing — **key material**), `atv_secrets.json` (per‑session keys),
`mirror_stream.bin` / `audio_stream.bin` (raw captures), `captures\`,
`screenshots\`, `atv_capture.txt` (log).

---

## The decryption, in detail

### Video
```
key   = HKDF-SHA512(
          ikm  = pair-verify X25519 shared secret,
          salt = b"DataStream-Salt" + ascii(streamConnectionID as UNSIGNED 64-bit),
          info = b"DataStream-Output-Encryption-Key")                    -> 32 bytes
cipher = ChaCha20-Poly1305
nonce  = b"\x00\x00\x00\x00" + little-endian uint64(frame_counter)       # starts at 0
AAD    = the full 128-byte packet header
wire   = header[128] || ciphertext || tag[16]        # size field INCLUDES the tag
```
Header (little‑endian): `[0:4]` size, `[4:6]` type (`1` = codec config cleartext;
`0`/`4096` = encrypted video, counter +=1; else = control/skip), `[8:16]`
timestamp. Decrypted payload is length‑prefixed NAL units → Annex‑B. The codec
config is `avcC` (H.264) or `hvcC` (HEVC, at 4K) and is auto‑detected.

### Audio *(decryption only — not a working feature; see below)*
Same cipher, keyed from the **audio** stream id. Each RTP packet is
`12‑byte RTP header | RFC‑2198 redundancy headers | ciphertext | tag[16] | nonce[8]`,
with the AAD being RTP bytes `[4:12]` and the nonce being the 8‑byte trailer. The
primary AAC‑ELD frame is wrapped into an MP4 and ffmpeg transcodes it to AAC. This
part works; **keeping the stream alive does not** — see
[Audio — not working yet](#audio--not-working-yet).

Because it's an authenticated cipher, decoding is self‑checking — the Python
decoder was validated on a real capture (`ffprobe` confirms H.264 High @1080p,
every frame authenticates), and the Rust decoder produces byte‑identical output
to it.

---

## Audio — not working yet

**Audio does not work as a usable feature yet, and is off by default.** What *is*
done: the audio packets decrypt and authenticate correctly (same cipher as video,
keyed from the audio stream id). What's *not* done: keeping the stream alive. The
Apple TV only streams audio once we accept its **MediaDataControl** channel, but
we don't yet speak that channel's control protocol back — so a few seconds in, the
TV tears the whole mirror down. There's an experimental **opt‑in toggle** (default
**off**) to tinker with it; leave it off for a rock‑solid silent recording.
Servicing the MediaDataControl handshake (decrypt it, answer its `strt`/`anch`/
`fshb` commands) is the next milestone.

---

## Performance: content buffering while recording

The Apple TV shares **one Wi‑Fi radio** between downloading what you're watching
and uploading the mirror, so a high‑bitrate mirror can starve your feed and make
it rebuffer. In order of impact:

1. **Lower the quality** (720p/540p) to shrink the mirror's bitrate.
2. **Ethernet on the Apple TV** (or the PC) — removes the mirror from the air
   entirely; the big fix. (4K is ~80–100 Mbps and really wants a wire.)
3. **5 GHz, close to the router.**

---

## Troubleshooting

- **No Apple TVs found** — same Wi‑Fi/LAN? TV awake? Disable router "AP isolation".
- **`ffmpeg not found` after installing** — open a **new** terminal (PATH updates
  only apply to new shells).
- **Apple TV never connects back** — allow PolyVerso through Windows Firewall
  on private networks (TCP port 7101 must be reachable).
- **Live view behind the TV** — look at the `[latency]` lines in `atv_capture.txt`:
  they show how long frames take to reach the PC from the Apple TV (Wi‑Fi plus the
  TV's encoder). PolyVerso adds only a frame or two on top. If those numbers are
  high, use a lower quality or Ethernet (see Performance below).
- **Window app won't open** — install the Microsoft Edge WebView2 Runtime, or use
  `polyverso-cli.exe`.
- **`No frames authenticated`** — `atv_secrets.json` and `mirror_stream.bin` are
  from different sessions; re‑record so both come from one run.

---

## Roadmap

- [x] Video decrypt (H.264) with correct timing
- [x] 4K / HEVC
- [x] Native GUI, live view, screenshots
- [x] Audio **decryption** figured out (AAC‑ELD → AAC) — *but not usable yet*
- [ ] **Audio working end‑to‑end** — service the MediaDataControl channel so the mirror doesn't drop
- [x] Native Windows `.exe` (Rust rewrite — no Python install)
- [x] Rust version confirmed on real Apple TV hardware (recording + live view)
- [x] Low‑latency live view (in‑process H.264 decoding)
- [ ] "Gentle" low‑bitrate mirror mode to reduce Wi‑Fi contention

---

## Built on / credits

- [**pyatv**](https://github.com/postlund/pyatv) — the AirPlay‑2 / HAP stack the
  original Python version was built on, and the reference the Rust pairing code
  was tested against.
- [**OpenH264**](https://github.com/cisco/openh264) (BSD‑2, by Cisco) — decodes the live view, compiled into the app.
- The [RustCrypto](https://github.com/RustCrypto) and
  [dalek](https://github.com/dalek-cryptography) crates — ChaCha20‑Poly1305, HKDF,
  X25519, Ed25519.
- Protocol insight from the open reverse‑engineering community:
  [openairplay/airplay2‑receiver](https://github.com/openairplay/airplay2-receiver),
  [shairport‑sync](https://github.com/mikebrady/shairport-sync), and others.

---

## AI assistance

PolyVerso was developed with the help of AI — Anthropic's **Claude** was used
for parts of the code, the reverse‑engineering analysis and the documentation,
and wrote the Rust rewrite (ported from, and tested against, the original Python
version).
The project is maintained by **BuildKnowledge81**.

---

*Private tooling for your own hardware. `atv_creds.json` and `atv_secrets.json`
are key material — keep them to yourself and never commit them.*
