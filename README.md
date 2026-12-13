# PolyVerso

**Mirror your own Apple TV's screen to a Windows PC and record it — in pure
Python.** No Mac, no jailbreak, no FairPlay key extraction, no capture card.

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
| 👁 **Live view** | Watch the TV on your PC (~0.2–0.4 s behind) *while* recording. |
| 📸 **Screenshots** | One‑click PNG of the current frame while recording. |
| 🪟 **Native GUI** | A clean window (`gui.bat`) *and* a console version (`record.bat`). |
| ⏱ **True timing** | Frame rate is read from the stream's NTP timestamps, so playback speed is correct. |

---

## Screenshot

![The PolyVerso window](docs/screenshot.png)

---

## How it works (end to end)

```
   WINDOWS PC (PolyVerso)                              APPLE TV
   ────────────────────                              ────────
 1 │ mDNS: "any Apple TVs?"  ───────────────────▶   discover (pyatv/zeroconf)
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

The receiver side (answering `/info`, `SETUP`, `RECORD`, serving as a trusted
AirPlay endpoint) is handled through **pyatv**; the capture, key derivation and
decryption are this project's own code (`atv_receiver.py`, `mirror_decode.py`,
`audio_decode.py`).

---

## Dependencies — and why each one is needed

Install the Python ones with `setup.bat` (or `pip install -r requirements.txt`).

| Dependency | Kind | Why it's required |
|---|---|---|
| **cryptography** | pip | The crypto core. Provides `X25519` (pair‑verify key exchange), `HKDF‑SHA512` (per‑stream key derivation) and `ChaCha20‑Poly1305` (the AEAD that decrypts **both** video and audio). Everything else is plumbing around this. |
| **pyatv** | pip | The AirPlay‑2 / HAP protocol stack. Handles **mDNS discovery**, the **pair‑setup/pair‑verify** handshake, the **encrypted RTSP control session**, and the **receiver‑side server auth** that makes the Apple TV trust the PC as a receiver. Re‑implementing this would be thousands of lines; pyatv does it. |
| **srptools == 1.0.1** | pip | SRP6a (Secure Remote Password) for the PIN pairing exchange. **Pinned to 1.0.1 on purpose** — pyatv's pairing breaks with srptools 2.x (incompatible API change). Without it, pairing fails with an SRP error. |
| **pywebview** | pip | Renders the GUI (`ui.html`) in a native desktop window using the OS web view (WebView2 on Windows). **Only the window GUI needs it** — the console `record.py` runs without it. |
| **ffmpeg / ffplay** | external (not pip) | Muxes the decrypted elementary stream into a seekable `.mp4`, transcodes the mirror's **AAC‑ELD** audio to standard **AAC**, renders **screenshots**, and powers the **live‑view** window (`ffplay`). *Optional but strongly recommended* — without it you still get a raw `out.h264` that plays in VLC. Install: `winget install Gyan.FFmpeg`. |

**Standard‑library only** (no install): `asyncio`, `socket`, `struct`,
`hashlib`/`hmac`, `plistlib`, `json`, `pathlib` — used for the event loop, the raw
TCP/UDP sockets, binary packet parsing, the HKDF, and the AirPlay binary‑plist
messages.

---

## Setup

Requires **Python 3.11+** and Windows 10/11.

```bash
# 1. clone
git clone https://github.com/BuildKnowledge81/PolyVerso.git
cd PolyVerso

# 2. install Python deps
#    Windows: double-click setup.bat   — or:
pip install -r requirements.txt

# 3. (recommended) install ffmpeg for .mp4 / audio / live view / screenshots
winget install Gyan.FFmpeg      # then open a NEW terminal
```

## Usage

**Window (easiest):** double‑click **`gui.bat`** → **Scan** → pick your TV →
**Start Recording** → **Stop** → **Open video**. Toggles for **Live view**,
**Audio** (experimental), a quality selector (4K / 1080p / 720p / 540p / 480p),
and a **Screenshot** button.

**Console:** double‑click **`record.bat`** (or `py record.py`) and follow the
prompts.

- **First run pairs:** the **TV shows a 4‑digit PIN**, you type it on the PC.
  Saved to `atv_creds.json`; you won't be asked again.
- If the Apple TV ever pops a code prompt during recording, type **`1111` on the
  TV**.
- Recordings land in **`captures\Recording_YYYYMMDD_hhmmssAM.mp4`**. Screenshots
  land in **`screenshots\Screenshot_*.png`**.

**Decode an existing capture** (if you kept a `mirror_stream.bin` +
`atv_secrets.json`): `py decode_capture.py`.

---

## Project layout

| File | Role |
|---|---|
| `gui.py` + `ui.html` + `gui.bat` | The desktop GUI (pywebview window; pull‑only bridge so it never freezes). |
| `record.py` + `record.bat` | Console front‑end. |
| `atv_trigger.py` | mDNS discovery + PIN pairing (the device appears as **PolyVerso**). |
| `atv_mirror.py` | Builds and sends the APValeria `/command` that starts reverse mirroring. |
| `atv_receiver.py` | The heart: runs the receiver, answers the TV's SETUP/RECORD, captures the streams, live‑decrypts, muxes. |
| `mirror_decode.py` | **Verified video decoder** — HKDF + ChaCha20‑Poly1305, avcC/hvcC → Annex‑B, codec auto‑detect. |
| `audio_decode.py` | **Audio decoder** — decrypts AAC‑ELD, parses RFC‑2198 redundancy, builds an MP4 audio track. |
| `live_view.py` | Optional ffplay preview window. |
| `decode_capture.py` | Offline re‑decode of a saved capture. |
| `setup.bat` / `requirements.txt` | One‑time dependency install. |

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

Because it's an authenticated cipher, decoding is self‑checking — validated on a
real capture (`ffprobe` confirms H.264 High @1080p, every frame authenticates).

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
- **Pairing fails / SRP error** — you need `srptools==1.0.1` (not 2.x).
- **`No frames authenticated`** — `atv_secrets.json` and `mirror_stream.bin` are
  from different sessions; re‑record so both come from one run.

---

## Roadmap

- [x] Video decrypt (H.264) with correct timing
- [x] 4K / HEVC
- [x] Native GUI, live view, screenshots
- [x] Audio **decryption** figured out (AAC‑ELD → AAC) — *but not usable yet*
- [ ] **Audio working end‑to‑end** — service the MediaDataControl channel so the mirror doesn't drop
- [ ] Packaged `.exe` (no Python install)
- [ ] "Gentle" low‑bitrate mirror mode to reduce Wi‑Fi contention

---

## Built on / credits

- [**pyatv**](https://github.com/postlund/pyatv) — the AirPlay‑2 / HAP stack doing
  discovery, pairing and the receiver session.
- [**cryptography**](https://cryptography.io) — X25519, HKDF, ChaCha20‑Poly1305.
- Protocol insight from the open reverse‑engineering community:
  [openairplay/airplay2‑receiver](https://github.com/openairplay/airplay2-receiver),
  [shairport‑sync](https://github.com/mikebrady/shairport-sync), and others.

---

## AI assistance

PolyVerso was developed with the help of AI — Anthropic's **Claude** was used
for parts of the code, the reverse‑engineering analysis and the documentation.
The project is maintained by **BuildKnowledge81**.

---

*Private tooling for your own hardware. `atv_creds.json` and `atv_secrets.json`
are key material — keep them to yourself and never commit them.*
