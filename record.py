#!/usr/bin/env python3
"""
record.py  -  One-command Apple TV screen recorder (scan -> pick -> pair -> record).

This is the friendly front door. It:
  1. scans the network and lists every Apple TV it finds,
  2. lets you pick one,
  3. pairs with it the first time (PIN shown ON THE TV -> you type it here),
  4. tells it to mirror its screen back, records, and decrypts to out.mp4.

Just run:
    py record.py

No IP to type, no separate pairing step. Pairings are remembered in
atv_creds.json, so after the first time you only pick-and-record.
"""
import asyncio
import os
import sys
from pathlib import Path

# Importing these applies the srptools compatibility shim and pulls in the
# scan/pair helpers and the recording session.
import atv_trigger as T       # find_apple_tvs, pair, load_creds, save_creds
import atv_receiver as R      # run_session (trigger + capture + decrypt)

LISTEN_PORT = 7101

# Mirror quality presets. Lower resolution/fps => lower bitrate => less Wi-Fi
# contention, so the content the Apple TV is also streaming won't buffer.
QUALITY = {
    "1": (3840, 2160, 30, "4K 30fps (HEVC; huge bitrate - wire up Ethernet!)"),
    "2": (1920, 1080, 30, "1080p 30fps (best over Wi-Fi)"),
    "3": (1280, 720, 30, "720p 30fps"),
    "4": (960, 540, 24, "540p 24fps (less data)"),
    "5": (854, 480, 20, "480p 20fps (lowest data - try if it still buffers)"),
}


def choose_quality():
    print("\nMirror quality (lower = smoother, less buffering):")
    for k in sorted(QUALITY):
        print(f"  [{k}] {QUALITY[k][3]}")
    ans = input("Pick [1-5] (Enter = 3): ").strip() or "3"
    w, h, fps, label = QUALITY.get(ans, QUALITY["3"])
    print(f"Using {label}.")
    return w, h, fps


def _model_of(conf) -> str:
    """Best-effort human model string for an Apple TV config (may be empty)."""
    try:
        di = conf.device_info
        raw = getattr(di, "raw_model", None)
        if raw:
            return str(raw)
        m = getattr(di, "model", None)
        if m is not None and getattr(m, "name", "") not in ("", "Unknown"):
            return m.name
    except Exception:
        pass
    return ""


def choose(atvs):
    """Print a numbered list and return the chosen (address, name)."""
    print("\nApple TVs found:\n")
    for i, (conf, service) in enumerate(atvs, 1):
        model = _model_of(conf)
        tail = f"  ({model})" if model else ""
        print(f"  [{i}] {conf.name} - {conf.address}{tail}")
    print()

    if len(atvs) == 1:
        ans = input("Press Enter to use it, or Ctrl+C to cancel: ").strip()
        conf = atvs[0][0]
        return str(conf.address), conf.name

    while True:
        ans = input(f"Pick one [1-{len(atvs)}]: ").strip()
        if ans.isdigit() and 1 <= int(ans) <= len(atvs):
            conf = atvs[int(ans) - 1][0]
            return str(conf.address), conf.name


async def main():
    loop = asyncio.get_running_loop()

    print("Scanning the network for Apple TVs (5s)...")
    print("(make sure the Apple TV is awake and on the same Wi-Fi as this PC)")
    atvs = await T.find_apple_tvs(loop)
    if not atvs:
        print("\nNo Apple TVs found.")
        print("  - Is the Apple TV awake and on the SAME Wi-Fi/LAN as this PC?")
        print("  - Some routers isolate wireless clients ('AP isolation'); turn that off.")
        return

    address, name = choose(atvs)
    print(f"\nSelected: {name} - {address}")

    creds_db = T.load_creds()
    creds_str = creds_db.get(address)
    if creds_str:
        print("Already paired with this Apple TV (using saved pairing).")
    else:
        print("\nFirst time with this Apple TV - pairing now.")
        print(">>> Look at the Apple TV: it will show a 4-digit PIN. <<<")
        try:
            creds_str = await T.pair(address)   # prompts: "Enter the 4-digit PIN..."
        except Exception as ex:
            print(f"\nPairing failed: {ex}")
            print("Make sure you typed the PIN shown on the TV. Try again.")
            return
        creds_db[address] = creds_str
        T.save_creds(creds_db)
        print("Pairing saved - you won't need the PIN again for this TV.")

    w, h, fps = choose_quality()

    live = input("\nAlso open a live view window to watch the TV while recording? "
                 "[Y/n] ").strip().lower() in ("", "y")
    if live:
        print("(a window will pop up showing the screen; recording saves regardless. "
              "Needs ffmpeg/ffplay installed.)")

    audio = input("\nTry to capture AUDIO too? EXPERIMENTAL -- this can make the "
                  "Apple TV drop the mirror after a few seconds. [y/N] ").strip().lower() == "y"
    if audio:
        print("(audio is experimental: it may freeze/disconnect the mirror. "
              "Leave it off for a rock-solid video recording.)")

    print("\nStarting the recording session.")
    print("  * If the Apple TV asks you to enter a code, type 1111 ON THE TV.")
    print("  * Press Ctrl+C to stop recording.\n")
    saved = await R.run_session(address, creds_str, LISTEN_PORT, width=w, height=h,
                                fps=fps, live_view=live, audio=audio)

    # Offer to open the finished video (saved under ./captures, timestamped).
    if saved and os.path.exists(saved):
        print(f"\nYour recording: {saved}")
        if not saved.lower().endswith(".mp4"):
            print("  (install ffmpeg for a double-click .mp4; drag the .h264 into VLC to play)")
        try:
            if os.name == "nt" and input("Open it now? [Y/n] ").strip().lower() in ("", "y"):
                os.startfile(saved)  # type: ignore[attr-defined]
        except Exception:
            pass
    else:
        print("\nNo video was produced - see atv_capture.txt for the session log.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nCancelled.")
