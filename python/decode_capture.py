#!/usr/bin/env python3
"""
decode_capture.py  -  Turn a captured AirPlay-2 reverse-mirror stream into video.

Pure Windows / pure Python. Needs only:  py -m pip install cryptography
(ffmpeg optional -- if on PATH, you also get a playable .mp4).

Reads  atv_secrets.json  (shared_key + video_scid, written by atv_receiver.py)
and    mirror_stream.bin  (the raw encrypted capture)
writes out.h264           (playable in VLC)
and    out.mp4            (if ffmpeg is installed)

Usage:
    py decode_capture.py
    py decode_capture.py some_other_capture.bin
    py decode_capture.py some_capture.bin my_secrets.json
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import mirror_decode as MD

HERE = Path(__file__).parent


def main():
    cap = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "mirror_stream.bin"
    secrets = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "atv_secrets.json"

    if not cap.exists():
        print(f"Capture not found: {cap}")
        print("Run atv_receiver.py against the Apple TV first to make mirror_stream.bin.")
        return 1
    if not secrets.exists():
        print(f"Secrets not found: {secrets}")
        return 1

    s = json.loads(secrets.read_text())
    scid = s.get("video_scid")
    if scid is None:
        print("atv_secrets.json has no video_scid -- capture the SETUP phase too.")
        return 1
    shared = bytes.fromhex(s["shared_key"])
    data = cap.read_bytes()
    print(f"capture : {cap.name} ({len(data):,} bytes)")

    out, stats, key = MD.decode_stream(data, shared, int(scid))
    fps = stats.get("fps", 30.0)
    print(f"key     : {key.hex()}")
    print(f"frames  : ok={stats['video_ok']} bad={stats['video_bad']} "
          f"skipped={stats['skipped']} config={stats['config']}")
    print(f"fps     : {fps}  (from frame timestamps)")
    if stats["video_ok"] == 0:
        print("No frames authenticated -- shared_key/video_scid may not match this capture.")
        return 2

    h264 = HERE / "out.h264"
    h264.write_bytes(out)
    print(f"wrote   : {h264}  ({len(out):,} bytes)")

    codec = stats.get("codec", "h264")
    ff = shutil.which("ffmpeg")
    if ff:
        mp4 = HERE / "out.mp4"
        in_fmt = "hevc" if codec == "hevc" else "h264"
        cmd = [ff, "-y", "-loglevel", "error", "-f", in_fmt, "-r", str(fps),
               "-i", str(h264), "-c", "copy"]
        if codec == "hevc":
            cmd += ["-tag:v", "hvc1"]
        cmd.append(str(mp4))
        try:
            subprocess.run(cmd, check=True, timeout=180)
            # Fold in the decrypted mirror audio, if a capture is present.
            _add_audio(mp4, s)
            print(f"wrote   : {mp4}   <- double-click to play")
        except Exception as ex:
            print(f"ffmpeg mux skipped: {ex!r}")
            print("Play out.h264 directly in VLC.")
    else:
        print("ffmpeg not found -> drag out.h264 into VLC to play "
              "(install ffmpeg for an .mp4).")
    return 0


def _add_audio(video_mp4, secrets):
    """Decrypt audio_stream.bin (if present) and mux it into the MP4."""
    try:
        abin = HERE / "audio_stream.bin"
        scid = secrets.get("audio_scid")
        if not abin.exists() or scid is None or not secrets.get("shared_key"):
            return
        import audio_decode as AD
        aus, st = AD.decode_audio_stream(str(abin),
                                         bytes.fromhex(secrets["shared_key"]), int(scid))
        if not aus:
            return
        p = secrets.get("audio_params") or {}
        sr = int(p.get("sr") or 44100); spf = int(p.get("spf") or 480)
        AD.build_eld_m4a(aus, str(HERE / "out_audio.m4a"), sr=sr, spf=spf)
        merged = AD.mux_audio_into(str(video_mp4), str(HERE / "out_audio.m4a"),
                                   str(HERE / "out_av.mp4"))
        if merged and os.path.exists(merged):
            os.replace(merged, str(video_mp4))
            print(f"audio   : added {len(aus)} AAC-ELD frames "
                  f"(~{len(aus)*spf/sr:.1f}s) of sound")
        for tmp in ("out_audio.m4a", "out_av.mp4"):
            try:
                (HERE / tmp).unlink(missing_ok=True)
            except Exception:
                pass
    except Exception as ex:
        print(f"audio   : skipped ({ex!r})")


if __name__ == "__main__":
    sys.exit(main())
