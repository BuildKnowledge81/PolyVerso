#!/usr/bin/env python3
"""
live_view.py  -  Optional live "watch the TV screen on the PC" window.

We already decrypt H.264 frames live during recording. This tees those frames
into an ffplay window (low-latency) so you can watch the Apple TV screen while
it records - mirror + record.

Design goal: the live view must NEVER slow the recording down. It runs on its
own thread with a bounded queue; if ffplay can't keep up, frames are dropped
for the PREVIEW only (the recording to out.h264 is always complete). ffplay
ships with ffmpeg; if it isn't installed, recording proceeds with no window.
"""
import queue
import shutil
import subprocess
import threading


def _ffplay_args(fps: int, codec: str = "h264"):
    """Low-latency raw playback from stdin. No audio (we have none yet).
    Passing the REAL frame rate is critical: a raw elementary pipe carries no
    timestamps, so without this ffplay assumes 25 fps, plays slower than the
    Apple TV's 30 fps, and the lag grows without bound. codec picks the raw
    demuxer: 'hevc' for 4K (the TV switches to HEVC above 1080p), else 'h264'."""
    return [
        "-hide_banner", "-loglevel", "quiet",
        "-f", "hevc" if codec == "hevc" else "h264",  # raw Annex-B stream
        "-framerate", str(int(fps)),       # PTS spacing for the frames
        "-fflags", "nobuffer+discardcorrupt",
        "-flags", "low_delay",
        "-avioflags", "direct",
        "-framedrop",                      # drop frames that fall behind...
        "-sync", "ext",                    # ...the WALL CLOCK, so bursts don't
                                           # accumulate into growing latency -
                                           # late frames are dropped to stay live
        "-probesize", "32",
        "-analyzeduration", "0",
        "-an",
        "-window_title", "PolyVerso - Live view (recording continues)",
        "-i", "-",
    ]


class LiveView:
    """Feed complete Annex-B units (config + each decoded frame); they are shown
    in an ffplay window. feed() never blocks the caller, and keeps only a small
    backlog so the window stays at the live edge (dropping the OLDEST frame when
    it must, never the newest)."""

    def __init__(self, fps: int = 30, maxframes: int = None, codec: str = "h264"):
        self.fps = int(fps) if fps else 30
        self.codec = codec if codec in ("h264", "hevc") else "h264"
        # ~0.5 second of slack, then we drop-oldest to stay current. ffplay's
        # wall-clock sync does most of the catch-up; this just caps our side.
        self.q: "queue.Queue[bytes]" = queue.Queue(
            maxsize=maxframes or max(10, self.fps // 2))
        self.proc = None
        self.thread = None
        self._stop = False
        self.enabled = False
        self.dropped = 0

    def start(self) -> bool:
        ff = shutil.which("ffplay")
        if not ff:
            print("[live] ffplay not found (it ships with ffmpeg). Recording only, "
                  "no live window. Install ffmpeg to enable live view.", flush=True)
            return False
        try:
            self.proc = subprocess.Popen(
                [ff] + _ffplay_args(self.fps, self.codec),
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception as ex:
            print(f"[live] couldn't start ffplay: {ex!r}. Recording only.", flush=True)
            return False
        self.enabled = True
        self.thread = threading.Thread(target=self._pump, daemon=True)
        self.thread.start()
        print("[live] live-view window opened. Watch the TV here; recording still "
              "saves to out.mp4. Close the window (or Stop) to end.", flush=True)
        return True

    def feed(self, blob: bytes) -> None:
        """Enqueue one complete Annex-B unit. Best-effort and non-blocking: if
        the buffer is full, drop the OLDEST queued frame and keep this new one,
        so the window always shows the live edge instead of falling behind."""
        if not self.enabled or self._stop or not blob:
            return
        try:
            self.q.put_nowait(blob)
        except queue.Full:
            try:
                self.q.get_nowait()      # discard the stalest frame
                self.dropped += 1
            except queue.Empty:
                pass
            try:
                self.q.put_nowait(blob)
            except queue.Full:
                self.dropped += 1

    def _pump(self) -> None:
        pipe = self.proc.stdin if self.proc else None
        while not self._stop:
            try:
                blob = self.q.get(timeout=0.5)
            except queue.Empty:
                if self.proc and self.proc.poll() is not None:
                    break  # ffplay window was closed
                continue
            try:
                pipe.write(blob)
                pipe.flush()      # push promptly for low latency
            except Exception:
                break             # window closed / pipe broke
        self.enabled = False

    def stop(self) -> None:
        self._stop = True
        try:
            if self.proc and self.proc.stdin:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            if self.proc and self.proc.poll() is None:
                self.proc.terminate()
        except Exception:
            pass
        if self.dropped:
            print(f"[live] preview dropped {self.dropped} frame(s) to stay real-time "
                  "(recording was unaffected).", flush=True)
