#!/usr/bin/env python3
"""
gui.py  -  Apple TV screen recorder, shown as a clean macOS-style window.

The interface is a small local HTML/CSS page (ui.html) rendered in a native
desktop window via pywebview; the recording engine underneath is exactly the
same one record.py uses.

  py gui.py

Design note: every method the page calls returns immediately (never blocks the
UI). Long work (scanning, recording) runs on background threads and leaves
updates in buffers; the page pulls them ~7x/second via poll(). This pull-only
model avoids the UI freezes that pushing into WebView2 from worker threads can
cause.

Flow: Scan -> pick a TV -> Start (pairs the first time, PIN dialog) -> record ->
Stop -> it decrypts to an .mp4 in the captures folder and offers to open it.
"""
import asyncio
import os
import sys
import threading
from pathlib import Path

import atv_trigger as T
import atv_receiver as R

HERE = Path(__file__).parent
LISTEN_PORT = 7101


class Api:
    """Methods here are callable from the page as window.pywebview.api.<name>().
    All return instantly. Underscore-prefixed members are private."""

    def __init__(self):
        self.stop_event = None
        self.shot_event = None         # set to ask the running session for a still
        self._shot_holder = []         # run_session appends each saved shot path
        self._shot_seen = 0
        self.output_path = None
        self.atvs = []                 # [(ip, name)]
        self._lock = threading.Lock()
        self._logbuf = []
        self._status = None
        self._devices = None
        self._done = None              # str path ("" = none) when a run finishes
        self._error = None
        self._pin_pending = False
        self._pin_event = None
        self._pin_value = None

    # ---- buffered updates (thread-safe) ------------------------------------
    def _log(self, s):
        with self._lock:
            self._logbuf.append(s)

    def _set_status(self, s):
        with self._lock:
            self._status = s

    def poll(self):
        """Called by the page on a timer. Returns whatever changed since last
        time and clears it. Cheap and non-blocking."""
        with self._lock:
            out = {}
            if self._logbuf:
                out["log"] = "".join(self._logbuf)
                self._logbuf = []
            if self._status is not None:
                out["status"] = self._status
                self._status = None
            if self._devices is not None:
                out["devices"] = self._devices
                self._devices = None
            if self._done is not None:
                out["done"] = self._done
                self._done = None
            if self._error is not None:
                out["error"] = self._error
                self._error = None
            if self._pin_pending:
                out["pin"] = True
                self._pin_pending = False
            if len(self._shot_holder) > self._shot_seen:
                new = self._shot_holder[self._shot_seen:]
                self._shot_seen = len(self._shot_holder)
                out["shot"] = ([p for p in new if p] or [""])[-1]
            return out

    # ---- called from the page (all return immediately) ---------------------
    def scan(self):
        threading.Thread(target=self._scan_worker, daemon=True).start()
        return {"ok": True}

    def start(self, ip, width, height, fps, live, audio=False):
        self.output_path = None
        self.stop_event = threading.Event()
        self.shot_event = threading.Event()
        with self._lock:
            self._shot_holder = []
            self._shot_seen = 0
        threading.Thread(
            target=self._record_worker,
            args=(ip, int(width), int(height), int(fps), bool(live), bool(audio)),
            daemon=True).start()
        return {"ok": True}

    def stop(self):
        if self.stop_event:
            self.stop_event.set()
        return {"ok": True}

    def screenshot(self):
        if self.shot_event is not None:
            self.shot_event.set()
        return {"ok": True}

    def submit_pin(self, pin):
        self._pin_value = (pin or "").strip()
        if self._pin_event:
            self._pin_event.set()
        return {"ok": True}

    def open_video(self):
        if self.output_path and os.name == "nt":
            try:
                os.startfile(self.output_path)  # type: ignore[attr-defined]
            except Exception:
                pass
        return {"ok": True}

    # ---- workers ------------------------------------------------------------
    def _scan_worker(self):
        try:
            items = asyncio.run(self._scan())
            self.atvs = [(it["ip"], it["name"]) for it in items]
            with self._lock:
                self._devices = items
        except Exception as e:
            with self._lock:
                self._devices = []
                self._status = f"Scan failed: {e}"

    async def _scan(self):
        loop = asyncio.get_event_loop()
        atvs = await T.find_apple_tvs(loop)
        out = []
        for conf, _service in atvs:
            model = ""
            try:
                di = conf.device_info
                model = getattr(di, "raw_model", None) or (
                    di.model.name if getattr(di, "model", None) else "")
            except Exception:
                pass
            out.append({"name": conf.name, "ip": str(conf.address),
                        "model": model or ""})
        return out

    def _record_worker(self, ip, w, h, fps, live, audio=False):
        api = self

        class _UITee(R._Tee):
            def _emit(self, txt):
                try:
                    if self._stdout:
                        self._stdout.write(txt)
                except Exception:
                    pass
                try:
                    self._fh.write(txt)
                except Exception:
                    pass
                api._log(txt)

        orig = sys.stdout
        sys.stdout = _UITee(R.CAPTURE_FILE)
        try:
            path = asyncio.run(self._record(ip, w, h, fps, live, audio))
            self.output_path = path or None
            with self._lock:
                self._done = path or ""
        except Exception as e:
            with self._lock:
                self._error = f"Recording failed: {e}"
        finally:
            sys.stdout = orig
            self.stop_event = None

    async def _record(self, ip, w, h, fps, live, audio=False):
        creds_db = T.load_creds()
        creds = creds_db.get(ip)
        if not creds:
            self._set_status("Pairing — enter the PIN shown on the TV")
            creds = await T.pair(ip, pin_provider=self._pin_provider)
            creds_db[ip] = creds
            T.save_creds(creds_db)
        self._set_status("Recording… (if the TV asks for a code, enter 1111). "
                         "Click Stop when done.")
        return await R.run_session(ip, creds, LISTEN_PORT,
                                   stop_event=self.stop_event,
                                   width=w, height=h, fps=fps,
                                   live_view=bool(live),
                                   shot_event=self.shot_event,
                                   shot_holder=self._shot_holder,
                                   audio=bool(audio))

    def _pin_provider(self):
        self._pin_event = threading.Event()
        self._pin_value = None
        with self._lock:
            self._pin_pending = True
        self._pin_event.wait()
        return self._pin_value or "0000"


def main():
    try:
        import webview
    except Exception:
        print("This window needs the 'pywebview' package.\n"
              "Run setup.bat (or:  py -m pip install pywebview ), then try again.")
        try:
            input("\nPress Enter to close.")
        except Exception:
            pass
        return

    api = Api()
    html = (HERE / "ui.html").read_text(encoding="utf-8")
    webview.create_window(
        "PolyVerso", html=html, js_api=api,
        width=840, height=700, min_size=(720, 580),
        background_color="#f5f5f7")
    webview.start()


if __name__ == "__main__":
    main()
