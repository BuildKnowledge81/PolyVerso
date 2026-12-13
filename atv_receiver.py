"""
atv_receiver.py  -  Act as the AirPlay receiver for Apple TV reverse mirroring.

This is the real receiver side. It:
  1. triggers reverse mirroring (sends the APValeria /command to the TV),
  2. when the TV connects back, completes AirPlay PIN pairing as the *receiver*
     (PIN is 1111 - you type it on the Apple TV),
  3. establishes the encrypted channel,
  4. logs every decrypted request the TV sends afterwards (fp-setup, SETUP, ...),
     which is the media-stream setup we still need to map.

It reuses pyatv's server-side auth (BaseAirPlayServerAuth) + HTTP/encryption
plumbing (BasicHttpServer) to terminate the TV's pairing and encrypted channel
locally.

Requires srptools 1.0.1 (the receiver-side SRP is broken on 2.x) and a prior
pairing saved by atv_trigger.py (for the control channel to the TV).

Run on the TV's network:
    py atv_receiver.py <apple-tv-ip> 7101    (or just: py record.py)
"""

import asyncio
import json
import os
import plistlib
import shutil
import socket
import struct
import sys
import time
from datetime import datetime
from pathlib import Path

import atv_mirror as M  # srptools shim, build_command, open_encrypted, _preview

from pyatv.auth.hap_session import HAPSession
from pyatv.auth.hap_tlv8 import read_tlv, TlvValue
from pyatv.support.http import BasicHttpServer, HttpResponse, parse_request
from pyatv.protocols.airplay.server_auth import BaseAirPlayServerAuth, PlayFair

import mirror_decode as MD   # VERIFIED modern-flow decoder (ChaCha20-Poly1305)
from live_view import LiveView  # optional "watch the TV on the PC" ffplay window

CREDS_FILE = Path(__file__).with_name("atv_creds.json")
CAPTURE_FILE = Path(__file__).with_name("atv_capture.txt")
AIRPLAY_PORT = 7000
PIN = 1111


class _Tee:
    """Mirror stdout to a capture file, timestamping each line (HH:MM:SS.mmm)."""

    def __init__(self, path):
        self._stdout = sys.__stdout__
        self._fh = open(path, "w", encoding="utf-8")
        self._at_line_start = True

    def _emit(self, s):
        self._stdout.write(s)
        self._fh.write(s)

    def write(self, s):
        for ch in s.splitlines(keepends=True):
            if self._at_line_start and ch.strip():
                ms = int(time.time() * 1000) % 1000
                self._emit(time.strftime("%H:%M:%S") + f".{ms:03d} ")
            self._emit(ch)
            self._at_line_start = ch.endswith("\n")

    def flush(self):
        self._stdout.flush()
        self._fh.flush()


def _dump_info(label, raw):
    """Print every key of an /info plist, fully, so we can read capabilities."""
    print(f"\n----- {label} ({len(raw)} bytes) -----", flush=True)
    try:
        info = dict(plistlib.loads(raw))
    except Exception as ex:
        print(f"  (not a plist: {ex!r})", flush=True)
        print(M._preview(raw, 200), flush=True)
        return
    for k in sorted(info, key=str):
        v = info[k]
        if isinstance(v, (bytes, bytearray)):
            v = f"<{len(v)} bytes> {bytes(v)[:40].hex()}"
        print(f"  {k} = {v}", flush=True)
    print("-" * (len(label) + 14), flush=True)


def _plist_or_preview(body):
    if not body:
        return "(no body)"
    b = body.encode("latin-1") if isinstance(body, str) else body
    try:
        return f"plist: {plistlib.loads(b)}"
    except Exception:
        return f"bytes ({len(b)}): full hex: {b.hex()}"


def _ntp_put(ns_since_1970: int) -> bytes:
    """8-byte AirPlay NTP timestamp: secs-since-1900 (BE) + fraction (BE)."""
    sec = ns_since_1970 // 1_000_000_000 + 2208988800
    frac = ((ns_since_1970 % 1_000_000_000) << 32) // 1_000_000_000
    return struct.pack(">II", sec & 0xFFFFFFFF, frac & 0xFFFFFFFF)


class ReverseReceiver(BasicHttpServer, BaseAirPlayServerAuth):
    """A terminating AirPlay receiver that logs everything the TV sends."""

    def __init__(self, tv_info: bytes, width=1920, height=1080, fps=30,
                 live_view=None, want_audio=False):
        BaseAirPlayServerAuth.__init__(self, "PolyVerso", pin=PIN)
        BasicHttpServer.__init__(self, self)
        self._tv_info = tv_info
        self._mw = int(width)        # mirror width  we advertise to the TV
        self._mh = int(height)       # mirror height we advertise to the TV
        self._mfps = int(fps)        # mirror max fps we advertise to the TV
        self._live_view = live_view  # optional LiveView (ffplay preview window)
        self._want_audio = bool(want_audio)  # offer MediaDataControl (experimental)
        self.client_hap_session = None
        self.client_encryption = False
        self.loop = asyncio.get_running_loop()
        self._video_file = None
        self._audio_file = None      # raw type-96 audio capture (for future decode)
        self._audio_bytes = 0
        self._audio_data_sock = None # our UDP socket for audio RTP (type-96)
        self._audio_ctrl_sock = None # our UDP socket for audio RTCP
        self._audio_tv_rtcp = None   # (tv_ip, port) the TV gave us for audio RTCP
        self._audio_kick_task = None # experimental "claim the audio route" task
        self._audio_seed = None      # streamConnectionKeyEncryptionSeed (keys audio)
        self._mdc_file = None        # MediaDataControl DataStream capture
        self._mdc_bytes = 0
        self._video_bytes = 0
        self.stream_conn_id = None
        self._ports = {}
        self.tv_ip = None
        self._timing_sock = None
        self._last_t3 = b"\x00" * 8
        self._last_t4 = b"\x00" * 8
        self._hb = None
        self._video_scid = None      # type-110 screen stream (what video is keyed with)
        self._audio_scid = None      # type-96 audio stream
        self._audio_params = None    # type-96 SETUP fields (scid/seed/ct/sr/spf) for decode
        self._secrets_written = False
        self._ekey = None            # FairPlay-wrapped AES key (classic flow)
        self._eiv = None             # AES IV (classic flow)
        self._shk = None             # type-96 audio stream key (for future audio)
        self._live_dec = None        # live ChaCha20-Poly1305 decoder -> out.h264
        self._live_failed = False
        self._stopping = False       # set at shutdown so late chunks are ignored
        # Local handlers (these win for their methods; pair-* stay on the base).
        self.add_route("GET", "^/info$", self.handle_info_local)
        self.add_route("POST", "^/fp-setup$", self.handle_fp_setup)  # before catch-all
        self.add_route("OPTIONS", ".*", self.handle_options)   # classic AirPlay handshake start
        self.add_route("SETUP", ".*", self.handle_setup)
        self.add_route("RECORD", ".*", self.handle_record)
        for method in ("POST", "SET_PARAMETER", "GET_PARAMETER", "TEARDOWN",
                       "FLUSH", "GET", "ANNOUNCE", "PUT", "PAUSE"):
            self.add_route(method, ".*", self.handle_generic)

    # --- encryption plumbing --------------------------------------------------
    def enable_encryption(self, output_key: bytes, input_key: bytes) -> None:
        print("\n*** PAIRING COMPLETE - encryption enabled. "
              "The TV now trusts this PC as a receiver. ***\n", flush=True)
        self.client_hap_session = HAPSession()
        self.client_hap_session.enable(output_key, input_key)

    def process_received(self, data: bytes) -> bytes:
        if self.client_hap_session:
            self.client_encryption = True
            data = self.client_hap_session.decrypt(data)
        return data

    def process_sent(self, data: bytes) -> bytes:
        if self.client_encryption and self.client_hap_session:
            data = self.client_hap_session.encrypt(data)
        return data

    def _dump_secrets(self):
        """Persist the live key material so the stream can be decrypted.
        Local file only (X25519 pair-verify secret + stream IDs); never sent
        anywhere. Used by finalize_decode() to solve the video AES key."""
        sk = getattr(self, "shared_key", None)
        if not sk:
            return
        # Always rewrite (cheap) so the file reflects the LATEST state -- the audio
        # stream id + encryptionSeed are only known after the type-96 SETUP, which
        # happens after the first dump; the one-time guard used to miss them.
        data = {
            "shared_key": sk.hex(),
            "output_key": (getattr(self, "output_key", b"") or b"").hex(),
            "input_key": (getattr(self, "input_key", b"") or b"").hex(),
            "video_scid": self._video_scid,
            "audio_scid": self._audio_scid,
            "audio_seed": self._audio_seed,
            "ekey": self._ekey.hex() if self._ekey else None,
            "eiv": self._eiv.hex() if self._eiv else None,
            "shk": self._shk.hex() if self._shk else None,
            "audio_params": self._audio_params,
        }
        try:
            with open("atv_secrets.json", "w") as f:
                json.dump(data, f)
            if not self._secrets_written:
                print("[keys] wrote atv_secrets.json (local only: pair-verify secret "
                      "+ stream ids/seed)", flush=True)
            self._secrets_written = True
        except Exception as ex:
            print(f"[keys] secrets dump failed: {ex!r}", flush=True)

    # --- logging dispatch ----------------------------------------------------
    def handle_request(self, request):
        enc = " [encrypted]" if self.client_encryption else ""
        print(f"\n[REQ]{enc} {request.method} {request.path} "
              f"(CSeq {request.headers.get('CSeq','?')}, "
              f"HKP {request.headers.get('X-Apple-HKP','-')})", flush=True)
        try:
            hdrs = ", ".join(f"{k}={v}" for k, v in request.headers.items())
            print("      headers: " + hdrs, flush=True)
        except Exception:
            pass
        if request.body:
            print("      " + _plist_or_preview(request.body))
        try:
            resp = super().handle_request(request)
        except Exception as ex:
            import traceback
            print(f"[handler ERROR] {ex!r}", flush=True)
            traceback.print_exc()
            return HttpResponse(request.protocol, request.version, 500,
                                "Error", {"CSeq": request.headers.get("CSeq", "1")}, b"")
        if resp is None:
            print("[RESP] (no route matched -> nothing sent)", flush=True)
        elif hasattr(resp, "code"):
            blen = len(resp.body) if resp.body else 0
            print(f"[RESP] {resp.code} {resp.message} ({blen}B body)", flush=True)
        return resp

    def connection_made(self, transport):
        peer = transport.get_extra_info("peername")
        self.tv_ip = peer[0] if peer else None
        self._transport = transport     # kept so we can close it cleanly on stop
        print(f"\n==== [conn] Apple TV connected from {peer} ====", flush=True)
        self._hb = self.loop.create_task(self._heartbeat())
        super().connection_made(transport)

    def connection_lost(self, exc):
        print(f"[conn] closed ({exc})", flush=True)
        if self._hb:
            self._hb.cancel()

    async def _heartbeat(self):
        n = 0
        while True:
            await asyncio.sleep(1)
            n += 1
            print(f"[hb] {n}s since connect, control channel still open", flush=True)

    # --- accept the TV's PIN flow (it uses X-Apple-HKP: 5) -------------------
    def handle_pair_setup(self, request):
        hkp = request.headers.get("X-Apple-HKP")
        if hkp in ("3", "5"):
            return self.handle_pair_setup_hap(request)
        if hkp == "4":
            return self.handle_pair_setup_hap_transient(request)
        return super().handle_pair_setup(request)

    def handle_pair_pin_start(self, request):
        print("\n" + "=" * 52)
        print(f"   ENTER THIS CODE ON YOUR APPLE TV:   {PIN}")
        print("=" * 52 + "\n", flush=True)
        return super().handle_pair_pin_start(request)

    def handle_pair_verify(self, request):
        # Base rejects anything but HKP:3 with 501; the TV uses HKP:5. Accept it.
        body = (request.body if isinstance(request.body, bytes)
                else request.body.encode("utf-8"))
        pairing_data = read_tlv(body)
        seqno = pairing_data[TlvValue.SeqNo][0]
        tlv = getattr(self, f"_m{seqno}_verify")(pairing_data)
        return HttpResponse(
            request.protocol, request.version, 200, "OK",
            {"CSeq": request.headers.get("CSeq", "1"),
             "Content-Type": "application/octet-stream"},
            tlv,
        )

    # --- local content handlers ---------------------------------------------
    def _build_info_dict(self):
        # Replay the TV's /info but advertise OUR receiver identity, so the
        # sender's checks line up with the key we actually pair/sign with.
        info = dict(plistlib.loads(self._tv_info))
        info["pk"] = self.keys.auth_pub                # our Ed25519 public key
        info["name"] = "PolyVerso"
        # We ARE the screen-stream sink (that's the whole point), so advertise
        # that we can record it. The TV copies False for itself (the source).
        info["canRecordScreenStream"] = True
        # Present a Mac/Valeria receiver identity (the modern flow that reliably
        # streams the TV's screen). The legacy AppleTV3,2 identity flips the TV to
        # a classic OPTIONS handshake but the modern TV won't complete it.
        info["model"] = "MacBookAir10,1"
        if "pi" in info:
            info["pi"] = self.unique_id.decode()
        if "psi" in info:
            info["psi"] = self.unique_id.decode()
        # A receiver MUST advertise its screen geometry ("displays"), or the
        # sender has no canvas to target and bails right after RECORD. The TV's
        # own /info (a sender) has no displays, so we add one. Field types the
        # AirPlay receiver protocol expects: refreshRate is a REAL
        # frame-duration (1/Hz), the pixel/point dims are uints, flags are bools.
        # Requesting a smaller canvas / lower maxFPS makes the TV encode a
        # lower-bitrate mirror stream -> less Wi-Fi contention, so the content
        # the TV is also streaming doesn't buffer. Quality vs. smoothness knob.
        info["displays"] = [{
            "uuid": "e0ff8a27-6738-3d56-8a16-cc53aacee925",
            "widthPhysical": 0,
            "heightPhysical": 0,
            "width": self._mw,
            "height": self._mh,
            "widthPixels": self._mw,
            "heightPixels": self._mh,
            "rotation": False,
            "refreshRate": 1.0 / 60.0,
            "maxFPS": self._mfps,
            "overscanned": False,
            "features": 14,
        }]
        return info

    def handle_info_local(self, request):
        payload = self._tv_info
        try:
            info = self._build_info_dict()
            payload = plistlib.dumps(info, fmt=plistlib.FMT_BINARY)
            if not getattr(self, "_info_dumped", False):
                _dump_info("OUR /info reply to the TV", payload)
                self._info_dumped = True
        except Exception as ex:
            print(f"[info] rewrite skipped: {ex!r}", flush=True)
        return HttpResponse(
            request.protocol, request.version, 200, "OK",
            {"CSeq": request.headers.get("CSeq", "1"),
             "Content-Type": "application/x-apple-binary-plist"},
            payload,
        )

    def handle_fp_setup(self, request):
        body = (request.body if isinstance(request.body, bytes)
                else request.body.encode("latin-1"))
        response = PlayFair().fairplay_setup(body)
        if response in (None, -1):
            response = b""
        return HttpResponse(
            request.protocol, request.version, 200, "OK",
            {"CSeq": request.headers.get("CSeq", "1")},
            response,
        )

    # --- AirPlay 2 NTP timing (we are the requester) --------------------------
    def _start_timing(self, tv_ip, rport):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Windows: stop a prior ICMP port-unreachable from killing recv().
        try:
            s.ioctl(socket.SIO_UDP_CONNRESET, False)
        except (AttributeError, OSError):
            pass
        s.bind(("0.0.0.0", 0))
        s.setblocking(False)
        lport = s.getsockname()[1]
        self._timing_sock = s
        self.loop.create_task(self._timing_recv(s))
        self.loop.create_task(self._timing_loop(s, tv_ip, rport))
        return lport

    async def _timing_loop(self, s, tv_ip, rport):
        count = 0
        while True:
            req = bytearray(32)
            req[0] = 0x80
            req[1] = 0xD2            # timing request
            req[3] = 0x07
            req[8:16] = self._last_t3   # reference = sender's last transmit (t3)
            req[16:24] = self._last_t4  # our last receive (t4)
            req[24:32] = _ntp_put(time.time_ns())  # our transmit (t1)
            try:
                s.sendto(bytes(req), (tv_ip, rport))
            except Exception as ex:
                print(f"[TIMING] send error: {ex!r}", flush=True)
                break
            count += 1
            if count == 1:
                print(f"[TIMING] NTP requests -> {tv_ip}:{rport}", flush=True)
            await asyncio.sleep(0.25 if count < 8 else 3.0)

    async def _timing_recv(self, s):
        loop = asyncio.get_running_loop()
        while True:
            try:
                data = await loop.sock_recv(s, 128)
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(0.2)
                continue
            if len(data) >= 32:
                self._last_t4 = _ntp_put(time.time_ns())
                self._last_t3 = bytes(data[24:32])
                if not getattr(self, "_timing_got", False):
                    print(f"[TIMING] reply from TV ({len(data)}B, "
                          f"type_t={data[1] & ~0x80}) -- timing is live",
                          flush=True)
                    self._timing_got = True

    # --- media channel setup -------------------------------------------------
    def _open_tcp(self, label):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", 0))
        s.listen(8)
        s.setblocking(False)
        port = s.getsockname()[1]
        self.loop.create_task(self._accept(s, label))
        return port

    def _open_udp_on(self, port, label):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.ioctl(socket.SIO_UDP_CONNRESET, False)
            except (AttributeError, OSError):
                pass
            s.bind(("0.0.0.0", port))
            s.setblocking(False)
            self.loop.create_task(self._udp_loop(s, label))
        except Exception as ex:
            print(f"[{label}] UDP bind {port} failed: {ex!r}", flush=True)

    def _open_udp(self, label):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", 0))
        s.setblocking(False)
        port = s.getsockname()[1]
        self.loop.create_task(self._udp_loop(s, label))
        return port

    def _open_udp_audio(self, label):
        """Open a UDP socket for the realtime audio (type-96) stream. The TV sends
        RTP audio to the data port and RTCP to the control port."""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.ioctl(socket.SIO_UDP_CONNRESET, False)
        except (AttributeError, OSError):
            pass
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        except Exception:
            pass
        s.bind(("0.0.0.0", 0))
        s.setblocking(False)
        port = s.getsockname()[1]
        if label == "AUDIO":
            self._audio_data_sock = s
        elif label == "AUDIO-RTCP":
            self._audio_ctrl_sock = s
        self.loop.create_task(self._audio_udp_loop(s, label))
        return port

    @staticmethod
    def _log_rtp(label, npkt, data, addr):
        if len(data) >= 12:
            ver = data[0] >> 6
            pt = data[1] & 0x7F
            seq = int.from_bytes(data[2:4], "big")
            ts = int.from_bytes(data[4:8], "big")
            ssrc = int.from_bytes(data[8:12], "big")
            print(f"[{label}] pkt#{npkt} {len(data)}B from {addr} "
                  f"v={ver} pt={pt} seq={seq} ts={ts} ssrc={ssrc:08x} "
                  f"head={data[:16].hex()}", flush=True)
        else:
            print(f"[{label}] pkt#{npkt} {len(data)}B from {addr} "
                  f"head={data.hex()}", flush=True)

    async def _audio_udp_loop(self, s, label):
        """Capture realtime audio datagrams. Each RTP datagram is length-prefixed
        into audio_stream.bin so an offline tool can re-split them. Decode isn't
        wired yet; this preserves the exact bytes so the key can be verified."""
        loop = asyncio.get_running_loop()
        npkt = 0
        while True:
            try:
                data, addr = await loop.sock_recvfrom(s, 8192)
            except asyncio.CancelledError:
                break
            except Exception:
                break
            if getattr(self, "_stopping", False):
                continue
            npkt += 1
            if label == "AUDIO":
                if self._audio_file is None:
                    self._audio_file = open("audio_stream.bin", "wb")
                    print("\n>>> AUDIO arriving over UDP (RTP) -> audio_stream.bin "
                          "(length-prefixed datagrams) <<<\n", flush=True)
                try:
                    self._audio_file.write(struct.pack("<I", len(data)) + data)
                except ValueError:
                    continue
                self._audio_bytes += len(data)
                if npkt <= 10:
                    self._log_rtp(label, npkt, data, addr)
            elif npkt <= 20:
                print(f"[{label}] ctrl pkt#{npkt} {len(data)}B from {addr} "
                      f"head={data[:16].hex()}", flush=True)

    async def _audio_kickstart(self):
        """EXPERIMENT: the TV negotiates the type-96 audio stream but sends nothing
        until the receiver initiates on the control channel. Send well-formed
        (empty) RTCP Receiver Reports to the TV's audio RTCP port from our control
        socket, to try to make the TV start streaming the audio. Harmless if
        ignored; every send is logged and any reply arrives as an [AUDIO-RTCP]
        packet. Stops as soon as audio actually starts flowing."""
        if not self._audio_tv_rtcp:
            return
        tv_ip, tv_rtcp = self._audio_tv_rtcp
        ssrc = int.from_bytes(os.urandom(4), "big")
        rr = struct.pack("!BBHI", 0x80, 0xC9, 0x0001, ssrc)        # RTCP RR, 0 blocks
        rtp = struct.pack("!BBHII", 0x80, 0x60, 0, 0, ssrc)        # empty RTP (PT 96)
        # Symmetric RTP: many AirPlay senders only start streaming once they have
        # RECEIVED a packet from the receiver's audio endpoints (they learn where
        # to send from our source port). Experiment #1 only spoke from the control
        # socket; now send from BOTH our data and control sockets. The TV told us
        # its RTCP port; its RTP port is usually that ±1, so try all three.
        cand = [tv_rtcp, tv_rtcp - 1, tv_rtcp + 1]
        n = 0
        while not getattr(self, "_stopping", False) and n < 40:
            if self._audio_bytes > 0:
                print("[AUDIO] audio is flowing — stopping kickstart.", flush=True)
                return
            for p in cand:
                if p <= 0 or p > 65535:
                    continue
                try:
                    if self._audio_data_sock is not None:
                        self._audio_data_sock.sendto(rtp, (tv_ip, p))
                    if self._audio_ctrl_sock is not None:
                        self._audio_ctrl_sock.sendto(rr, (tv_ip, p))
                except Exception:
                    pass
            if n == 0:
                print(f"[AUDIO] priming TV ports {cand} from data+ctrl sockets "
                      f"(ssrc={ssrc:08x}); watching for audio…", flush=True)
            n += 1
            await asyncio.sleep(0.5)
        if self._audio_bytes == 0:
            print("[AUDIO] kickstart finished — still no audio from the TV.",
                  flush=True)

    def _remember_audio_params(self, st):
        """Stash the type-96 audio SETUP fields the offline decoder needs, and
        re-dump atv_secrets.json so they're persisted alongside the keys."""
        seed = use_sek = None
        try:
            sc = st.get("streamConnections", {}) or {}
            mdc = sc.get("streamConnectionTypeMediaDataControl", {}) or {}
            seed = mdc.get("streamConnectionKeyEncryptionSeed")
            rtp = sc.get("streamConnectionTypeRTP", {}) or {}
            use_sek = rtp.get("streamConnectionKeyUseStreamEncryptionKey")
        except Exception:
            pass
        self._audio_params = {
            "scid": st.get("streamConnectionID"),
            "ct": st.get("ct"),
            "sr": st.get("sr"),
            "spf": st.get("spf"),
            "audioFormat": st.get("audioFormat"),
            "audioMode": st.get("audioMode"),
            "encryptionSeed": seed,
            "useStreamEncryptionKey": use_sek,
        }
        self._secrets_written = False
        self._dump_secrets()

    async def _accept(self, srv, label):
        loop = asyncio.get_running_loop()
        while True:
            try:
                conn, addr = await loop.sock_accept(srv)
            except Exception:
                break
            print(f"[{label}] TV connected from {addr}", flush=True)
            conn.setblocking(False)
            # A large kernel receive buffer absorbs our processing jitter so the
            # Apple TV never sees a full TCP window (which would stall its mirror
            # pipeline and make the content you're watching buffer).
            try:
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except Exception:
                pass
            loop.create_task(self._read_channel(conn, label))

    async def _read_channel(self, conn, label):
        loop = asyncio.get_running_loop()
        total = 0
        first = True
        while True:
            try:
                data = await loop.sock_recv(conn, 262144)  # drain fast, fewer syscalls
            except Exception:
                break
            if not data:
                print(f"[{label}] closed after {total} bytes", flush=True)
                break
            total += len(data)
            if label == "DATA":
                self._on_video(data, first)
                first = False
            elif label == "AUDIO":
                self._on_audio(data, first)
                first = False
            elif label == "AUDIO-MDC":
                self._on_mdc(data, first)
                first = False
            else:
                print(f"[{label}] {len(data)}B: {M._preview(data, 48)}", flush=True)

    def _on_video(self, data, first):
        # Late chunks can arrive after Stop closed our files; ignore them cleanly.
        if getattr(self, "_stopping", False):
            return
        if self._video_file is None:
            self._video_file = open("mirror_stream.bin", "wb")
            print("\n>>> VIDEO ARRIVING from Apple TV! writing raw (encrypted) "
                  "bytes to mirror_stream.bin <<<\n", flush=True)
        # Buffered write, NO per-chunk flush: flushing every chunk forces a
        # synchronous disk write that stalls the event loop, pauses socket reads,
        # and backpressures the Apple TV -> the content you're watching buffers.
        try:
            self._video_file.write(data)
        except ValueError:
            return  # file already closed at shutdown
        prev = self._video_bytes
        self._video_bytes += len(data)
        # Occasional flush (~every 8 MB) just so a crash loses little; not per chunk.
        if self._video_bytes // (8 * 1024 * 1024) != prev // (8 * 1024 * 1024):
            self._video_file.flush()
        if first:
            print(f"[DATA] first chunk {len(data)}B header: {data[:32].hex()}", flush=True)
            self._dump_secrets()
        # LIVE DECRYPT: once we have the shared secret + video streamConnectionID,
        # feed every byte through the verified ChaCha20-Poly1305 decoder -> out.h264.
        self._live_decrypt(data)
        if self._video_bytes % 200000 < len(data):
            n = self._live_dec.frames_ok if self._live_dec else 0
            print(f"[DATA] received ~{self._video_bytes} bytes so far "
                  f"({n} frames decrypted live)", flush=True)

    def _live_decrypt(self, data):
        if self._live_failed:
            return
        try:
            if self._live_dec is None:
                sk = getattr(self, "shared_key", None)
                scid = self._video_scid
                if not sk or scid is None:
                    return  # keys not ready yet; raw bytes are safe in mirror_stream.bin
                self._live_dec = MD.LiveMirrorDecoder(sk, scid, "out.h264",
                                                      preview=self._live_view)
                print(f"\n>>> LIVE DECRYPT on: key={self._live_dec.key.hex()} "
                      f"-> out.h264 <<<\n", flush=True)
            self._live_dec.feed(data)
        except Exception as ex:
            self._live_failed = True
            print(f"[decode] live decrypt error ({ex!r}); will decode from "
                  f"mirror_stream.bin at the end instead.", flush=True)

    def _on_mdc(self, data, first):
        """Capture the MediaDataControl DataStream. The whole point of the
        experiment: if the TV CONNECTS here, the transport hypothesis is right and
        audio RTP should start arriving on the UDP port right after."""
        if getattr(self, "_stopping", False):
            return
        if self._mdc_file is None:
            self._mdc_file = open("audio_mdc.bin", "wb")
            print("\n>>> MediaDataControl: the TV CONNECTED to the audio control "
                  "channel! writing -> audio_mdc.bin  (watch for [AUDIO] RTP next) <<<\n",
                  flush=True)
        try:
            self._mdc_file.write(data)
        except ValueError:
            return
        prev = self._mdc_bytes
        self._mdc_bytes += len(data)
        if first:
            print(f"[AUDIO-MDC] first chunk {len(data)}B: {data[:48].hex()}", flush=True)
        if self._mdc_bytes % 20000 < len(data):
            print(f"[AUDIO-MDC] received ~{self._mdc_bytes} control bytes", flush=True)

    def _on_audio(self, data, first):
        """Capture the raw type-96 audio stream to its own file (never mixed into
        the video). Decode isn't wired yet; this preserves the bytes for it."""
        if getattr(self, "_stopping", False):
            return
        if self._audio_file is None:
            self._audio_file = open("audio_stream.bin", "wb")
            print("\n>>> AUDIO ARRIVING over TCP! The TV connected to the audio "
                  "DataStream port -- writing raw bytes to audio_stream.bin <<<\n",
                  flush=True)
        try:
            self._audio_file.write(data)
        except ValueError:
            return
        prev = self._audio_bytes
        self._audio_bytes += len(data)
        if first:
            print(f"[AUDIO] first chunk {len(data)}B header: {data[:32].hex()}",
                  flush=True)
        # Periodic progress so a sustained audio flow is obvious in the log.
        if self._audio_bytes % 100000 < len(data):
            print(f"[AUDIO] received ~{self._audio_bytes} bytes so far", flush=True)

    async def _udp_loop(self, s, label):
        loop = asyncio.get_running_loop()
        while True:
            try:
                data, addr = await loop.sock_recvfrom(s, 2048)
            except Exception:
                break
            print(f"[{label}] {len(data)}B from {addr}: {data[:16].hex()}", flush=True)

    def _capture_keys(self, data):
        """Grab ekey/eiv (classic FairPlay mirror flow) from any SETUP, top-level
        or inside a stream. This is the key material the modern flow never sent."""
        def scan(d):
            if not isinstance(d, dict):
                return
            for kk in ("ekey", "eiv", "shk"):
                if kk in d and isinstance(d[kk], (bytes, bytearray)):
                    val = bytes(d[kk])
                    if kk == "ekey" and self._ekey is None:
                        self._ekey = val
                        print(f"\n*** GOT ekey ({len(val)}B) in SETUP -- CLASSIC FLOW! "
                              f"hex={val.hex()} ***", flush=True)
                    if kk == "eiv" and self._eiv is None:
                        self._eiv = val
                        print(f"*** GOT eiv ({len(val)}B) hex={val.hex()} ***", flush=True)
                    if kk == "shk" and self._shk is None:
                        self._shk = val
                        print(f"*** GOT shk ({len(val)}B) -- AUDIO stream key! "
                              f"hex={val.hex()} ***", flush=True)
            for st in d.get("streams", []) or []:
                scan(st)
        try:
            scan(data)
            if self._ekey or self._eiv:
                self._secrets_written = False  # re-dump with the new material
                self._dump_secrets()
        except Exception as ex:
            print(f"[keys] capture_keys error: {ex!r}", flush=True)

    def handle_setup(self, request):
        body = request.body
        data = {}
        if body:
            b = body.encode("latin-1") if isinstance(body, str) else body
            try:
                data = plistlib.loads(b)
            except Exception:
                pass
        self._capture_keys(data)
        # Log the SETUP structure so we can see what's negotiated (esp. audio).
        try:
            def _shape(d):
                if isinstance(d, dict):
                    return {k: (f"<{len(v)}B>" if isinstance(v, (bytes, bytearray))
                               else _shape(v)) for k, v in d.items()}
                if isinstance(d, list):
                    return [_shape(x) for x in d]
                return d
            print(f"[SETUP] plist: {_shape(data)}", flush=True)
        except Exception:
            pass
        if "streams" in data:
            resp_streams = []
            for st in data["streams"]:
                t = st.get("type")
                if "streamConnectionID" in st:
                    self.stream_conn_id = st["streamConnectionID"]
                if t == 96:
                    # tvOS "Valeria" mirror AUDIO. The TV's SETUP asks for THREE
                    # connection types: RTP (UDP audio), RTCP (UDP control), and
                    # streamConnectionTypeMediaDataControl -- a separate ENCRYPTED
                    # TCP "DataStream" that carries the stream's start/anchor/flush
                    # control commands. Every earlier build answered only RTP+RTCP;
                    # the TV ACCEPTED the stream but never sent audio, because in
                    # this newer model it won't start RTP until its MediaDataControl
                    # channel exists to drive it. So now we ALSO advertise a
                    # MediaDataControl TCP port and accept the TV's connection to it.
                    self._audio_scid = st.get("streamConnectionID")
                    self._remember_audio_params(st)
                    sc = st.get("streamConnections") or {}
                    # The encryptionSeed keys the audio DataStream (same HKDF recipe
                    # as video, but salted with this seed instead of the stream id).
                    try:
                        seed = ((sc.get("streamConnectionTypeMediaDataControl") or {})
                                .get("streamConnectionKeyEncryptionSeed"))
                        if seed is not None:
                            self._audio_seed = int(seed)
                            print(f"[AUDIO] encryptionSeed={self._audio_seed} "
                                  f"(unsigned {self._audio_seed & 0xFFFFFFFFFFFFFFFF})",
                                  flush=True)
                    except Exception:
                        pass
                    dport = self._open_udp_audio("AUDIO")       # UDP RTP (audio lands here)
                    cport = self._open_udp_audio("AUDIO-RTCP")  # UDP RTCP
                    conns = {
                        "streamConnectionTypeRTP": {"streamConnectionKeyPort": dport},
                        "streamConnectionTypeRTCP": {"streamConnectionKeyPort": cport},
                    }
                    if self._want_audio:
                        # EXPERIMENTAL: offering the MediaDataControl channel makes the
                        # TV start streaming audio -- but we don't yet speak its control
                        # protocol, so the TV tears the whole mirror down after a few
                        # seconds. Only do it when the user opted in to audio; otherwise
                        # reply RTP+RTCP only (the TV accepts it and the mirror is rock
                        # solid, just silent).
                        mport = self._open_tcp("AUDIO-MDC")
                        conns["streamConnectionTypeMediaDataControl"] = {
                            "streamConnectionKeyPort": mport}
                        extra = f"MediaDataControl(tcp){mport} [+MDC: EXPERIMENTAL]"
                    else:
                        extra = "[no MDC -> stable mirror, no audio]"
                    print(f"[SETUP] AUDIO type=96 -> RTP(udp){dport} RTCP(udp){cport} "
                          f"{extra} (scid={self._audio_scid}, ct={st.get('ct')}, "
                          f"sr={st.get('sr')}, spf={st.get('spf')})", flush=True)
                    resp_streams.append({"type": t, "streamConnections": conns})
                    continue
                if t == 110:
                    self._video_scid = st.get("streamConnectionID")
                dport = self._open_tcp("DATA")
                print(f"[SETUP] stream type={t} -> dataPort {dport} "
                      f"(streamConnectionID={self.stream_conn_id})", flush=True)
                resp_streams.append({"type": t, "dataPort": dport})
            self._dump_secrets()
            payload = plistlib.dumps({"streams": resp_streams}, fmt=plistlib.FMT_BINARY)
        else:
            # In mirror mode the receiver reports eventPort 0 and runs an NTP
            # timing CLIENT that sends requests to the sender's timingPort. Do the
            # same: no event channel, and start timing NOW so the TV sees a live,
            # synced receiver -- AirPlay 2 will not stream until timing is healthy.
            timing_rport = int(data.get("timingPort") or 0)
            tport = (self._start_timing(self.tv_ip, timing_rport)
                     if timing_rport and self.tv_ip else 0)
            self._ports["timing"] = tport
            resp = {"eventPort": 0, "timingPort": tport}
            # Newer iOS/tvOS 27 "combined" flow: the sender asks for the receiver's
            # capabilities INSIDE the control SETUP (combinedGetInfoWithControlSetup).
            # Match what a real receiver does: embed the full /info dict under "info".
            if data.get("combinedGetInfoWithControlSetup"):
                try:
                    resp["info"] = self._build_info_dict()
                    print("[SETUP] combined -> embedding receiver /info in reply",
                          flush=True)
                except Exception as ex:
                    print(f"[SETUP] info embed skipped: {ex!r}", flush=True)
            # NOTE: we deliberately do NOT volunteer a streams/dataPort here.
            # A real receiver never puts streams in the control SETUP reply, and
            # a type-110 stream with no streamConnectionID appears to make the TV
            # reject instantly at RECORD. Reply exactly like a real receiver
            # (info + timing + eventPort 0) and wait for the TV to send its own
            # streams SETUP (handled by the branch above), which carries the real
            # streamConnectionID the video is keyed with.
            print(f"[SETUP] session -> timingPort {tport} "
                  f"(NTP client -> TV:{timing_rport}), eventPort 0", flush=True)
            payload = plistlib.dumps(resp, fmt=plistlib.FMT_BINARY)
        return HttpResponse(
            request.protocol, request.version, 200, "OK",
            {"CSeq": request.headers.get("CSeq", "1"),
             "Content-Type": "application/x-apple-binary-plist"},
            payload,
        )

    def handle_record(self, request):
        # The classic AirPlay RECORD reply carries these headers (no body). A bare
        # 200 may be why the TV gave up right after RECORD.
        return HttpResponse(
            request.protocol, request.version, 200, "OK",
            {"CSeq": request.headers.get("CSeq", "1"),
             "Audio-Latency": "11025",
             "Audio-Jack-Status": "connected; type=analog",
             "Server": "AirTunes/220.68"},
            b"",
        )

    def handle_generic(self, request):
        # Minimal OK so the TV keeps talking and reveals more of the sequence.
        return HttpResponse(
            request.protocol, request.version, 200, "OK",
            {"CSeq": request.headers.get("CSeq", "1")},
            b"",
        )

    def handle_options(self, request):
        # Classic AirPlay/RTSP handshake begins with OPTIONS. A real receiver
        # answers with its supported methods (Public:) and, if the sender sent an
        # Apple-Challenge, an Apple-Response. We log the challenge so we can add
        # the RSA response next if the TV demands it.
        chal = request.headers.get("Apple-Challenge")
        if chal:
            print(f"[OPTIONS] *** Apple-Challenge present: {chal} *** "
                  "(classic auth -- may need Apple-Response)", flush=True)
        hdrs = {
            "CSeq": request.headers.get("CSeq", "1"),
            "Public": ("ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, TEARDOWN, OPTIONS, "
                       "GET_PARAMETER, SET_PARAMETER, POST, GET, PUT"),
            "Server": "AirTunes/220.68",
            "Content-Length": "0",
        }
        return HttpResponse(request.protocol, request.version, 200, "OK", hdrs, b"")


def finalize_decode():
    """After the session: decrypt the full raw capture (mirror_stream.bin) to
    out.h264 with the verified modern-flow key. This is the authoritative pass
    (the live decode is a real-time preview); it always rewrites out.h264 from
    the complete capture, so nothing is lost if live decode started late."""
    if not (os.path.exists("atv_secrets.json") and os.path.exists("mirror_stream.bin")):
        return
    try:
        s = json.loads(open("atv_secrets.json").read())
        buf = open("mirror_stream.bin", "rb").read()
    except Exception as ex:
        print(f"[decode] skipped: {ex!r}", flush=True)
        return
    if len(buf) < 4000:
        print("[decode] little/no video captured; nothing to decrypt.", flush=True)
        return
    scid = s.get("video_scid")
    if scid is None:
        print("[decode] no video streamConnectionID captured; cannot key.", flush=True)
        return
    shared = bytes.fromhex(s["shared_key"])
    print("\n[decode] decrypting mirror_stream.bin with the verified key ...", flush=True)
    out, stats, key = MD.decode_stream(buf, shared, int(scid))
    if stats["video_ok"] == 0:
        print("[decode] 0 frames authenticated -- unexpected; keeping raw capture.",
              flush=True)
        return
    with open("out.h264", "wb") as f:
        f.write(out)
    fps = stats.get("fps", 30.0)
    codec = stats.get("codec", "h264")
    print(f"[decode] *** DECRYPTED ***  key={key.hex()}", flush=True)
    print(f"[decode] frames ok={stats['video_ok']} bad={stats['video_bad']} "
          f"skipped={stats['skipped']} config={stats['config']} "
          f"codec={codec.upper()} fps={fps}", flush=True)
    print(f"[decode] wrote out.h264 ({len(out):,} bytes)", flush=True)
    # Mux to a correctly-timed, seekable MP4 (true fps from the frame timestamps).
    mp4 = _mux_mp4("out.h264", fps=fps, codec=codec)
    if mp4:
        _add_audio_track(mp4, s)   # fold in the decrypted AAC-ELD audio, if any
        print(f"[decode] muxed -> {mp4}", flush=True)
        print(f"[decode] play it:  double-click {mp4}  (or drag into VLC)", flush=True)
    else:
        print("[decode] play it:  drag out.h264 into VLC  "
              "(install ffmpeg to auto-make an .mp4)", flush=True)


def _add_audio_track(video_mp4, secrets):
    """Decrypt the captured mirror audio (type-96 AAC-ELD) and mux it into the
    finished video MP4 in place. No-op if no audio was captured or ffmpeg is
    missing -- the video file is always left playable either way."""
    try:
        if not os.path.exists("audio_stream.bin"):
            return
        scid = secrets.get("audio_scid")
        shared_hex = secrets.get("shared_key")
        if scid is None or not shared_hex:
            return
        import audio_decode as AD
        aus, st = AD.decode_audio_stream("audio_stream.bin",
                                         bytes.fromhex(shared_hex), int(scid))
        if not aus:
            print("[audio] no audio frames decrypted; video saved without sound.",
                  flush=True)
            return
        params = secrets.get("audio_params") or {}
        sr = int(params.get("sr") or 44100)
        spf = int(params.get("spf") or 480)
        secs = len(aus) * spf / float(sr)
        print(f"[audio] decrypted {st['ok']} audio packets -> {len(aus)} AAC-ELD "
              f"frames (~{secs:.1f}s).", flush=True)
        AD.build_eld_m4a(aus, "out_audio.m4a", sr=sr, spf=spf)
        merged = AD.mux_audio_into(video_mp4, "out_audio.m4a", "out_av.mp4")
        if merged and os.path.exists(merged):
            os.replace(merged, video_mp4)       # swap the audio+video file in
            print(f"[audio] *** AUDIO ADDED *** the recording now has sound.",
                  flush=True)
        for tmp in ("out_audio.m4a", "out_av.mp4"):
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except Exception:
                pass
    except Exception as ex:
        print(f"[audio] add-audio skipped ({ex!r}); video saved without sound.",
              flush=True)


def _save_to_captures(started):
    """Move the finished recording into ./captures with a timestamped name:
        captures/Recording_YYYYMMDD_hhmmssAM.mp4   (12-hour clock, AM/PM suffix)
    The working out.mp4/out.h264 are NOT left in the main folder -- the file in
    captures/ is the single copy. When ffmpeg produced an .mp4 that is the only
    thing kept (the intermediate .h264 is discarded); the .h264 is kept only when
    ffmpeg is missing, since then it is the sole playable output."""
    here = Path(__file__).parent
    cap_dir = here / "captures"
    try:
        cap_dir.mkdir(exist_ok=True)
    except Exception as ex:
        print(f"[captures] could not create folder: {ex!r}", flush=True)
        return None
    # 12-hour clock; %p (AM/PM) keeps it unambiguous, e.g. Recording_20261207_094512PM
    stamp = "Recording_" + started.strftime("%Y%m%d_%I%M%S%p")

    def _unique(ext):
        """A path in captures/ that doesn't exist yet, so two recordings in the
        same second never overwrite each other."""
        dst = cap_dir / f"{stamp}.{ext}"
        n = 2
        while dst.exists():
            dst = cap_dir / f"{stamp}_{n}.{ext}"
            n += 1
        return dst

    mp4 = here / "out.mp4"
    h264 = here / "out.h264"
    saved = None
    try:
        if mp4.exists() and mp4.stat().st_size > 0:
            dst = _unique("mp4")
            shutil.move(str(mp4), str(dst))
            saved = dst
            if h264.exists():          # mp4 is the keeper; drop the raw .h264
                h264.unlink()
        elif h264.exists() and h264.stat().st_size > 0:
            dst = _unique("h264")
            shutil.move(str(h264), str(dst))
            saved = dst
    except Exception as ex:
        print(f"[captures] save failed: {ex!r}", flush=True)
    return saved


def _cleanup_session_files():
    """Remove per-session key material and the raw capture once the recording
    has been decoded and saved. They are only useful for decoding THIS session,
    so they are not left on disk. (Kept automatically on a FAILED decode, so the
    capture can still be recovered with decode_capture.py.)

    NOTE: during the audio bring-up we deliberately KEEP atv_secrets.json and
    audio_stream.bin so the encrypted audio can be analysed; only the large raw
    video capture is removed here."""
    for name in ("mirror_stream.bin",):
        p = Path(__file__).with_name(name)
        try:
            if p.exists():
                p.unlink()
        except Exception:
            pass


def _mux_mp4(h264_path, fps=60, codec="h264"):
    """Wrap the Annex-B elementary stream into an MP4 if ffmpeg is available.
    codec: 'h264' or 'hevc' -- HEVC needs the right raw demuxer and the hvc1
    brand tag so Windows / QuickTime will play the resulting MP4."""
    import shutil
    import subprocess
    ff = shutil.which("ffmpeg")
    if not ff:
        return None
    out = os.path.splitext(h264_path)[0] + ".mp4"
    in_fmt = "hevc" if codec == "hevc" else "h264"
    cmd = [ff, "-y", "-loglevel", "error", "-f", in_fmt, "-r", str(fps),
           "-i", h264_path, "-c", "copy"]
    if codec == "hevc":
        cmd += ["-tag:v", "hvc1"]
    cmd.append(out)
    try:
        subprocess.run(cmd, check=True, timeout=300)
        return out if os.path.exists(out) else None
    except Exception as ex:
        print(f"[decode] ffmpeg mux skipped: {ex!r}", flush=True)
        return None


def _take_screenshot(dec):
    """Grab the latest decoded frame from the live decoder and save it as a PNG
    in ./screenshots, named Screenshot_<12h timestamp>.png. Needs ffmpeg.
    Returns the saved path (str) or None."""
    import shutil
    import subprocess
    if dec is None:
        print("[shot] no live decoder yet — start a recording first.", flush=True)
        return None
    data = dec.snapshot_annexb()
    if not data:
        print("[shot] no frame decoded yet — try again in a moment.", flush=True)
        return None
    ff = shutil.which("ffmpeg")
    if not ff:
        print("[shot] a screenshot needs ffmpeg installed.", flush=True)
        return None
    shot_dir = Path(__file__).with_name("screenshots")
    try:
        shot_dir.mkdir(exist_ok=True)
    except Exception as ex:
        print(f"[shot] could not create screenshots folder: {ex!r}", flush=True)
        return None
    codec = getattr(dec, "codec", "h264")
    in_fmt = "hevc" if codec == "hevc" else "h264"
    stamp = datetime.now().strftime("%Y%m%d_%I%M%S%p")   # 12-hour, matches videos
    dst = shot_dir / f"Screenshot_{stamp}.png"
    n = 2
    while dst.exists():
        dst = shot_dir / f"Screenshot_{stamp}_{n}.png"
        n += 1
    tmp = shot_dir / (".shot_tmp." + in_fmt)
    try:
        tmp.write_bytes(data)
        # -update 1 overwrites the same PNG for every decoded frame, so the file
        # left behind is the LAST (most recent) frame in the captured GOP.
        subprocess.run(
            [ff, "-y", "-loglevel", "error", "-f", in_fmt, "-i", str(tmp),
             "-update", "1", "-frames:v", "600", str(dst)],
            check=True, timeout=60)
    except Exception as ex:
        print(f"[shot] ffmpeg could not render the frame: {ex!r}", flush=True)
        try:
            tmp.unlink()
        except Exception:
            pass
        return None
    try:
        tmp.unlink()
    except Exception:
        pass
    if dst.exists() and dst.stat().st_size > 0:
        print(f"[shot] saved screenshot: {dst}", flush=True)
        return str(dst)
    return None


async def fetch_tv_info(conn) -> bytes:
    resp = await conn.send_and_receive(
        "GET", "/info", protocol="RTSP/1.0",
        headers={"User-Agent": "AirPlay/381.13", "X-Apple-HKP": "3"},
    )
    b = resp.body
    return b.encode("latin-1") if isinstance(b, str) else (b or b"")


async def run_session(address, creds_str, port=7101, stop_event=None,
                      max_seconds=3600, width=1920, height=1080, fps=30,
                      live_view=False, shot_event=None, shot_holder=None,
                      audio=False):
    """Record one reverse-mirror session: trigger it, capture + live-decrypt,
    then write out.h264 / out.mp4. Reusable by record.py, main(), and the GUI.

    stop_event: optional threading.Event; set it to stop recording early.
    max_seconds: safety cap on recording length.
    live_view: if True, also open an ffplay window showing the screen live."""
    if not isinstance(sys.stdout, _Tee):
        sys.stdout = _Tee(CAPTURE_FILE)
        print(f"[capture] writing full transcript to {CAPTURE_FILE}", flush=True)
    loop = asyncio.get_running_loop()

    print(f"Opening control channel to {address}:{AIRPLAY_PORT} ...", flush=True)
    conn = await M.open_encrypted(address, creds_str)
    tv_info = await fetch_tv_info(conn)
    print(f"Got TV /info ({len(tv_info)} bytes).", flush=True)
    _dump_info("TV's own /info (its advertised capabilities)", tv_info)

    # Optional live-view window (ffplay). Best-effort; never blocks recording.
    # live_view may be:
    #   - False/None : no live view
    #   - True       : create a window for THIS session and close it at the end
    #   - a LiveView : a window the caller owns (the GUI keeps one open across
    #                  Start/Stop); we feed it but never close it here.
    own_lv = False
    lv = None
    if isinstance(live_view, LiveView):
        lv = live_view
        if not getattr(lv, "enabled", False):   # (re)open if not already showing
            if not lv.start():
                lv = None
    elif live_view:
        # Above 1080p the Apple TV mirrors in HEVC, so the live-view demuxer
        # must match or the window stays black while the file still records.
        lv = LiveView(fps=fps, codec=("hevc" if int(width) >= 3840 else "h264"))
        own_lv = True
        if not lv.start():
            lv = None
            own_lv = False

    # Capture the actual receiver instance the factory builds (the control
    # connection), so we can close its files before the final re-decode.
    holder = {}

    def _factory():
        inst = ReverseReceiver(tv_info, width=width, height=height, fps=fps,
                               live_view=lv, want_audio=audio)
        holder["inst"] = inst
        return inst

    server = await loop.create_server(_factory, "0.0.0.0", port)
    print(f"Receiver listening on TCP {port}. PIN will be 1111.", flush=True)
    print(f"Requesting mirror at {width}x{height}@{fps} "
          f"(lower = less Wi-Fi, less buffering).", flush=True)

    started = datetime.now()   # names the saved file in ./captures
    body = M.build_command(port)
    print(f"Sending APValeria /command (NetworkPort={port}) ...", flush=True)
    resp = await conn.send_and_receive(
        "POST", "/command", protocol="RTSP/1.0",
        headers={"User-Agent": "AirPlay/381.13", "X-Apple-HKP": "3",
                 "Content-Type": "application/x-apple-binary-plist"},
        body=body,
    )
    print(f"TV responded to /command: {resp.code} {resp.message}", flush=True)
    print("\nWatch the Apple TV for a code prompt, enter 1111 when asked.")
    print(f"Recording... press Ctrl+C (or Stop) to finish. Max {max_seconds}s.\n",
          flush=True)
    try:
        elapsed = 0.0
        while elapsed < max_seconds:
            if stop_event is not None and stop_event.is_set():
                print("[rec] stop requested.", flush=True)
                break
            if shot_event is not None and shot_event.is_set():
                shot_event.clear()
                inst = holder.get("inst")
                dec = getattr(inst, "_live_dec", None) if inst else None
                path = _take_screenshot(dec)
                if shot_holder is not None:
                    shot_holder.append(path or "")
            await asyncio.sleep(0.2)
            elapsed += 0.2
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        # release file handles before the authoritative re-decode re-opens out.h264
        inst = holder.get("inst")
        if inst is not None:
            inst._stopping = True   # stop late DATA chunks writing to closed files
            if getattr(inst, "_live_dec", None) is not None:
                n = inst._live_dec.frames_ok
                inst._live_dec.close()
                print(f"[decode] live preview: {n} frames decrypted during the session.",
                      flush=True)
            if getattr(inst, "_video_file", None) is not None:
                try:
                    inst._video_file.close()
                except Exception:
                    pass
            if getattr(inst, "_audio_file", None) is not None:
                try:
                    inst._audio_file.close()
                    print(f"[audio] captured {inst._audio_bytes} raw audio bytes "
                          f"-> audio_stream.bin", flush=True)
                except Exception:
                    pass
            if getattr(inst, "_mdc_file", None) is not None:
                try:
                    inst._mdc_file.close()
                    print(f"[audio] MediaDataControl: {inst._mdc_bytes} bytes "
                          f"-> audio_mdc.bin", flush=True)
                except Exception:
                    pass
            # Experiment summary for the MediaDataControl audio test.
            if getattr(inst, "_audio_seed", None) is not None:
                mdc = getattr(inst, "_mdc_bytes", 0)
                aud = getattr(inst, "_audio_bytes", 0)
                print(f"[AUDIO] result: MediaDataControl {mdc}B, RTP audio {aud}B "
                      f"({'TV CONNECTED to MDC' if mdc else 'TV did NOT connect to MDC'}; "
                      f"{'AUDIO RECEIVED' if aud else 'no RTP audio'}).", flush=True)
            # Close the TV's connection to us, so the Apple TV tears down its
            # reverse-mirror session instead of keeping it half-open (a stale
            # session is what makes the NEXT recording fail to connect).
            t = getattr(inst, "_transport", None)
            if t is not None:
                try:
                    t.close()
                except Exception:
                    pass
        try:
            server.close()
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass
        # Wait for the listen socket to actually close, then pause briefly so the
        # OS frees TCP port before the next recording binds it again. Without
        # this a second Start can fail with a bind / "unable to connect" error
        # (Windows does not release the port instantly).
        try:
            await server.wait_closed()
        except Exception:
            pass
        try:
            await asyncio.sleep(0.6)
        except Exception:
            pass
        if lv is not None and own_lv:   # only close a window we created here;
            lv.stop()                    # a caller-owned one stays open
    finalize_decode()
    saved = _save_to_captures(started)
    if saved:
        print(f"\nSaved this recording to: {saved}", flush=True)
        _cleanup_session_files()   # drop per-session keys + raw capture
    else:
        print("\nNo video was saved -- keeping the raw capture + keys so you "
              "can retry with decode_capture.py.", flush=True)
    print("\nDone.", flush=True)
    return str(saved) if saved else None


async def main():
    """Direct entry point: py atv_receiver.py <TV_ip> [port]  (needs prior pairing).
    For the friendly scan+pair+record flow, run record.py instead."""
    args = sys.argv[1:]
    address = args[0] if len(args) >= 1 else None
    port = int(args[1]) if len(args) >= 2 else 7101
    creds_db = json.loads(CREDS_FILE.read_text()) if CREDS_FILE.exists() else {}
    if address is None and len(creds_db) == 1:
        address = next(iter(creds_db))
    if not address or address not in creds_db:
        print("Usage: py atv_receiver.py <TV_ip> [port]")
        print("No saved pairing for that device. Run record.py (it scans + pairs),")
        print("or pair first with atv_trigger.py.")
        print("Saved:", ", ".join(creds_db) or "(none)")
        return
    await run_session(address, creds_db[address], port)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
