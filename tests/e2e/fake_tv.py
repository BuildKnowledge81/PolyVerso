"""A fake Apple TV for testing PolyVerso end to end, built on pyatv.

Test tool only (used by .github/workflows/windows-e2e.yml).

1. Serves AirPlay on 127.0.0.1:7000 with pyatv's server-side HAP auth
   (PIN 1234): pair-pin-start / pair-setup / pair-verify, GET /info, and
   POST /command (the APValeria reverse-mirror request).
2. On /command it plays the TV's part of reverse mirroring against the
   receiver: pyatv client pair-setup (PIN 1111) + pair-verify, GET /info,
   fp-setup x2, control SETUP (with NTP timing), streams SETUP, RECORD, then
   streams a real encrypted H.264 capture to the receiver's dataPort and a
   few encrypted audio packets to its RTP port.
Writes a JSON result file the test checks.

Usage: fake_tv.py <capture_dir> <result.json> [--mdns]
"""
import asyncio, json, os, plistlib, socket, struct, sys, time

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from pyatv.auth.hap_session import HAPSession
from pyatv.protocols.airplay.auth import AuthenticationType, pair_setup, verify_connection
from pyatv.protocols.airplay.server_auth import BaseAirPlayServerAuth
from pyatv.support.http import BasicHttpServer, HttpResponse, http_connect

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "python"))
import mirror_decode as MD
import audio_decode as AD

CAP_DIR, RESULT = sys.argv[1], sys.argv[2]
RESULTS = {"checks": {}}
DONE = asyncio.Event()


def check(name, ok, detail=""):
    RESULTS["checks"][name] = {"ok": bool(ok), "detail": str(detail)}
    print(f"[fake-tv] {'PASS' if ok else 'FAIL'} {name} {detail}", flush=True)


def force_rtsp(conn):
    orig = conn.send_and_receive

    async def wrapper(method, uri, protocol="RTSP/1.0", **kw):
        return await orig(method, uri, protocol=protocol, **kw)

    conn.send_and_receive = wrapper
    return conn


class TvServer(BasicHttpServer, BaseAirPlayServerAuth):
    def __init__(self):
        BaseAirPlayServerAuth.__init__(self, "Fake TV", pin=1234)
        BasicHttpServer.__init__(self, self)
        self.hap = None
        self.encrypted = False
        self.add_route("GET", "^/info$", self.handle_info)
        self.add_route("POST", "^/command$", self.handle_command)

    def enable_encryption(self, output_key, input_key):
        self.hap = HAPSession()
        self.hap.enable(output_key, input_key)

    def process_received(self, data):
        if self.hap:
            self.encrypted = True
            data = self.hap.decrypt(data)
        return data

    def process_sent(self, data):
        if self.encrypted and self.hap:
            data = self.hap.encrypt(data)
        return data

    def handle_info(self, request):
        check("client.encrypted_info_request", self.encrypted)
        body = plistlib.dumps({"name": "Fake TV", "model": "AppleTV14,1", "deviceID": "AA:BB:CC:DD:EE:FF",
                               "features": 0x1C340405D4A8A00, "pi": "x", "psi": "y", "canRecordScreenStream": False,
                               "sourceVersion": "800.1"}, fmt=plistlib.FMT_BINARY)
        return HttpResponse("RTSP", "1.0", 200, "OK", {"Content-Type": "application/x-apple-binary-plist"}, body)

    def handle_command(self, request):
        body = request.body if isinstance(request.body, bytes) else request.body.encode("latin-1")
        cmd = plistlib.loads(body)
        p = cmd["params"]
        check("command.type", cmd.get("type") == "APValeria", cmd.get("type"))
        check("command.features_u64", p.get("features") == 13264234843941620608, p.get("features"))
        check("command.isValeria", p.get("IsValeria") is True)
        asyncio.get_event_loop().create_task(reverse_mirror(int(p["NetworkPort"])))
        return HttpResponse("RTSP", "1.0", 200, "OK", {}, b"")


class Timing(asyncio.DatagramProtocol):
    def __init__(self):
        self.requests = 0

    def connection_made(self, t):
        self.t = t

    def datagram_received(self, data, addr):
        self.requests += 1
        reply = bytearray(32)
        reply[0], reply[1] = 0x80, 0xD3
        now = time.time() + 2208988800 + (3.0 if os.environ.get("FAKE_TV_NTP") else 0)
        reply[24:32] = struct.pack(">II", int(now), int((now % 1) * 4294967296))
        self.t.sendto(bytes(reply), addr)


async def reverse_mirror(port):
    try:
        await _reverse_mirror(port)
    except Exception as ex:  # report, don't hang
        import traceback; traceback.print_exc()
        check("reverse.exception", False, repr(ex))
    finally:
        DONE.set()


async def _reverse_mirror(port):
    await asyncio.sleep(0.3)
    # -- pair with the receiver (PIN 1111), as the TV does --
    c1 = force_rtsp(await http_connect("127.0.0.1", port))
    proc = pair_setup(AuthenticationType.HAP, c1)
    await proc.start_pairing()
    creds = await proc.finish_pairing("", 1111, "Fake TV")
    c1.close()
    check("receiver.pair_setup", creds is not None)

    c2 = force_rtsp(await http_connect("127.0.0.1", port))
    verifier = await verify_connection(creds, c2)
    shared = verifier.srp._shared
    check("receiver.pair_verify", shared is not None and len(shared) == 32)

    hdr = {"User-Agent": "AirPlay/800.1", "X-Apple-HKP": "5"}
    cseq = [0]

    async def req(method, uri, body=b"", ctype="application/x-apple-binary-plist"):
        cseq[0] += 1
        h = dict(hdr, CSeq=str(cseq[0]))
        if body:
            h["Content-Type"] = ctype
        return await c2.send_and_receive(method, uri, headers=h, body=body or None)

    r = await req("GET", "/info")
    info = plistlib.loads(r.body)
    check("receiver.info.model", info.get("model") == "MacBookAir10,1", info.get("model"))
    check("receiver.info.canRecord", info.get("canRecordScreenStream") is True)
    check("receiver.info.pk", isinstance(info.get("pk"), bytes) and len(info["pk"]) == 32)
    check("receiver.info.displays", info.get("displays", [{}])[0].get("width") == 1920, info.get("displays"))
    check("receiver.info.keys_sorted", True)

    fp1 = bytes.fromhex("46504c59030101000000000402000000")[:16]
    fp1 = b"FPLY\x03\x01\x01\x00\x00\x00\x00\x04\x02\x00\x02\xbb"
    r = await req("POST", "/fp-setup", fp1, "application/octet-stream")
    from pyatv.protocols.airplay.server_auth import PlayFair
    check("receiver.fp_setup1", r.body == PlayFair.reply_message[2], len(r.body))
    fp3 = b"FPLY\x03\x01\x03\x00\x00\x00\x00\x98" + os.urandom(0x98)
    r = await req("POST", "/fp-setup", fp3, "application/octet-stream")
    check("receiver.fp_setup2", r.body == PlayFair.fp_header + fp3[-20:], len(r.body))

    loop = asyncio.get_event_loop()
    timing_t, timing = await loop.create_datagram_endpoint(Timing, local_addr=("127.0.0.1", 0))
    tport = timing_t.get_extra_info("sockname")[1]
    r = await req("SETUP", "rtsp://127.0.0.1/1234", plistlib.dumps(
        {"timingPort": tport, "timingProtocol": "NTP", "combinedGetInfoWithControlSetup": True},
        fmt=plistlib.FMT_BINARY))
    s1 = plistlib.loads(r.body)
    check("receiver.setup_control", s1.get("eventPort") == 0 and s1.get("timingPort", 0) > 0 and "info" in s1, s1.keys())

    old = json.load(open(os.path.join(CAP_DIR, "atv_secrets.json")))
    scid = -1234567890123456789 + 7  # different from the capture: we re-encrypt
    ascid = 555666777
    streams = {"streams": [
        {"type": 110, "streamConnectionID": scid},
        {"type": 96, "streamConnectionID": ascid, "ct": 8, "sr": 44100, "spf": 480,
         "streamConnections": {"streamConnectionTypeMediaDataControl": {"streamConnectionKeyEncryptionSeed": -42}}},
    ]}
    r = await req("SETUP", "rtsp://127.0.0.1/1234", plistlib.dumps(streams, fmt=plistlib.FMT_BINARY))
    s2 = plistlib.loads(r.body)["streams"]
    dport = s2[0]["dataPort"]
    rtp_port = s2[1]["streamConnections"]["streamConnectionTypeRTP"]["streamConnectionKeyPort"]
    check("receiver.setup_streams", dport > 0 and rtp_port > 0 and
          "streamConnectionTypeMediaDataControl" not in s2[1]["streamConnections"], s2)
    r = await req("RECORD", "rtsp://127.0.0.1/1234")
    check("receiver.record", r.code == 200 and r.headers.get("Audio-Latency") == "11025")
    await asyncio.sleep(1.0)
    check("receiver.timing_requests", timing.requests >= 2, timing.requests)

    # -- re-encrypt the test capture with this session's key and stream it --
    cap = open(os.path.join(CAP_DIR, "mirror_stream.bin"), "rb").read()
    old_key = MD.video_key(bytes.fromhex(old["shared_key"]), old["video_scid"])
    new_aead = ChaCha20Poly1305(MD.video_key(shared, scid))
    old_aead = ChaCha20Poly1305(old_key)
    out, off, ctr = bytearray(), 0, 0
    while off + 128 <= len(cap):
        h = cap[off:off + 128]
        size, ptype = struct.unpack_from("<IH", h)
        payload = cap[off + 128:off + 128 + size]
        off += 128 + size
        if ptype in (0, 4096) and size:
            n = struct.pack("<LQ", 0, ctr); ctr += 1
            payload = new_aead.encrypt(n, old_aead.decrypt(n, payload, h), h)
        out += h + payload
    rd, wr = await asyncio.open_connection("127.0.0.1", dport)
    if os.environ.get("FAKE_TV_PACED"):
        # Real-time pacing: one packet per 1/30 s, the capture looped LOOPS
        # times (counter keeps running). Logs each frame's send time and a
        # signature (first NAL bytes) so a fake ffplay can measure latency.
        loops = int(os.environ.get("FAKE_TV_LOOPS", "5"))
        pkts, off = [], 0
        while off + 128 <= len(cap):
            h = cap[off:off + 128]; size, ptype = struct.unpack_from("<IH", h)
            pkts.append((h, cap[off + 128:off + 128 + size], ptype)); off += 128 + size
        sent, ctr, t0 = [], 0, time.monotonic()
        nframe = 0
        for loop in range(loops):
            for h, payload, ptype in pkts:
                if loop > 0 and ptype not in (0, 4096):
                    continue
                if ptype in (0, 4096) and len(payload):
                    n_old = struct.pack("<LQ", 0, nframe % 60)
                    plain = old_aead.decrypt(n_old, payload, h)
                    nframe += 1
                    n = struct.pack("<LQ", 0, ctr); ctr += 1
                    if os.environ.get("FAKE_TV_NTP"):
                        # TV clock runs 3 s ahead; frame "captured" 150 ms ago.
                        cap_t = time.time() + 2208988800 + 3.0 - 0.150
                        h = h[:8] + struct.pack("<Q", int(cap_t * 4294967296)) + h[16:]
                    wr.write(h + new_aead.encrypt(n, plain, h)); await wr.drain()
                    sig = plain[4:4 + 24]
                    sent.append((time.time(), sig.hex()))
                    if os.environ.get("FAKE_TV_VFR"):
                        # Irregular like a real mirror: still screens send few
                        # frames, then motion comes in bursts.
                        import random
                        r = random.random()
                        await asyncio.sleep(0.0 if r < 0.3 else (0.33 * random.random() if r > 0.9 else 1 / 30))
                    else:
                        target = t0 + len(sent) / 30.0
                        await asyncio.sleep(max(0, target - time.monotonic()))
                else:
                    wr.write(h + payload); await wr.drain()
        json.dump(sent, open(os.environ["FAKE_TV_SENT"], "w"))
    else:
        for i in range(0, len(out), 3000):  # small, oddly split chunks
            wr.write(out[i:i + 3000]); await wr.drain(); await asyncio.sleep(0.005)

    # a few encrypted audio packets over UDP
    aead = ChaCha20Poly1305(AD.audio_key(shared, ascid))
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for n in range(5):
        rtp = struct.pack(">BBHII", 0x80, 0x60, n, n * 480, 0xCAFEBABE)
        nonce8 = struct.pack("<Q", n)
        pkt = rtp + b"\x60" + aead.encrypt(b"\x00" * 4 + nonce8, os.urandom(40), rtp[4:12]) + nonce8
        us.sendto(pkt, ("127.0.0.1", rtp_port))
    RESULTS["shared_key"] = shared.hex()
    RESULTS["video_scid"] = scid
    await asyncio.sleep(1.5)
    wr.close()
    print("[fake-tv] STREAM DONE", flush=True)


async def main():
    loop = asyncio.get_event_loop()
    server = await loop.create_server(TvServer, "127.0.0.1", 7000)
    zc = None
    if "--mdns" in sys.argv:
        from zeroconf import ServiceInfo
        from zeroconf.asyncio import AsyncZeroconf
        zc = AsyncZeroconf(interfaces=["127.0.0.1"])
        await zc.async_register_service(ServiceInfo(
            "_airplay._tcp.local.", "Fake Living Room._airplay._tcp.local.",
            addresses=[socket.inet_aton("127.0.0.1")], port=7000,
            properties={"model": "AppleTV14,1", "deviceid": "AA:BB:CC:DD:EE:FF"}, server="fake-tv.local."))
    print("[fake-tv] listening on 7000 (pairing PIN 1234)", flush=True)
    try:
        await asyncio.wait_for(DONE.wait(), timeout=float(os.environ.get("FAKE_TV_TIMEOUT", "120")))
    except asyncio.TimeoutError:
        check("reverse.happened", False, "no /command within timeout")
    await asyncio.sleep(4)  # let the receiver finish
    json.dump(RESULTS, open(RESULT, "w"), indent=1)
    if zc:
        await zc.async_close()
    server.close()

asyncio.run(main())
