"""Build a synthetic encrypted reverse-mirror capture from a real H.264/HEVC
elementary stream, exactly as the Apple TV frames it, plus an encrypted audio
capture. Usage: make_capture.py <codec h264|hevc> <outdir>"""
import json, os, struct, subprocess, sys
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

sys.path.insert(0, sys.argv[3] if len(sys.argv) > 3 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "python"))
import mirror_decode as MD
import audio_decode as AD

codec, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
es = os.path.join(out, "src." + codec)
enc = "libx264" if codec == "h264" else "libx265"
subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i",
                os.environ.get("CAP_SRC", "testsrc=size=320x240:rate=30"), "-t", "2", "-c:v", enc,
                "-bf", "0", "-g", "15"] + os.environ.get("CAP_X264_ARGS", "").split() + (["-x265-params", "log-level=error"] if codec == "hevc" else [])
               + ["-f", codec, es], check=True)
data = open(es, "rb").read()

# split Annex-B into NAL units
nals, i = [], 0
starts = []
while True:
    p = data.find(b"\x00\x00\x01", i)
    if p < 0: break
    starts.append(p); i = p + 3
for k, s in enumerate(starts):
    e = starts[k + 1] if k + 1 < len(starts) else len(data)
    nal = data[s + 3:e]
    while nal.endswith(b"\x00"): nal = nal[:-1]
    nals.append(nal)

def ntype(n): return (n[0] & 0x1F) if codec == "h264" else ((n[0] >> 1) & 0x3F)
if codec == "h264":
    ps = {7: [], 8: []}
    frames, cur = [], []
    for n in nals:
        t = ntype(n)
        if t in (7, 8): ps[t].append(n); continue
        cur.append(n)
        if t in (1, 5): frames.append(cur); cur = []
    sps, pps = ps[7][0], ps[8][0]
    cfg = bytes([1, sps[1], sps[2], sps[3], 0xFF, 0xE1]) + struct.pack(">H", len(sps)) + sps + b"\x01" + struct.pack(">H", len(pps)) + pps
else:
    arrays = {32: [], 33: [], 34: []}
    frames, cur = [], []
    for n in nals:
        t = ntype(n)
        if t in arrays:
            if not arrays[t]: arrays[t].append(n)
            continue
        cur.append(n)
        if t < 32: frames.append(cur); cur = []
    cfg = b"\x01" + b"\x00" * 21 + bytes([3])
    for t in (32, 33, 34):
        cfg += bytes([0x80 | t]) + struct.pack(">H", 1) + struct.pack(">H", len(arrays[t][0])) + arrays[t][0]

shared = os.urandom(32)
scid = -1234567890123456789  # negative on purpose: must be treated as unsigned
key = MD.video_key(shared, scid)
aead = ChaCha20Poly1305(key)

def header(size, ptype, ts):
    h = struct.pack("<IHHQ", size, ptype, 0, ts)
    return h + os.urandom(128 - len(h))

cap = bytearray()
cap += header(0, 0x1234, 0)                       # header-only control packet
cap += header(len(cfg), 1, 0) + cfg               # codec config (clear)
ts, counter = 1 << 40, 0
for fi, f in enumerate(frames):
    payload = b"".join(struct.pack(">I", len(n)) + n for n in f)
    ptype = 0 if fi % 2 == 0 else 4096
    h = header(len(payload) + 16, ptype, ts)
    cap += h + aead.encrypt(struct.pack("<LQ", 0, counter), payload, h)
    counter += 1; ts += (1 << 32) // 30
    if fi == 5:
        ctl = b"heartbeat"
        cap += header(len(ctl), 0x0005, 0) + ctl  # cleartext control (skip)
open(os.path.join(out, "mirror_stream.bin"), "wb").write(cap)

# --- audio: length-prefixed RTP with one redundant block ---
ascid = 987654321
akey = AD.audio_key(shared, ascid)
aaead = ChaCha20Poly1305(akey)
abin = bytearray()
for n in range(50):
    red = os.urandom(20)
    prim = os.urandom(60 + n)
    rtp = struct.pack(">BBHII", 0x80, 0x60, n, n * 480, 0xCAFEBABE)
    redhdr = struct.pack(">I", 0x80000000 | len(red)) + b"\x60"
    nonce8 = struct.pack("<Q", 1000 + n)
    ct = aaead.encrypt(b"\x00" * 4 + nonce8, red + prim, rtp[4:12])
    pkt = rtp + redhdr + ct + nonce8
    abin += struct.pack("<I", len(pkt)) + pkt
open(os.path.join(out, "audio_stream.bin"), "wb").write(abin)

json.dump({"shared_key": shared.hex(), "video_scid": scid, "audio_scid": ascid,
           "audio_params": {"sr": 44100, "spf": 480}},
          open(os.path.join(out, "atv_secrets.json"), "w"))

# --- Python reference outputs ---
ref, stats, k = MD.decode_stream(bytes(cap), shared, scid)
open(os.path.join(out, "ref.h264"), "wb").write(ref)
aus, st = AD.decode_audio_stream(os.path.join(out, "audio_stream.bin"), shared, ascid)
AD.build_eld_m4a(aus, os.path.join(out, "ref_audio.m4a"), sr=44100, spf=480)
print(json.dumps({"frames": len(frames), "stats": stats, "audio_ok": st["ok"], "audio_bad": st["bad"]}))
