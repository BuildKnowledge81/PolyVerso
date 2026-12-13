"""
mirror_decode.py  -  Decrypt modern AirPlay-2 reverse-mirror video (Valeria flow).

VERIFIED against a live Apple TV capture (ffprobe: H.264 High L4.0 1920x1080,
every frame's Poly1305 tag authenticates). Pure Python; the only dependency is
the `cryptography` package. No Mac, no jailbreak, no FairPlay ekey.

Recipe
------
  key   = HKDF-SHA512(
              ikm  = pair-verify X25519 shared secret,
              salt = b"DataStream-Salt" + ascii(unsigned 64-bit streamConnectionID),
              info = b"DataStream-Output-Encryption-Key")                 -> 32 bytes
  cipher= ChaCha20-Poly1305 (AEAD)
  nonce = b"\\x00\\x00\\x00\\x00" + LE64(frame_counter)     # starts at 0
  AAD   = the full 128-byte packet header
  wire  = header[128] || ciphertext || tag[16]             # size field includes tag

Packet header (little-endian):
  [0:4]  u32  payload size (ciphertext + 16-byte tag for encrypted frames)
  [4:6]  u16  type:  1 = codec config (cleartext avcC);  0 or 4096 = video (encrypted);
                     anything else = cleartext control/heartbeat (skip, no counter tick)
  [6:8]  u16  subtype
  [8:16] u64  timestamp
Decrypted video payload is length-prefixed NAL units (4-byte big-endian length).
"""
import struct
import hashlib
import hmac
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

HEADER_SIZE = 128
TAG_SIZE = 16
VIDEO_TYPES = (0, 4096)
CONFIG_TYPE = 1
NTP_RATE = 1 << 32   # header timestamps are in units of 1/2^32 second (NTP fraction)


def fps_from_timestamps(ts_list, default=30.0):
    """Derive the stream's frame rate from per-frame header timestamps.
    The cadence is effectively constant, so the median delta gives the rate."""
    if len(ts_list) < 3:
        return default
    deltas = sorted(b - a for a, b in zip(ts_list, ts_list[1:]) if b > a)
    if not deltas:
        return default
    med = deltas[len(deltas) // 2]
    if med <= 0:
        return default
    fps = NTP_RATE / med
    if not (1.0 <= fps <= 240.0):
        return default
    return round(fps, 3)


def hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        okm += t
        i += 1
    return okm[:length]


def video_key(shared_secret: bytes, stream_connection_id: int) -> bytes:
    uid = stream_connection_id & 0xFFFFFFFFFFFFFFFF          # unsigned; never a '-'
    return hkdf_sha512(shared_secret,
                       b"DataStream-Salt" + str(uid).encode(),
                       b"DataStream-Output-Encryption-Key", 32)


def _nonce(counter: int) -> bytes:
    return struct.pack("<LQ", 0, counter)


def avcc_to_annexb(avcc: bytes) -> bytes:
    """Convert an avcC codec-config record to Annex-B SPS/PPS NAL units."""
    try:
        i, res = 5, b""
        nsps = avcc[i] & 0x1f
        i += 1
        for _ in range(nsps):
            l = struct.unpack_from(">H", avcc, i)[0]
            i += 2
            res += b"\x00\x00\x00\x01" + avcc[i:i + l]
            i += l
        npps = avcc[i]
        i += 1
        for _ in range(npps):
            l = struct.unpack_from(">H", avcc, i)[0]
            i += 2
            res += b"\x00\x00\x00\x01" + avcc[i:i + l]
            i += l
        return res
    except Exception:
        return b""


def hvcc_to_annexb(hvcc: bytes) -> bytes:
    """Convert an hvcC (HEVC) codec-config record to Annex-B VPS/SPS/PPS NALs.

    hvcC layout: 22 fixed bytes, then [22]=numOfArrays, then each array is
    1 byte (array_completeness<<7 | NAL_unit_type), 2 bytes numNalus, then
    for each NAL a 2-byte length + the NAL bytes."""
    try:
        if len(hvcc) < 23:
            return b""
        num_arrays = hvcc[22]
        i, res = 23, b""
        for _ in range(num_arrays):
            i += 1  # array_completeness | NAL_unit_type
            num_nalus = struct.unpack_from(">H", hvcc, i)[0]
            i += 2
            for _ in range(num_nalus):
                l = struct.unpack_from(">H", hvcc, i)[0]
                i += 2
                res += b"\x00\x00\x00\x01" + hvcc[i:i + l]
                i += l
        return res
    except Exception:
        return b""


def _looks_like_avcc(p: bytes) -> bool:
    """True if p is an H.264 avcC record (vs an HEVC hvcC record). Both start
    with version byte 1, so we check avcC's fixed high-bit reserved fields and
    that the first parameter set is actually an H.264 SPS (NAL type 7)."""
    if len(p) < 8 or p[0] != 1:
        return False
    if (p[4] & 0xFC) != 0xFC or (p[5] & 0xE0) != 0xE0:
        return False
    if (p[5] & 0x1F) < 1:
        return False
    try:
        l = struct.unpack_from(">H", p, 6)[0]
        if l < 1 or 8 + l > len(p):
            return False
        return (p[8] & 0x1F) == 7      # H.264 SPS NAL type
    except Exception:
        return False


def config_to_annexb(payload: bytes):
    """Convert a codec-config packet to Annex-B, auto-detecting H.264 vs HEVC.
    Returns (annexb_bytes, codec) where codec is 'h264' or 'hevc'."""
    if _looks_like_avcc(payload):
        return avcc_to_annexb(payload), "h264"
    blob = hvcc_to_annexb(payload)
    if blob:
        return blob, "hevc"
    return avcc_to_annexb(payload), "h264"   # last resort


def annexb_has_keyframe(blob: bytes, codec: str) -> bool:
    """True if the Annex-B blob contains a keyframe or parameter-set NAL, i.e.
    a point a decoder can start from. Used to anchor the screenshot GOP buffer."""
    i, L = 0, len(blob)
    while True:
        p = blob.find(b"\x00\x00\x01", i)
        if p < 0 or p + 3 >= L:
            return False
        b0 = blob[p + 3]
        if codec == "hevc":
            t = (b0 >> 1) & 0x3F
            if t in (16, 17, 18, 19, 20, 21, 32, 33, 34):   # IRAP / VPS / SPS / PPS
                return True
        else:
            t = b0 & 0x1F
            if t in (5, 7, 8):                               # IDR / SPS / PPS
                return True
        i = p + 3


def nalus_to_annexb(payload: bytes) -> bytes:
    """Convert length-prefixed (4-byte BE) NAL units to Annex-B start codes."""
    out, j = b"", 0
    while j + 4 <= len(payload):
        l = struct.unpack_from(">I", payload, j)[0]
        j += 4
        if l == 0 or j + l > len(payload):
            break
        out += b"\x00\x00\x00\x01" + payload[j:j + l]
        j += l
    return out


class LiveMirrorDecoder:
    """Feed raw TCP bytes as they arrive; get Annex-B H.264 written out live.

    Handles packets split or coalesced across TCP reads by buffering until a
    whole header+payload is present. Writes to `out_path` (an .h264 elementary
    stream, playable in VLC / mux-able with ffmpeg)."""

    def __init__(self, shared_secret: bytes, stream_connection_id: int,
                 out_path: str = "out.h264", preview=None):
        self.key = video_key(shared_secret, stream_connection_id)
        self.aead = ChaCha20Poly1305(self.key)
        self.counter = 0
        self.buf = bytearray()
        self.out = open(out_path, "wb")
        self.out_path = out_path
        self.config_seen = 0
        self.codec = "h264"          # detected from the first config packet
        self._cfg_annexb = b""       # latest codec config (VPS/SPS/PPS), for stills
        self._gop = bytearray()      # Annex-B from the last keyframe to now
        self._gop_cap = 24 * 1024 * 1024
        self.frames_ok = 0
        self.frames_bad = 0
        self.skipped = 0
        # Optional best-effort live-view sink (object with .feed(bytes)); it
        # receives the same Annex-B units as out.h264 but must never block us.
        self.preview = preview

    def feed(self, data: bytes) -> None:
        self.buf += data
        while True:
            if len(self.buf) < HEADER_SIZE:
                return
            size = struct.unpack_from("<I", self.buf, 0)[0]
            ptype = struct.unpack_from("<H", self.buf, 4)[0]
            if size == 0:
                # Header-only control packet (no payload). Consume just the
                # 128-byte header and continue; it does NOT tick the counter.
                # (Some sessions open with one of these; stopping here would
                # discard the whole stream.)
                del self.buf[:HEADER_SIZE]
                self.skipped += 1
                continue
            if size > 8_000_000:
                # desync: drop one byte and resync (rare; keeps us from wedging)
                del self.buf[0]
                continue
            if len(self.buf) < HEADER_SIZE + size:
                return  # wait for the rest of this packet
            hdr = bytes(self.buf[:HEADER_SIZE])
            payload = bytes(self.buf[HEADER_SIZE:HEADER_SIZE + size])
            del self.buf[:HEADER_SIZE + size]
            self._handle(hdr, ptype, payload)

    def _handle(self, hdr: bytes, ptype: int, payload: bytes) -> None:
        # No per-frame flush: flushing on every frame stalls the caller's event
        # loop and causes TCP backpressure to the Apple TV (-> playback buffering).
        # Python's buffered writer batches writes; we flush only at close().
        if ptype == CONFIG_TYPE:
            blob, codec = config_to_annexb(payload)
            self.codec = codec
            self._cfg_annexb = blob
            self.out.write(blob)
            if self.preview is not None:
                self.preview.feed(blob)
            if self.config_seen == 0:
                print(f"[decode] codec: {codec.upper()}", flush=True)
            self.config_seen += 1
        elif ptype in VIDEO_TYPES:
            try:
                pt = self.aead.decrypt(_nonce(self.counter), payload, hdr)
                blob = nalus_to_annexb(pt)
                self.out.write(blob)
                if self.preview is not None:
                    self.preview.feed(blob)
                # Keep a rolling GOP (from the latest keyframe) for screenshots.
                if annexb_has_keyframe(blob, self.codec):
                    self._gop = bytearray(blob)
                else:
                    self._gop += blob
                    if len(self._gop) > self._gop_cap:
                        del self._gop[:len(self._gop) - self._gop_cap]
                self.frames_ok += 1
            except Exception:
                self.frames_bad += 1
            self.counter += 1
        else:
            self.skipped += 1  # cleartext control/heartbeat: no counter tick

    def snapshot_annexb(self) -> bytes:
        """Annex-B bytes (config + current GOP) to extract a still frame from,
        or b'' if no decodable frame has arrived yet."""
        if not self._gop:
            return b""
        return bytes(self._cfg_annexb) + bytes(self._gop)

    def flush(self) -> None:
        try:
            self.out.flush()
        except Exception:
            pass

    def close(self) -> None:
        try:
            self.out.close()
        except Exception:
            pass


def decode_stream(data: bytes, shared_secret: bytes, stream_connection_id: int):
    """Batch-decode a full raw capture. Returns (annexb_bytes, stats, key)."""
    key = video_key(shared_secret, stream_connection_id)
    aead = ChaCha20Poly1305(key)
    out = bytearray()
    counter = 0
    stats = {"config": 0, "video_ok": 0, "video_bad": 0, "skipped": 0,
             "fps": 30.0, "codec": "h264"}
    ts_list = []
    off = 0
    while off + HEADER_SIZE <= len(data):
        hdr = data[off:off + HEADER_SIZE]
        size = struct.unpack_from("<I", hdr, 0)[0]
        ptype = struct.unpack_from("<H", hdr, 4)[0]
        if size == 0:
            # Header-only control packet: skip past the header, no counter tick.
            off += HEADER_SIZE
            stats["skipped"] += 1
            continue
        if size > 8_000_000 or off + HEADER_SIZE + size > len(data):
            break
        payload = data[off + HEADER_SIZE: off + HEADER_SIZE + size]
        off += HEADER_SIZE + size
        if ptype == CONFIG_TYPE:
            blob, codec = config_to_annexb(payload)
            out += blob
            stats["config"] += 1
            stats["codec"] = codec
        elif ptype in VIDEO_TYPES:
            ts_list.append(struct.unpack_from("<Q", hdr, 8)[0])
            try:
                pt = aead.decrypt(_nonce(counter), payload, hdr)
                out += nalus_to_annexb(pt)
                stats["video_ok"] += 1
            except Exception:
                stats["video_bad"] += 1
            counter += 1
        else:
            stats["skipped"] += 1
    stats["fps"] = fps_from_timestamps(ts_list)
    return bytes(out), stats, key
