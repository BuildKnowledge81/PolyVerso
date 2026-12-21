"""
audio_decode.py  -  Decrypt the AirPlay-2 mirror AUDIO stream (type 96, AAC-ELD)
and build an audio track that ffmpeg can mux into the recording.

VERIFIED end-to-end against a real Apple TV capture:
  key    = HKDF-SHA512(ikm = pair-verify shared secret,
                       salt = b"DataStream-Salt" + ascii(unsigned64(AUDIO streamConnectionID)),
                       info = b"DataStream-Output-Encryption-Key")[:32]
  cipher = ChaCha20-Poly1305 (same as video)
  nonce  = b"\\x00\\x00\\x00\\x00" + the packet's 8-byte LE counter trailer
  aad    = RTP bytes [4:12] (timestamp + ssrc)
  wire   = 12B RTP header | RFC2198 redundancy headers | ciphertext | tag[16] | nonce[8]

Each decrypted payload is [redundant blocks...][primary block]; we keep the
primary AAC-ELD access unit. The AUs are wrapped in a minimal .m4a (AAC-ELD),
which ffmpeg transcodes to normal AAC when muxing into the final video.
"""
import struct
import hashlib
import hmac
import os
import shutil
import subprocess

from mirror_decode import hkdf_sha512  # reuse the verified HKDF


def audio_key(shared_secret: bytes, audio_scid: int) -> bytes:
    uid = audio_scid & 0xFFFFFFFFFFFFFFFF
    return hkdf_sha512(shared_secret,
                       b"DataStream-Salt" + str(uid).encode(),
                       b"DataStream-Output-Encryption-Key", 32)


def _parse_rfc2198(d: bytes):
    """Return (header_end_offset, [redundant_block_lengths])."""
    i = 12
    red = []
    while i < len(d):
        b = d[i]
        if b & 0x80:                       # 4-byte redundant-block header
            red.append(int.from_bytes(d[i:i + 4], "big") & 0x3FF)
            i += 4
        else:                              # 1-byte primary header -> done
            i += 1
            break
    return i, red


def decode_audio_stream(audio_bin_path, shared_secret, audio_scid):
    """Decrypt audio_stream.bin (length-prefixed RTP datagrams). Returns the list
    of primary AAC-ELD access units, in capture order."""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    raw = open(audio_bin_path, "rb").read()
    key = audio_key(shared_secret, int(audio_scid))
    aead = ChaCha20Poly1305(key)
    aus = []
    ok = bad = 0
    off = 0
    while off + 4 <= len(raw):
        ln = struct.unpack_from("<I", raw, off)[0]
        off += 4
        d = raw[off:off + ln]
        off += ln
        if len(d) < 12 + 24:
            continue
        try:
            he, red = _parse_rfc2198(d)
            nonce = b"\x00\x00\x00\x00" + d[-8:]
            pt = aead.decrypt(nonce, d[he:-24] + d[-24:-8], d[4:12])
            au = pt[sum(red):]             # drop redundant copies, keep primary
            if au:
                aus.append(au)
            ok += 1
        except Exception:
            bad += 1
    return aus, {"ok": ok, "bad": bad}


# ---- minimal AAC-ELD .m4a muxer -------------------------------------------

def eld_asc(sr=44100, ch=2, spf=480) -> bytes:
    """Build the AAC-ELD AudioSpecificConfig."""
    idx = {96000: 0, 88200: 1, 64000: 2, 48000: 3, 44100: 4,
           32000: 5, 24000: 6, 22050: 7, 16000: 8}.get(sr, 4)
    v = n = 0

    def w(val, bits):
        nonlocal v, n
        v = (v << bits) | (val & ((1 << bits) - 1))
        n += bits
    w(31, 5); w(39 - 32, 6)                # AOT 39 (ELD), escaped
    w(idx, 4); w(ch, 4)
    w(1 if spf == 480 else 0, 1)           # frameLengthFlag
    w(0, 1); w(0, 1); w(0, 1)              # resilience flags
    w(0, 1)                                # ldSbrPresentFlag
    w(0, 4)                                # ELDEXT_TERM
    pad = (8 - n % 8) % 8
    v <<= pad; n += pad
    return v.to_bytes(n // 8, "big")


def _box(t, *parts):
    body = b"".join(parts)
    return struct.pack(">I", 8 + len(body)) + t + body


def _full(t, ver, flags, *parts):
    return _box(t, struct.pack(">I", (ver << 24) | flags), *parts)


_MATRIX = bytes.fromhex("00010000000000000000000000000000000100000000"
                        "00000000000000000000000040000000")  # 9x u32 = 36 bytes


def build_eld_m4a(aus, path, sr=44100, ch=2, spf=480):
    """Wrap raw AAC-ELD AUs in a minimal .m4a so ffmpeg can read/transcode them."""
    n = len(aus)
    mdat_data = b"".join(aus)
    sizes = [len(a) for a in aus]
    dur = n * spf

    def desc(tag, payload):
        return bytes([tag, 0x80, 0x80, 0x80, len(payload)]) + payload
    dsi = desc(0x05, eld_asc(sr, ch, spf))
    dcd = desc(0x04, bytes([0x40, 0x15]) + b"\x00\x00\x00"
               + struct.pack(">I", 128000) + struct.pack(">I", 128000) + dsi)
    esds = _full(b"esds", 0, 0, desc(0x03, struct.pack(">H", 1) + b"\x00" + dcd
                                     + desc(0x06, b"\x02")))
    mp4a = _box(b"mp4a", b"\x00" * 6 + struct.pack(">H", 1) + b"\x00" * 8
                + struct.pack(">H", ch) + struct.pack(">H", 16) + b"\x00" * 4
                + struct.pack(">H", sr) + b"\x00\x00" + esds)
    stsd = _full(b"stsd", 0, 0, struct.pack(">I", 1) + mp4a)
    stts = _full(b"stts", 0, 0, struct.pack(">I", 1) + struct.pack(">II", n, spf))
    stsc = _full(b"stsc", 0, 0, struct.pack(">I", 1) + struct.pack(">III", 1, n, 1))
    stsz = _full(b"stsz", 0, 0, struct.pack(">I", 0) + struct.pack(">I", n)
                 + b"".join(struct.pack(">I", x) for x in sizes))
    smhd = _full(b"smhd", 0, 0, b"\x00\x00\x00\x00")
    dref = _full(b"dref", 0, 0, struct.pack(">I", 1) + _full(b"url ", 0, 1))
    dinf = _box(b"dinf", dref)
    mdhd = _full(b"mdhd", 0, 0, struct.pack(">IIII", 0, 0, sr, dur)
                 + struct.pack(">H", 0x55C4) + b"\x00\x00")
    hdlr = _full(b"hdlr", 0, 0, b"\x00\x00\x00\x00" + b"soun" + b"\x00" * 12 + b"audio\x00")
    tkhd = _full(b"tkhd", 0, 7, struct.pack(">IIIII", 0, 0, 1, 0, dur) + b"\x00" * 8
                 + struct.pack(">HHHH", 0, 0, 0x0100, 0) + _MATRIX + struct.pack(">II", 0, 0))
    mvhd = _full(b"mvhd", 0, 0, struct.pack(">IIII", 0, 0, sr, dur)
                 + struct.pack(">I", 0x00010000) + struct.pack(">H", 0x0100) + b"\x00" * 10
                 + _MATRIX + b"\x00" * 24 + struct.pack(">I", 2))

    def assemble(stco):
        stbl = _box(b"stbl", stsd, stts, stsc, stsz, stco)
        minf = _box(b"minf", smhd, dinf, stbl)
        mdia = _box(b"mdia", mdhd, hdlr, minf)
        trak = _box(b"trak", tkhd, mdia)
        return _box(b"moov", mvhd, trak)
    ftyp = _box(b"ftyp", b"M4A " + struct.pack(">I", 0) + b"M4A mp42isom")
    moov0 = assemble(_full(b"stco", 0, 0, struct.pack(">II", 1, 0)))
    mdat_off = len(ftyp) + len(moov0) + 8
    moov = assemble(_full(b"stco", 0, 0, struct.pack(">II", 1, mdat_off)))
    with open(path, "wb") as f:
        f.write(ftyp + moov + _box(b"mdat", mdat_data))
    return path


def mux_audio_into(video_mp4, audio_m4a, out_mp4):
    """Combine the video MP4 and the ELD audio .m4a into one MP4, transcoding the
    audio to AAC-LC (universally playable). Returns out_mp4 or None."""
    ff = shutil.which("ffmpeg")
    if not ff:
        return None
    # Map the video track from input 0 and the audio from input 1 explicitly.
    # NO -shortest: the video is the primary stream and must keep its full length
    # even if audio dropped out early (otherwise the recording would be truncated).
    cmd = [ff, "-y", "-loglevel", "error", "-i", video_mp4, "-i", audio_m4a,
           "-map", "0:v:0", "-map", "1:a:0",
           "-c:v", "copy", "-c:a", "aac", "-b:a", "128k",
           "-movflags", "+faststart", out_mp4]
    try:
        subprocess.run(cmd, check=True, timeout=300)
        return out_mp4 if os.path.exists(out_mp4) else None
    except Exception as ex:
        print(f"[audio] mux skipped: {ex!r}", flush=True)
        return None
