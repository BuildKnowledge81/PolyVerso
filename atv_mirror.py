"""
atv_mirror.py  -  Trigger Apple TV reverse mirroring (the AirPlay-2 "Valeria"
reverse-mirror mechanism).

Sends the "start mirroring" command and watches what the Apple TV sends back.

The command (an APValeria /command over the encrypted AirPlay channel) is:

    POST /command  (over the encrypted AirPlay channel)
    { 'type': 'APValeria',
      'params': { 'IsValeria': True, 'deviceModel': 'MacBookAir10,1',
                  'NetworkPort': <port we listen on>, ... } }

"Valeria" is Apple's AirPlay-to-Mac receiver feature. By claiming to be a
Valeria-capable Mac, we tell the Apple TV to start mirroring ITS OWN screen
back to us on NetworkPort.

This is a helper module imported by atv_receiver.py. It provides:
  - build_command(port): the APValeria /command that asks the TV to start
    mirroring its own screen back to us on the given NetworkPort.
  - open_encrypted(address, creds): pair-verify with the TV (using the pairing
    saved in atv_creds.json) and return the encrypted AirPlay control channel.
"""

import plistlib

from pyatv.protocols.airplay.auth import parse_credentials, verify_connection
from pyatv.support.http import http_connect

# --- srptools compatibility shim (no-op on 1.0.1, needed on 2.x) -------------
try:
    import inspect as _inspect
    from srptools import SRPClientSession as _SCS

    _orig = _SCS.__init__
    _p = _inspect.signature(_orig).parameters
    if "private" in _p and _p["private"].kind == _inspect.Parameter.KEYWORD_ONLY:
        _SENT = object()

        def _compat(self, ctx, private=_SENT, **kw):
            if private is not _SENT and "private" not in kw:
                kw["private"] = private
            _orig(self, ctx, **kw)

        _SCS.__init__ = _compat
except Exception:
    pass

# Make pyatv's requests look like a current AirPlay client (as in atv_trigger).
try:
    from pyatv.protocols.airplay.auth import hap as _hap_mod

    _hap_mod._AIRPLAY_HEADERS["User-Agent"] = "AirPlay/381.13"
    _hap_mod._AIRPLAY_HEADERS.pop("Connection", None)
except Exception:
    pass
# -----------------------------------------------------------------------------

AIRPLAY_PORT = 7000
DEFAULT_LISTEN_PORT = 9000

# The params an AirPlay-2 "Valeria" client presents to start reverse mirroring.
# Only NetworkPort is swapped for whatever port we actually listen on. Keeping
# the rest consistent (including the MacBook model string and the Valeria
# feature bits) is what makes the TV agree to stream back.
BASE_PARAMS = {
    "isGroupLeader": False,
    "compressionTypes": 15,
    "IsValeria": True,
    "groupID": "18ADABE2-A2FA-402E-996E-B957FD9B35A3",
    "systemFlags": 516,
    "airTunesProtocolVersion": 65537,
    "deviceName": "PolyVerso",
    "rfc2617DigestAuthKey": True,
    "accessControlLevelHK": 0,
    "accessControlType": 0,
    "metadataTypes": 7,
    "clientPID": 12345,
    "groupContainsDiscoverableLeader": False,
    "protocolVersion": "1.1",
    "NetworkPort": DEFAULT_LISTEN_PORT,
    "publicCUSystemPairingIdentity": "DFF5CC55-4B49-48A4-BF55-8B9EEF8D44AE",
    "deviceID": "4E9D027C-E62E-4D66-9C8C-1557227218B0",
    "transportTypes": "UDP",
    "airPlayVersion": "770.8.1",
    "encryptionTypes": 41,
    "featuresEx": "AMp/StBrbbb",
    "deviceModel": "MacBookAir10,1",    # modern Valeria identity -- the flow that reliably streams
    "accessoryType": 4,
    "features": 13264234843941620608,
}


def _force_rtsp(connection):
    orig = connection.send_and_receive

    async def wrapper(method, uri, protocol="RTSP/1.0", **kwargs):
        return await orig(method, uri, protocol=protocol, **kwargs)

    connection.send_and_receive = wrapper
    return connection


def _preview(data: bytes, n: int = 160) -> str:
    head = data[:n]
    hexs = head.hex()
    txt = "".join(chr(b) if 32 <= b < 127 else "." for b in head)
    more = "" if len(data) <= n else f"  (+{len(data)-n} more bytes)"
    return f"  hex: {hexs}\n  txt: {txt}{more}"


def build_command(port: int) -> bytes:
    import uuid
    params = dict(BASE_PARAMS)
    params["NetworkPort"] = port
    # Fresh per-run identity for THIS receiver (these identify our PC, not the TV).
    params["deviceID"] = str(uuid.uuid4()).upper()
    params["groupID"] = str(uuid.uuid4()).upper()
    params["publicCUSystemPairingIdentity"] = str(uuid.uuid4()).upper()
    return plistlib.dumps({"type": "APValeria", "params": params},
                          fmt=plistlib.FMT_BINARY)


async def open_encrypted(address: str, creds_str: str):
    connection = _force_rtsp(await http_connect(address, AIRPLAY_PORT))
    creds = parse_credentials(creds_str)
    await verify_connection(creds, connection)
    return connection
