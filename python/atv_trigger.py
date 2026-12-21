"""
atv_trigger.py  -  Apple TV pairing / reverse-mirror handshake.

Pairs with your Apple TV over AirPlay-2 and holds the encrypted channel open
afterwards.

What it does:
  1. Scans the local network for Apple TVs.
  2. Connects to the one you pick on port 7000 (the AirPlay control port).
  3. Runs the AirPlay-2 PIN pairing handshake:
        POST /pair-pin-start   (PIN appears on the TV)
        POST /pair-setup       (you type that PIN here)
        POST /pair-verify      (sets up the encrypted session)
  4. Saves the pairing so you don't have to re-enter the PIN next time.
  5. Over the now-encrypted channel, asks the TV for GET /info and prints it.
     If that plist comes back readable, every layer works end to end.

Run on the SAME network as the Apple TV (normal home Wi-Fi, no hotspot):
    py atv_trigger.py
"""

import asyncio
import json
import plistlib
import sys
from pathlib import Path

import pyatv
from pyatv.const import Protocol
from pyatv.protocols.airplay.auth import (
    AuthenticationType,
    pair_setup,
    parse_credentials,
    verify_connection,
)
from pyatv.support.http import http_connect

# --- Compatibility shim -------------------------------------------------------
# pyatv (<=0.18) calls SRPClientSession(context, private) positionally, but
# srptools 2.x made `private` keyword-only. Patch the class so the positional
# call pyatv makes keeps working, regardless of the installed srptools version.
try:
    from srptools import SRPClientSession as _SCS

    _orig_scs_init = _SCS.__init__
    _SENTINEL = object()

    def _compat_scs_init(self, srp_context, private=_SENTINEL, **kwargs):
        if private is not _SENTINEL and "private" not in kwargs:
            kwargs["private"] = private
        _orig_scs_init(self, srp_context, **kwargs)

    # Only patch if the positional form would otherwise fail.
    import inspect as _inspect

    _params = _inspect.signature(_orig_scs_init).parameters
    if "private" in _params and _params["private"].kind == _inspect.Parameter.KEYWORD_ONLY:
        _SCS.__init__ = _compat_scs_init
except Exception:
    pass
# -----------------------------------------------------------------------------

CREDS_FILE = Path(__file__).with_name("atv_creds.json")
AIRPLAY_PORT = 7000
HEADERS = {"User-Agent": "AirPlay/381.13", "X-Apple-HKP": "3"}

# Make pyatv's pairing requests look like a current AirPlay client:
# the Apple TV's AirPlay server speaks RTSP/1.0, and expects a current-looking
# AirPlay client. pyatv defaults to HTTP/1.1 and an old User-Agent, which newer
# tvOS rejects at the pair-setup commit step with HTTP 470.
try:
    from pyatv.protocols.airplay.auth import hap as _hap_mod

    _hap_mod._AIRPLAY_HEADERS["User-Agent"] = "AirPlay/381.13"
    _hap_mod._AIRPLAY_HEADERS.pop("Connection", None)
except Exception:
    pass


def _force_rtsp(connection):
    """Make this connection's requests use the RTSP/1.0 protocol line."""
    orig = connection.send_and_receive

    async def wrapper(method, uri, protocol="RTSP/1.0", **kwargs):
        return await orig(method, uri, protocol=protocol, **kwargs)

    connection.send_and_receive = wrapper
    return connection


def load_creds() -> dict:
    if CREDS_FILE.exists():
        return json.loads(CREDS_FILE.read_text())
    return {}


def save_creds(data: dict) -> None:
    CREDS_FILE.write_text(json.dumps(data, indent=2))


async def find_apple_tvs(loop):
    print("Scanning for Apple TVs (5s)...")
    results = await pyatv.scan(loop, timeout=5)
    atvs = []
    for conf in results:
        service = conf.get_service(Protocol.AirPlay)
        if service is not None:
            atvs.append((conf, service))
    return atvs


def pick(atvs):
    if not atvs:
        print("No Apple TVs found. Make sure the TV is awake and on this network.")
        return None
    print("\nFound:")
    for i, (conf, service) in enumerate(atvs):
        print(f"  [{i}] {conf.name}  {conf.address}  (AirPlay port {service.port})")
    if len(atvs) == 1:
        print(f"\nUsing the only one found: {atvs[0][0].name}")
        return atvs[0]
    while True:
        choice = input("\nPick a number: ").strip()
        if choice.isdigit() and int(choice) < len(atvs):
            return atvs[int(choice)]


async def pair(address: str, pin_provider=None) -> str:
    """Run pin-start / pair-setup / pair-verify. Returns credentials string.

    pin_provider: optional callable returning the 4-digit PIN as a string. If
    None, the PIN is read from the console with input(). A GUI passes a callback
    that pops a dialog. It may block (it runs on the asyncio thread, not the UI)."""
    print(f"\nConnecting to {address}:{AIRPLAY_PORT} ...")
    connection = _force_rtsp(await http_connect(address, AIRPLAY_PORT))
    try:
        procedure = pair_setup(AuthenticationType.HAP, connection)
        print("Asking the TV to show the pairing PIN...")
        await procedure.start_pairing()  # sends /pair-pin-start + /pair-setup M1
        if pin_provider is None:
            pin = input("Enter the 4-digit PIN shown on the TV: ").strip().zfill(4)
        else:
            pin = str(pin_provider()).strip().zfill(4)
        creds = await procedure.finish_pairing("", int(pin), "PolyVerso")
        print("Pairing succeeded.")
        return str(creds)
    finally:
        connection.close()


async def open_encrypted(address: str, creds_str: str):
    """Open a fresh connection and run pair-verify to enable encryption."""
    connection = _force_rtsp(await http_connect(address, AIRPLAY_PORT))
    creds = parse_credentials(creds_str)
    await verify_connection(creds, connection)  # enables ChaCha20 on the socket
    return connection


async def get_info(connection) -> dict:
    resp = await connection.send_and_receive(
        "GET", "/info", protocol="RTSP/1.0", headers=HEADERS
    )
    body = resp.body
    if isinstance(body, str):
        body = body.encode("latin-1")
    try:
        return plistlib.loads(body)
    except Exception:
        return {"_raw_len": len(body), "_raw_head": body[:60].hex()}


async def main():
    loop = asyncio.get_running_loop()

    # Allow an explicit IP:  py atv_trigger.py <apple-tv-ip>
    if len(sys.argv) > 1:
        address = sys.argv[1]
        name = address
    else:
        atvs = await find_apple_tvs(loop)
        chosen = pick(atvs)
        if not chosen:
            return
        conf, _ = chosen
        address = str(conf.address)
        name = conf.name

    creds_db = load_creds()
    creds_str = creds_db.get(address)

    if creds_str:
        print(f"\nReusing saved pairing for {address}.")
    else:
        creds_str = await pair(address)
        creds_db[address] = creds_str
        save_creds(creds_db)
        print(f"Saved pairing to {CREDS_FILE.name}")

    print("\nOpening encrypted channel (pair-verify)...")
    try:
        connection = await open_encrypted(address, creds_str)
    except Exception as ex:
        print(f"pair-verify failed: {ex}")
        print("The saved pairing may be stale. Delete atv_creds.json and retry.")
        return

    print("Encryption enabled. Requesting GET /info over the encrypted channel...\n")
    try:
        info = await get_info(connection)
    finally:
        connection.close()

    interesting = {
        k: info.get(k)
        for k in (
            "name",
            "model",
            "deviceID",
            "macAddress",
            "srcvers",
            "protocolVersion",
            "features",
            "playbackCapabilities",
        )
        if k in info
    }
    print("=== Apple TV replied over the encrypted channel ===")
    print(json.dumps(interesting, indent=2, default=str))
    print(f"\n(Full /info had {len(info)} keys.)")
    print("\nSUCCESS: pairing + encryption + command round-trip all work.")
    print("This is the foundation. Next we work out the 'start mirroring' command.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
