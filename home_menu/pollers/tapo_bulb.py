#!/home/simon/venvs/tapo/bin/python
"""Poll / control the Tapo L530 bulb locally and write home_menu/data/tapo.json
for the /light page and the index card.

Runs under ~/venvs/tapo, NOT the system interpreter: the bulb's firmware speaks
TPAP, which no released python-kasa supports yet, so the venv pins a commit of the
experimental feature/tpap branch (PR #1592). Once a release has TPAP, drop the
venv and run this under /usr/bin/python3 with the plain pip package.

Credentials (the Tapo account the bulb is bound to) are read from
~/.config/tapo.env — KASA_USERNAME / KASA_PASSWORD, chmod 600, never logged.

    tapo_bulb.py                  poll, write tapo.json (cron)
    tapo_bulb.py set on|off
    tapo_bulb.py set brightness 1-100
    tapo_bulb.py set ct 2500-6500
    tapo_bulb.py set hsv HUE(0-360) SAT(0-100)   # colour mode, brightness unchanged
Every `set` re-polls afterwards so the page reflects the change straight away.
"""
import asyncio
import json
import os
import sys
import time
from pathlib import Path

from kasa import Credentials, Discover, Module

HOST = os.environ.get("TAPO_BULB_IP", "192.168.1.63")
ENV_FILE = Path.home() / ".config" / "tapo.env"
OUT_JSON = Path(__file__).parent.parent / "data" / "tapo.json"


def _creds() -> Credentials:
    env = {}
    for line in ENV_FILE.read_text().splitlines():
        k, _, v = line.partition("=")
        env[k.strip()] = v.strip()
    return Credentials(env["KASA_USERNAME"], env["KASA_PASSWORD"])


def _write(data: dict) -> None:
    tmp = OUT_JSON.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    tmp.replace(OUT_JSON)


async def _connect():
    dev = await Discover.discover_single(HOST, credentials=_creds(), discovery_timeout=10)
    await dev.update()
    return dev


def _snapshot(dev) -> dict:
    light = dev.modules[Module.Light]
    ct = light.get_feature("color_temp")
    hsv = light.hsv if light.has_feature("hsv") else None
    return {
        "ts": int(time.time()),
        "host": HOST,
        "name": dev.alias,
        "model": dev.model,
        "on": bool(dev.is_on),
        "brightness": light.brightness,
        "color_temp": light.color_temp if ct else None,
        "hue": hsv.hue if hsv else None,
        "saturation": hsv.saturation if hsv else None,
        "ct_range": [ct.minimum_value, ct.maximum_value] if ct else None,
        "rssi": dev.rssi,
        "firmware": dev.hw_info.get("sw_ver") if hasattr(dev, "hw_info") else None,
    }


async def _apply(dev, what: str, value: str | None = None, value2: str | None = None) -> None:
    light = dev.modules[Module.Light]
    if what == "on":
        await dev.turn_on()
    elif what == "off":
        await dev.turn_off()
    elif what == "brightness":
        await light.set_brightness(max(1, min(100, int(value))))
    elif what == "ct":
        ct = light.get_feature("color_temp")
        await light.set_color_temp(max(ct.minimum_value, min(ct.maximum_value, int(value))))
    elif what == "hsv":
        await light.set_hsv(max(0, min(360, int(value))), max(0, min(100, int(value2))))
    else:
        raise ValueError(f"unknown command {what!r}")


async def main(argv: list[str]) -> int:
    dev = None
    try:
        dev = await _connect()
        if argv and argv[0] == "set":
            await _apply(dev, argv[1], *argv[2:4])
            await asyncio.sleep(0.5)
            await dev.update()
        _write(_snapshot(dev))
        return 0
    except Exception as e:
        # Keep the last good reading, flagged, so the card shows "last seen" rather
        # than nothing — and never put the exception text (could echo a login) in it.
        try:
            prev = json.loads(OUT_JSON.read_text())
        except Exception:
            prev = {}
        prev.update({"error": type(e).__name__, "error_ts": int(time.time()), "host": HOST})
        _write(prev)
        print(f"tapo_bulb: {type(e).__name__}", file=sys.stderr)
        return 1
    finally:
        if dev is not None:
            await dev.disconnect()


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1:])))
