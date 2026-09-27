"""Writes power.json: half-hourly electricity and gas from the Octopus smart meter.

Octopus gets the meter's half-hourly readings about a day late, so this pulls
the last few days each run, keeps every reading ever seen in power_history.db
(the API only goes back so far), and writes the last 14 days plus daily totals
and costs for /power. Costs use the unit rate and standing charge that applied
at each reading, from Octopus's public price list. Cron hourly.

Needs OCTOPUS_API_KEY and OCTOPUS_ACCOUNT in the environment (~/.config/power.env,
loaded by ~/bin/with-secrets).
"""

import base64
import json
import os
import sqlite3
import statistics
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

DATA = Path(__file__).resolve().parent.parent / "data"
OUT = DATA / "power.json"
DB = DATA / "power_history.db"

API = "https://api.octopus.energy/v1"
FETCH_DAYS = 5          # re-pull a few days each run; late readings fill in
SHOW_DAYS = 14          # half-hourly detail sent to the page
DAILY_DAYS = 90         # daily totals sent to the page
# SMETS2 gas meters report m³. 39.5 MJ/m³ typical UK calorific value x 1.02264
# volume correction / 3.6 MJ per kWh ≈ 11.2 kWh/m³ (bills use the monthly CV).
M3_TO_KWH = 11.2
UK = ZoneInfo("Europe/London")


def _get(url, auth=True):
    h = {"User-Agent": "home-menu-power/1.0"}
    if auth:
        h["Authorization"] = "Basic " + base64.b64encode((os.environ["OCTOPUS_API_KEY"] + ":").encode()).decode()
    with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=30) as r:
        return json.loads(r.read())


def _pages(url, auth=True):
    out = []
    while url:
        d = _get(url, auth)
        out += d["results"]
        url = d.get("next")
    return out


def _consumption(kind, point_id, meters, since):
    """Readings from whichever meter on the point has them (after a meter swap the
    old serial stays listed but goes quiet)."""
    best = []
    for m in meters:
        url = (f"{API}/{kind}-meter-points/{point_id}/meters/{m['serial_number']}/consumption/"
               f"?page_size=25000&period_from={since}")
        rows = _pages(url)
        if len(rows) > len(best):
            best = rows
    return best


def _current_agreement(mp):
    now = datetime.now(timezone.utc).isoformat()
    live = [a for a in mp.get("agreements", []) if not a.get("valid_to") or a["valid_to"] > now]
    return (live or mp.get("agreements") or [{}])[-1]


def _rates(fuel, tariff, since):
    """Unit rates and standing charges covering `since` onwards, each as a list of
    (valid_from, valid_to or None, pence inc VAT)."""
    product = "-".join(tariff.split("-")[2:-1])
    base = f"{API}/products/{product}/{fuel}-tariffs/{tariff}"
    get = lambda what: [(r["valid_from"], r["valid_to"], r["value_inc_vat"])
                        for r in _pages(f"{base}/{what}/?page_size=1500&period_from={since}", auth=False)
                        if r.get("payment_method") in (None, "DIRECT_DEBIT")]
    return get("standard-unit-rates"), get("standing-charges")


def _rate_at(rates, iso):
    t = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    for f, to, v in rates:
        if datetime.fromisoformat(f.replace("Z", "+00:00")) <= t and (
                not to or t < datetime.fromisoformat(to.replace("Z", "+00:00"))):
            return v
    return None


def _db():
    con = sqlite3.connect(DB)
    con.executescript("""
        CREATE TABLE IF NOT EXISTS elec (t TEXT PRIMARY KEY, kwh REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS gas  (t TEXT PRIMARY KEY, m3  REAL NOT NULL);
    """)
    return con


def _uk(iso):
    """Octopus returns UK-local timestamps with an offset; keep 'YYYY-MM-DDTHH:MM' local."""
    return iso[:16]


def main():
    if not os.environ.get("OCTOPUS_API_KEY") or not os.environ.get("OCTOPUS_ACCOUNT"):
        raise SystemExit("OCTOPUS_API_KEY / OCTOPUS_ACCOUNT not set")
    con = _db()
    # First run (empty history): backfill as far as the page shows
    empty = not con.execute("SELECT 1 FROM elec LIMIT 1").fetchone()
    since = (datetime.now(timezone.utc) - timedelta(days=DAILY_DAYS if empty else FETCH_DAYS)).strftime("%Y-%m-%dT%H:%MZ")
    acct = _get(f"{API}/accounts/{os.environ['OCTOPUS_ACCOUNT']}/")
    prop = acct["properties"][0]
    emp = next(m for m in prop["electricity_meter_points"] if not m.get("is_export"))
    gmp = (prop.get("gas_meter_points") or [None])[0]

    with con:
        con.executemany("INSERT OR REPLACE INTO elec VALUES (?, ?)",
                        [(_uk(r["interval_start"]), r["consumption"])
                         for r in _consumption("electricity", emp["mpan"], emp["meters"], since)])
        if gmp:
            con.executemany("INSERT OR REPLACE INTO gas VALUES (?, ?)",
                            [(_uk(r["interval_start"]), r["consumption"])
                             for r in _consumption("gas", gmp["mprn"], gmp["meters"], since)])

    e_tariff = _current_agreement(emp).get("tariff_code")
    g_tariff = _current_agreement(gmp).get("tariff_code") if gmp else None
    oldest = (datetime.now(timezone.utc) - timedelta(days=DAILY_DAYS + 1)).strftime("%Y-%m-%dT%H:%MZ")
    e_unit, e_stand = _rates("electricity", e_tariff, oldest)
    g_unit, g_stand = _rates("gas", g_tariff, oldest) if g_tariff else ([], [])

    first = (datetime.now(UK) - timedelta(days=DAILY_DAYS)).strftime("%Y-%m-%d")
    elec = con.execute("SELECT t, kwh FROM elec WHERE t >= ? ORDER BY t", (first,)).fetchall()
    gas = con.execute("SELECT t, m3 FROM gas WHERE t >= ? ORDER BY t", (first,)).fetchall()

    # Daily totals and costs. Local 'YYYY-MM-DDTHH:MM' -> aware time for the rate
    # lookup; noon local stands in for the day's standing charge.
    def aware(t):
        return datetime.fromisoformat(t).replace(tzinfo=UK).isoformat()
    days = {}
    for t, kwh in elec:
        d = days.setdefault(t[:10], {"date": t[:10], "elec_kwh": 0, "elec_n": 0, "gas_kwh": 0, "gas_n": 0, "cost_p": 0})
        d["elec_kwh"] += kwh; d["elec_n"] += 1
        d["cost_p"] += kwh * (_rate_at(e_unit, aware(t)) or 0)
    for t, m3 in gas:
        d = days.setdefault(t[:10], {"date": t[:10], "elec_kwh": 0, "elec_n": 0, "gas_kwh": 0, "gas_n": 0, "cost_p": 0})
        d["gas_kwh"] += m3 * M3_TO_KWH; d["gas_n"] += 1
        d["cost_p"] += m3 * M3_TO_KWH * (_rate_at(g_unit, aware(t)) or 0)
    for d in days.values():
        noon = aware(d["date"] + "T12:00")
        d["cost_p"] += (_rate_at(e_stand, noon) or 0) if d["elec_n"] else 0
        d["cost_p"] += (_rate_at(g_stand, noon) or 0) if d["gas_n"] else 0
        d["complete"] = d["elec_n"] >= 46
        d["gas_complete"] = d["gas_n"] >= 46
        for k in ("elec_kwh", "gas_kwh", "cost_p"):
            d[k] = round(d[k], 3)

    # Always-on level: median of 02:00-05:00 over the last 7 days of readings
    recent = elec[-7 * 48:]
    night = [kwh * 2000 for t, kwh in recent if t[11:13] in ("02", "03", "04")]
    cut = (datetime.now(UK) - timedelta(days=SHOW_DAYS)).strftime("%Y-%m-%d")
    now_iso = datetime.now(UK).isoformat()
    out = {
        "ts": time.time(),
        "tariff": {"electricity": e_tariff, "gas": g_tariff},
        "rates_now": {
            "elec_unit_p": _rate_at(e_unit, now_iso), "elec_standing_p": _rate_at(e_stand, now_iso),
            "gas_unit_p": _rate_at(g_unit, now_iso), "gas_standing_p": _rate_at(g_stand, now_iso),
        },
        "m3_to_kwh": M3_TO_KWH,
        "latest": {"elec": elec[-1][0] if elec else None, "gas": gas[-1][0] if gas else None},
        "baseline_w": round(statistics.median(night)) if night else None,
        "elec": [[t, kwh] for t, kwh in elec if t >= cut],
        "gas": [[t, m3] for t, m3 in gas if t >= cut],
        "daily": sorted(days.values(), key=lambda d: d["date"]),
    }
    tmp = OUT.with_suffix(".tmp")
    tmp.write_text(json.dumps(out, separators=(",", ":")))
    tmp.replace(OUT)
    print(f"{datetime.now():%F %T} ok: {len(elec)} elec, {len(gas)} gas readings; latest {out['latest']}")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        # Keep the last good data (its old ts goes stale and the page says so);
        # just record why this run failed.
        print(f"{datetime.now():%F %T} failed: {e}", file=sys.stderr)
        try:
            d = json.loads(OUT.read_text())
            d["error"] = str(e)
            OUT.write_text(json.dumps(d, separators=(",", ":")))
        except (OSError, ValueError):
            OUT.write_text(json.dumps({"error": str(e)}))
        sys.exit(1)
