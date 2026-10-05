"""
UniFi poller — long-running poll loop.

Run with:
    UNIFI_API_KEY=... python3 poller.py
    UNIFI_API_KEY=... python3 poller.py --interval 120
"""

import argparse
import functools
import json
import logging
import logging.handlers
import os
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path.home() / "ubuntu-sender"))

from unifi_client import UnifiClient, UnifiAuthError
from checks import (check_congestion, check_port_flapping, device_temperatures,
                    check_temperature, TEMP_ALERT_C, TEMP_CLEAR_C)
import topology
import dashboard
from db import (open_db, log_poll, last_flagged_congestion,
                check_new_devices, log_speedtest, log_event, get_known_devices,
                log_radio_util, prune_radio_util, log_ap_links, prune_ap_link_log,
                log_device_health, prune_device_health_log, last_hot_devices,
                log_port_counters, port_flap_baseline, prune_port_counter_log,
                last_flagged_ports, log_port_flaps)

try:
    from notify_sender import notify as _notify_send
    def _notify(title, message, **kwargs):
        def _send():
            results = _notify_send(title, message, **kwargs)
            for host, status in results.items():
                if status != "ok":
                    log.warning("Notification to %s failed: %s", host, status)
        threading.Thread(target=_send, daemon=True).start()
except ImportError:
    def _notify(title, message, **kwargs):
        log.warning("notify_sender unavailable — would have sent: [%s] %s", title, message)

LOG_FILE    = Path(__file__).resolve().parents[2] / "logs" / "unifi.log"
DEVICES_OUT = Path(__file__).resolve().parents[2] / "data" / "unifi" / "devices.json"
MESH_OUT    = Path(__file__).resolve().parents[2] / "data" / "unifi" / "mesh.json"

log = logging.getLogger("unifi_poller")
log.setLevel(logging.INFO)
_fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
_fh  = logging.handlers.RotatingFileHandler(LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3)
_fh.setFormatter(_fmt)
log.addHandler(_fh)
_sh = logging.StreamHandler()
_sh.setFormatter(_fmt)
log.addHandler(_sh)

_POLLER_DIR = Path(__file__).parent


# ── Vendor lookup & device type guessing ─────────────────────────────────────

_mac_lookup = None

def _vendor(mac):
    global _mac_lookup
    if _mac_lookup is None:
        from mac_vendor_lookup import MacLookup
        _mac_lookup = MacLookup()
    return _vendor_cached(mac)


# Randomized-MAC clients (most phones, per-SSID) mean this cache would otherwise
# grow forever — one-off entries that are never looked up again. Bound it with an
# LRU so stale random MACs get evicted instead of accumulating for the process's
# entire lifetime.
@functools.lru_cache(maxsize=4096)
def _vendor_cached(mac):
    try:
        return _mac_lookup.lookup(mac)
    except Exception:
        return ""


# Ordered list of (keywords, label) — first match wins
_VENDOR_TYPES = [
    (["apple"],                   "Apple Device"),
    (["samsung"],                 "Samsung Device"),
    (["raspberry pi"],            "Raspberry Pi"),
    (["amazon"],                  "Amazon Device"),
    (["ring"],                    "Ring Device"),
    (["nintendo"],                "Nintendo Console"),
    (["sony"],                    "Sony Device"),
    (["playstation"],             "PlayStation"),
    (["google"],                  "Google Device"),
    (["nest labs", "nest"],       "Nest Device"),
    (["roku"],                    "Roku"),
    (["intel"],                   "PC / Laptop"),
    (["dell"],                    "Dell PC"),
    (["hewlett", " hp,", "hp "],  "HP Device"),
    (["canon"],                   "Canon Printer"),
    (["epson"],                   "Epson Printer"),
    (["brother"],                 "Brother Printer"),
    (["netgear"],                 "NETGEAR Device"),
    (["tp-link", "tp link"],      "TP-Link Device"),
    (["ubiquiti", "unifi"],       "UniFi Device"),
    (["eero"],                    "Eero Router"),
    (["philips"],                 "Philips Device"),
    (["sonos"],                   "Sonos Speaker"),
    (["bose"],                    "Bose Speaker"),
    (["xbox"],                    "Xbox"),
    (["microsoft"],               "Microsoft Device"),
    (["lenovo"],                  "Lenovo PC"),
    (["asus"],                    "ASUS Device"),
    (["acer"],                    "Acer Device"),
    (["lg electronics",
       "lg innotek"],             "LG Device"),
    (["xiaomi"],                  "Xiaomi Device"),
    (["huawei"],                  "Huawei Device"),
    (["synology"],                "Synology NAS"),
    (["qnap"],                    "QNAP NAS"),
    (["western digital",
       "wd my cloud"],            "WD Storage"),
    (["seagate"],                 "Seagate Storage"),
    (["espressif"],               "Smart Device"),
    (["shelly"],                  "Shelly Device"),
    (["ikea"],                    "IKEA Smart Home"),
    (["tp link", "tplink"],       "TP-Link Device"),
]

def _guess_device_type(vendor: str) -> str:
    """Return a human-friendly device type from vendor string, or empty string."""
    v = vendor.lower()
    for keywords, label in _VENDOR_TYPES:
        if any(kw in v for kw in keywords):
            return label
    return ""


def _display_name(mac, hostname="", known_devs=None):
    """Same fallback chain as write_devices_json's per-station display_name:
    hostname → guessed device type from vendor → raw vendor string → mac.
    Needed for events (e.g. device_left) where we only have a bare mac and no
    live station record to pull a hostname from."""
    if hostname:
        return hostname
    kd = (known_devs or {}).get(mac, {})
    hostname = kd.get("hostname") or ""
    if hostname:
        return hostname
    vendor = kd.get("vendor") or _vendor(mac)
    guess = _guess_device_type(vendor)
    return guess or vendor or mac


# ── Speedtest ─────────────────────────────────────────────────────────────────

def sync_speedtest(db, client):
    """Fetch gateway speedtest history and log any results newer than last recorded."""
    try:
        results = client.get_speedtest_history()
        if not results:
            return
        # Find our latest recorded timestamp
        row = db.execute("SELECT MAX(ts) FROM speedtest_log").fetchone()
        last_ts = row[0] or 0

        new_count = 0
        for r in sorted(results, key=lambda x: x["ts"]):
            if r["ts"] > last_ts:
                log_speedtest(db, r["ping_ms"], r["download_mbps"], r["upload_mbps"], ts=r["ts"])
                new_count += 1

        if new_count:
            latest = sorted(results, key=lambda x: x["ts"])[-1]
            log.info("Synced %d new gateway speedtest(s) — latest: %.0f/%.0f Mbps %.0f ms",
                     new_count, latest["download_mbps"], latest["upload_mbps"], latest["ping_ms"])
    except Exception as e:
        log.warning("Gateway speedtest sync failed: %s", e)


def trigger_speedtest(client):
    """Ask the gateway to kick off an on-demand speed test."""
    try:
        client.trigger_speedtest()
        log.info("Gateway speedtest triggered")
    except Exception as e:
        log.warning("Could not trigger gateway speedtest: %s", e)


# ── Devices JSON ──────────────────────────────────────────────────────────────

def write_devices_json(devices, stations, db=None, weak_flags=None):
    try:
        weak_macs = {f["mac"] for f in (weak_flags or []) if f.get("mac")}

        dev_by_mac  = {d["mac"]: d for d in devices}
        ap_by_mac   = {d["mac"]: d.get("name", d["mac"]) for d in devices if d.get("type") == "uap"}
        known_devs  = get_known_devices(db) if db else {}

        out = []
        for sta in stations:
            mac      = sta.get("mac", "")
            hostname = sta.get("hostname", "")
            vendor   = _vendor(mac)
            flagged  = mac in weak_macs
            ap_mac   = sta.get("ap_mac", "")

            if hostname:
                display_name = hostname
                guessed      = False
            else:
                guess        = _guess_device_type(vendor)
                display_name = guess or vendor or mac
                guessed      = bool(guess or vendor)

            kd = known_devs.get(mac, {})
            ipv6 = [a for a in sta.get("ipv6_addresses", []) or sta.get("last_ipv6", [])
                    if not a.startswith("fe80:")]  # drop link-local, keep routable/privacy addresses
            out.append({
                "mac":          mac,
                "hostname":     hostname,
                "display_name": display_name,
                "guessed":      guessed,
                "ip":           sta.get("ip", ""),
                "ipv6":         ipv6,
                "vendor":       vendor,
                "ssid":         sta.get("essid", ""),
                "ap":           ap_by_mac.get(ap_mac, ap_mac),
                "signal":       sta.get("signal"),
                "retry_pct":    sta.get("wifi_tx_retries_percentage"),
                "is_wired":     sta.get("is_wired", False),
                "flagged":      flagged,
                "first_seen":   kd.get("first_seen"),
                "last_seen":    kd.get("last_seen", int(time.time())),
            })

        out.sort(key=lambda d: (not d["flagged"], d["display_name"].lower()))
        DEVICES_OUT.write_text(json.dumps({"ts": int(time.time()), "devices": out}, indent=2))
        log.info("Wrote devices.json (%d devices)", len(out))
    except Exception as e:
        log.warning("Failed to write devices.json: %s", e)


# ── Visuals ───────────────────────────────────────────────────────────────────

def _regenerate_visuals(devices, stations, wlans):
    try:
        topology.render(devices, stations, wlans)
        log.info("Regenerated topology")
    except Exception as e:
        log.warning("Failed to regenerate topology: %s", e)

    try:
        dashboard.render()
        log.info("Regenerated dashboard")
    except Exception as e:
        log.warning("Failed to regenerate dashboard: %s", e)

    # pollers/pihole.py now runs on its own cron schedule (needs PIHOLE_PASSWORD,
    # which unifi-poller.service's systemd environment doesn't have and we can't
    # add without an interactive sudo password to edit the unit file).


# ── Poll helpers ──────────────────────────────────────────────────────────────

def _congestion_key(f): return f"{f['ap']}:{f['radio']}"


def _radio_samples(devices):
    """Every AP radio's current cu_total/num_sta/channel, unconditionally —
    the continuous feed check_congestion()'s threshold filtering can't give us."""
    samples = []
    for dev in devices:
        radio_stats = dev.get("radio_table_stats")
        if not radio_stats:
            continue
        ap_name = dev.get("name", dev.get("mac", "unknown"))
        for radio in radio_stats:
            samples.append({
                "ap":       ap_name,
                "radio":    radio.get("name", radio.get("radio", "unknown")),
                "cu_total": radio.get("cu_total"),
                "num_sta":  radio.get("num_sta"),
                "channel":  radio.get("channel"),
            })
    return samples


def _mesh_snapshot(devices):
    """Infrastructure tree (gateway / switches / APs) from each device's uplink,
    for the index page's mesh graph. A wireless uplink carries the mesh link's
    signal (dBm), channel and PHY rates (kbps on the wire -> Mbps here)."""
    nodes = []
    name_by_mac = {d.get("mac"): d.get("name") for d in devices if d.get("mac")}
    for dev in devices:
        if dev.get("type") not in ("udm", "ugw", "usw", "uap"):
            continue
        up = dev.get("uplink") or {}
        node = {
            "mac":    dev.get("mac"),
            "name":   dev.get("name", dev.get("mac", "unknown")),
            "kind":   "ap" if dev.get("type") == "uap" else
                      "switch" if dev.get("type") == "usw" else "gateway",
            "online": dev.get("state") == 1,
            "clients": dev.get("num_sta") if dev.get("type") == "uap" else None,
            "parent_mac":  up.get("uplink_mac"),
            "parent_name": up.get("uplink_device_name"),
            "link":   up.get("type"),
        }
        if up.get("type") == "wireless":
            node.update({
                "channel": up.get("channel"),
                "signal":  up.get("signal"),
                "tx_mbps": round(up["tx_rate"] / 1000) if up.get("tx_rate") else None,
                "rx_mbps": round(up["rx_rate"] / 1000) if up.get("rx_rate") else None,
            })
        elif up.get("type") == "wire":
            node["speed_mbps"] = up.get("speed")
        if dev.get("type") in ("udm", "ugw", "usw"):
            node["detail"] = _device_detail(dev, name_by_mac)
        nodes.append(node)
    return nodes


def _num(v, nd=1):
    try:
        return round(float(v), nd)
    except (TypeError, ValueError):
        return None


def _device_detail(dev, name_by_mac):
    """Health and port table for a switch or the gateway (shown when its node is
    clicked on /unifi). Current values only; rates are the controller's own
    bytes/s counters. The WAN address is deliberately not included."""
    ss = dev.get("system-stats") or {}
    sy = dev.get("sys_stats") or {}
    temps = [t.get("value") for t in (dev.get("temperatures") or []) if t.get("value") is not None]
    down = {d.get("port_idx"): d.get("mac") for d in (dev.get("downlink_table") or [])}
    is_gw = dev.get("type") in ("udm", "ugw")
    ports, poe_w = [], 0.0
    for p in dev.get("port_table", []):
        w = _num(p.get("poe_power"), 2) or 0.0
        poe_w += w
        attached = name_by_mac.get(down.get(p.get("port_idx")))
        if not attached and p.get("is_uplink"):
            attached = "WAN" if is_gw else (dev.get("uplink") or {}).get("uplink_device_name")
        ports.append({
            "idx": p.get("port_idx"), "name": str(p.get("name") or "")[:24], "up": bool(p.get("up")),
            "speed": p.get("speed") if p.get("up") else None,
            "to": str(attached)[:30] if attached else None,
            "macs": p.get("mac_table_count"),
            "rx_mbps": _num((p.get("rx_bytes-r") or 0) * 8 / 1e6, 2),
            "tx_mbps": _num((p.get("tx_bytes-r") or 0) * 8 / 1e6, 2),
            "poe_w": w if p.get("port_poe") and p.get("poe_enable") else None,
            "errors": (p.get("rx_errors") or 0) + (p.get("tx_errors") or 0),
            "drops": (p.get("rx_dropped") or 0) + (p.get("tx_dropped") or 0),
            "pkts": (p.get("rx_packets") or 0) + (p.get("tx_packets") or 0),
            "flaps": p.get("link_down_count"),
        })
    wan = dev.get("wan1") or {}
    return {
        "model": dev.get("model"), "version": dev.get("displayable_version") or dev.get("version"),
        "uptime": dev.get("uptime"), "cpu": _num(ss.get("cpu")), "mem": _num(ss.get("mem")),
        "load1": _num(sy.get("loadavg_1"), 2), "temp": _num(max(temps)) if temps else None,
        "poe_used": round(poe_w, 1) if any(p.get("port_poe") for p in dev.get("port_table", [])) else None,
        "poe_budget": dev.get("total_max_power"),
        "wan": {"latency": wan.get("latency"), "availability": wan.get("availability"),
                "max_speed": wan.get("max_speed")} if is_gw and wan else None,
        "upgradable": bool(dev.get("upgradable")), "ports": ports,
    }


def _write_mesh_json(nodes):
    tmp = MESH_OUT.with_suffix(".json.tmp")
    tmp.write_text(json.dumps({"ts": int(time.time()), "nodes": nodes}))
    tmp.replace(MESH_OUT)


def _port_samples(devices):
    """Every up switch port's link_down_count/stp_state_change_count, every
    poll, unconditionally — feeds port_flap_baseline()'s rolling window."""
    samples = []
    for dev in devices:
        sw_mac = dev.get("mac")
        if not sw_mac:
            continue
        sw_name = dev.get("name", sw_mac)
        for p in dev.get("port_table", []):
            if not p.get("up"):
                continue
            stp_changes = p.get("stp_state_change_count") or []
            stp_total = sum((c.get("change_count") or 0) for c in stp_changes)
            samples.append({
                "sw_mac":                  sw_mac,
                "sw_name":                 sw_name,
                "port_idx":                p.get("port_idx"),
                "port_name":               p.get("name", f"Port {p.get('port_idx')}"),
                "link_down_count":         p.get("link_down_count"),
                "stp_state_change_count":  stp_total,
            })
    return samples


def _port_flap_key(f): return f"{f['sw_name']}:{f['port_idx']}"


# ── Main loop ─────────────────────────────────────────────────────────────────

def run(interval, client):
    db = open_db()
    prev_congestion = last_flagged_congestion(db, within_seconds=interval * 2)
    if prev_congestion:
        log.info("Resuming — suppressing re-notification for: %s", prev_congestion)
    prev_hot = last_hot_devices(db, TEMP_ALERT_C, within_seconds=interval * 3)
    prev_port_flags = last_flagged_ports(db, within_seconds=interval * 2)
    if prev_port_flags:
        log.info("Resuming — suppressing re-notification for flapping ports: %s", prev_port_flags)

    # Speed test: once per hour
    speedtest_every = max(1, 3600 // interval)
    # Prune old radio_util_log/port_counter_log rows: once per day
    prune_every = max(1, 86400 // interval)
    # Regenerate the topology / dashboard PNGs at most every 15 min, not every
    # poll — matplotlib re-rendering two large figures on a 5-min loop was the
    # bulk of this process's CPU and drove a slow RSS ratchet via heap
    # fragmentation. The visuals don't need 5-min freshness.
    visuals_every = max(1, 900 // interval)
    poll_count = 0

    # Seeded on the first poll below (not here) so a process restart doesn't
    # read "everyone just joined" / "every radio just changed channel" off an
    # empty baseline.
    prev_active_macs = None
    prev_channels = None

    log.info("Poll loop started — interval %ds, speedtest every %d polls, visuals every %d polls",
             interval, speedtest_every, visuals_every)

    while True:
        try:
            devices  = client.get_devices()
            stations = client.get_clients()
            wlans    = client.get_wlans()
        except UnifiAuthError as e:
            log.error("Auth error: %s", e)
            time.sleep(interval)
            continue
        except Exception as e:
            log.error("Poll failed: %s", e)
            time.sleep(interval)
            continue

        congestion      = check_congestion(devices)
        weak_clients    = []  # weak-client flagging disabled 2026-08-30 — home
                              # setup, a weak signal here isn't worth acting on.
                              # check_weak_clients() kept in checks.py if ever wanted.
        curr_congestion = {_congestion_key(f): f for f in congestion}

        # Congestion alerts
        for key, f in curr_congestion.items():
            if key not in prev_congestion:
                msg = f"{f['ap']} {f['radio']} — {f['cu_total']}% utilisation, {f['num_sta']} clients"
                log.warning("NEW congestion: %s", msg)
                _notify("UniFi: Channel congestion", msg, sound=False)
                log_event(db, "congestion", "Channel congestion", msg)
        for key in prev_congestion - curr_congestion.keys():
            log.info("Congestion resolved: %s", key)
            _notify("UniFi: Congestion resolved", key, sound=False)
            log_event(db, "resolved", "Congestion resolved", key)

        # Switch port flapping — log every up port's counters unconditionally
        # (for the rolling baseline), then flag against the last hour.
        port_samples = _port_samples(devices)
        log_port_counters(db, port_samples)
        port_baseline = port_flap_baseline(db, window_seconds=3600)
        port_flags = check_port_flapping(devices, port_baseline, delta_threshold=5)
        curr_port_flags = {_port_flap_key(f): f for f in port_flags}
        if port_flags:
            log_port_flaps(db, port_flags)
        for key, f in curr_port_flags.items():
            if key not in prev_port_flags:
                msg = (f"{f['sw_name']} {f['port_name']} — {f['delta']} link drops "
                       f"in the last {f['window_min']}m")
                log.warning("NEW port flapping: %s", msg)
                _notify("UniFi: Port flapping", msg, sound=False)
                log_event(db, "port_flapping", "Port flapping", msg)
        for key in prev_port_flags - curr_port_flags.keys():
            log.info("Port flapping resolved: %s", key)
            _notify("UniFi: Port flapping resolved", key, sound=False)
            log_event(db, "resolved", "Port flapping resolved", key)

        # Over-temperature (gateway CPU). Alerts at TEMP_ALERT_C, clears below TEMP_CLEAR_C.
        temps = device_temperatures(devices)
        curr_hot = check_temperature(temps, prev_hot)
        for mac in curr_hot - prev_hot:
            name, t = temps[mac]
            msg = f"{name} CPU at {t:.0f} C (alert level {TEMP_ALERT_C} C)"
            log.warning("NEW over-temperature: %s", msg)
            _notify("UniFi: Device overheating", msg)
            log_event(db, "overheating", "Device overheating", msg)
        for mac in prev_hot - curr_hot:
            name, t = temps.get(mac, (mac, None))
            msg = f"{name} CPU back to {t:.0f} C" if t is not None else f"{name} no longer reports a temperature"
            log.info("Over-temperature resolved: %s", msg)
            _notify("UniFi: Temperature normal", msg, sound=False)
            log_event(db, "resolved", "Temperature normal", msg)
        prev_hot = curr_hot

        # New device detection
        try:
            all_seen = [
                {"mac": s["mac"], "hostname": s.get("hostname", ""), "vendor": _vendor(s["mac"])}
                for s in stations + devices
            ]
            new_devs = check_new_devices(db, all_seen)
            for d in new_devs:
                msg = f"{d.get('hostname') or d['mac']} — {d.get('vendor') or 'unknown vendor'} ({d['mac']})"
                log.warning("NEW device: %s", msg)
                _notify("UniFi: New device", msg, sound=False)
                log_event(db, "new_device", "New device", msg)
        except Exception as e:
            log.warning("Device check failed: %s", e)

        # Continuous utilization/channel logging — every radio, every poll,
        # unlike congestion_log which only gets a row once cu_total > threshold.
        # Powers the dashboard's time-of-day trend view.
        radio_samples = _radio_samples(devices)
        log_radio_util(db, radio_samples)

        try:
            mesh_nodes = _mesh_snapshot(devices)
            _write_mesh_json(mesh_nodes)
            log_ap_links(db, [n for n in mesh_nodes if n.get("link") == "wireless"])
            log_device_health(db, [n for n in mesh_nodes if n.get("detail")])
        except Exception as e:
            log.warning("Mesh snapshot failed: %s", e)

        # Device join/leave — separate from check_new_devices() above, which
        # only fires once per MAC ever. This tracks online/offline transitions
        # for already-known devices, for correlating against congestion spikes.
        try:
            curr_active_macs = {s["mac"] for s in stations if s.get("mac")}
            if prev_active_macs is not None:
                known_devs = get_known_devices(db)
                for mac in curr_active_macs - prev_active_macs:
                    sta = next((s for s in stations if s.get("mac") == mac), {})
                    name = _display_name(mac, sta.get("hostname", ""), known_devs)
                    log_event(db, "device_joined", "Device joined", name)
                for mac in prev_active_macs - curr_active_macs:
                    name = _display_name(mac, "", known_devs)
                    log_event(db, "device_left", "Device left", name)
            prev_active_macs = curr_active_macs
        except Exception as e:
            log.warning("Join/leave tracking failed: %s", e)

        # Channel changes — the real UniFi event/alarm API (EVT_AP_RadarDetected
        # etc.) isn't reachable with this console's API-key auth (confirmed 404).
        # An "auto" radio's channel changing is a practical proxy: APs switch
        # channel automatically on DFS radar detection, so this catches those
        # along with any other forced channel move worth correlating.
        try:
            curr_channels = {(s["ap"], s["radio"]): s["channel"] for s in radio_samples}
            if prev_channels is not None:
                for key, channel in curr_channels.items():
                    prev = prev_channels.get(key)
                    if prev is not None and prev != channel:
                        ap, radio = key
                        msg = f"{ap} {radio}: channel {prev} → {channel}"
                        log.info("Channel change: %s", msg)
                        log_event(db, "channel_changed", "Channel changed", msg)
            prev_channels = curr_channels
        except Exception as e:
            log.warning("Channel-change tracking failed: %s", e)

        log_poll(db, congestion, weak_clients)
        write_devices_json(devices, stations, db=db, weak_flags=weak_clients)

        poll_count += 1
        if poll_count % speedtest_every == 0:
            trigger_speedtest(client)
        if poll_count % prune_every == 0:
            prune_radio_util(db)
            prune_port_counter_log(db)
            prune_ap_link_log(db)
            prune_device_health_log(db)
        sync_speedtest(db, client)

        # First poll always renders (so a restart refreshes the PNGs promptly),
        # then only every visuals_every-th poll.
        if poll_count == 1 or poll_count % visuals_every == 0:
            _regenerate_visuals(devices, stations, wlans)

        prev_congestion = set(curr_congestion.keys())
        prev_port_flags = set(curr_port_flags.keys())

        log.info("Poll complete — %d congestion flags, %d port flap flags",
                  len(curr_congestion), len(curr_port_flags))
        time.sleep(interval)


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--interval", type=int, default=300)
    parser.add_argument("--url",      default="https://192.168.1.1")
    parser.add_argument("--site",     default="default")
    args = parser.parse_args()

    api_key = os.environ.get("UNIFI_API_KEY")
    if not api_key:
        print("Set UNIFI_API_KEY env var.", file=sys.stderr)
        sys.exit(1)

    client = UnifiClient(args.url, api_key, site=args.site)
    run(args.interval, client)


if __name__ == "__main__":
    main()
