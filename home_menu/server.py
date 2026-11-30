#!/usr/bin/env python3
"""Home services menu — serves index.html and proxies service APIs on port 8080."""
import base64
import hmac
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import urllib.error
from dataclasses import dataclass
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

BASE   = Path(__file__).parent
PAGES  = BASE / 'pages'
STATIC = BASE / 'static'
DATA   = BASE / 'data'
PORT = 8080

UNIFI_DB   = Path.home() / 'unifi_poller.db'
UNIFI_DATA = DATA / 'unifi'

PROXIES = {
    '/api/harold':  'http://localhost:5000/api/status',
    '/api/train':   'http://localhost:8192/api/departures',
    '/api/weather': 'http://localhost:8186/api/weather',
}

# tar1090 (the live ADS-B map) runs on jeff itself, not steve — jeff isn't on the
# tailnet, so embedding its LAN IP directly in the page would only render for
# clients on the home LAN. Proxying arbitrary sub-paths through steve instead
# (see Handler._res_jeff_map) keeps it working over Tailscale from anywhere,
# same as every other card.
JEFF_MAP_PREFIX = '/jeff/map/'
JEFF_MAP_BASE   = 'http://192.168.1.106/tar1090'

# SmokePing's classic browse windows, as hours.
SMOKEPING_RANGES = {'3h': 3, '30h': 30, '10d': 240, '1y': 8766}
SMOKEPING_RRD_DIR = DATA / 'smokeping_rrd'
# Dead/decommissioned probes — 100% loss / nan RTT since the card was built,
# not worth a tile. Filtered here rather than at the CGI-scrape poller so
# smokeping.py keeps mirroring SmokePing's own target list faithfully.
# DNSProbes.{Download,Upload}-sivel are a menu-scrape mislabeling (the real
# RRDs are SpeedTest throughput probes, not DNS) — permanently 404, and
# speedtest is tracked elsewhere anyway, so just hidden rather than fixed.
SMOKEPING_HIDDEN = {
    'Internal.shed', 'Internal.down_front',
    'DNSProbes.Download-sivel', 'DNSProbes.Upload-sivel',
}
_SP_TARGET_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$')
_SP_PING_DS_RE = re.compile(r'ds\[ping(\d+)\]')
_sp_cache = {}
_sp_ping_count_cache = {}  # rrd path -> pings/interval (schema is static, cached indefinitely)
_sp_lock = threading.Lock()
# The /smokeping page fires ~34 /api/smokeping/series requests at once, each its
# own handler thread spawning rrdtool. Cap how many run concurrently so a cold
# page load (or several viewers at once) can't fork-bomb the box.
_rrd_sem = threading.BoundedSemaphore(6)


def _smokeping_status():
    try:
        data = json.loads((DATA / 'smokeping.json').read_text())
    except Exception:
        return {'ts': 0, 'ok': False, 'error': 'no data yet', 'sections': [], 'target_count': 0,
                'base': ''}
    sections = []
    for sec in data.get('sections', []):
        targets = [t for t in sec['targets'] if t['id'] not in SMOKEPING_HIDDEN]
        if targets:
            sections.append({**sec, 'targets': targets})
    data['sections'] = sections
    data['target_count'] = sum(len(s['targets']) for s in sections)
    return data


def _smokeping_ping_count(rrd):
    """Pings/interval for one RRD — not a constant across targets. The
    default FPing probe sends 20, but e.g. this instance's DNS-query probes
    (DNSProbes.*) only send 5; hardcoding 20 made DEF:pingN reference a
    nonexistent DS and killed the whole xport for those targets. Schema is
    static for a given file, so cache indefinitely (unlike the data cache)."""
    with _sp_lock:
        hit = _sp_ping_count_cache.get(rrd)
    if hit is not None:
        return hit
    proc = subprocess.run(['rrdtool', 'info', rrd], capture_output=True, timeout=10)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode(errors='replace').strip() or 'rrdtool info failed')
    nums = [int(m) for m in _SP_PING_DS_RE.findall(proc.stdout.decode(errors='replace'))]
    count = max(nums) if nums else 0
    with _sp_lock:
        _sp_ping_count_cache[rrd] = count
    return count


def _smokeping_series(target, rng):
    """Median/loss/smoke-band series for one target/range, read straight off
    the local RRD mirror (pollers/smokeping_rrd.py) with `rrdtool xport`
    instead of proxying a pre-rendered PNG from the NAS's CGI. Cached briefly
    — a page load is ~34 tiles, each a subprocess spawn.

    The "smoke" is real SmokePing's namesake effect: each interval's
    individual ping RTTs, sorted and paired symmetrically from the outside
    in (min+max, 2nd-min+2nd-max, ...), give nested bands. Stacking them
    with equal, low alpha client-side lets ordinary alpha compositing do the
    density gradient — no min/max box, no percentile math needed here."""
    key = (target, rng)
    with _sp_lock:
        hit = _sp_cache.get(key)
        if hit and time.time() - hit[0] < 60:
            return hit[1]
    with _rrd_sem:
        # Re-check under the semaphore — while we queued, another thread handling
        # a sibling tile may have already computed and cached this exact key.
        with _sp_lock:
            hit = _sp_cache.get(key)
            if hit and time.time() - hit[0] < 60:
                return hit[1]
        return _smokeping_series_uncached(target, rng, key)


def _smokeping_series_uncached(target, rng, key):
    now = time.time()
    section, _, name = target.partition('.')
    rrd = SMOKEPING_RRD_DIR / section / f'{name}.rrd'
    if not rrd.is_file():
        raise FileNotFoundError(f'no RRD mirrored for target {target!r}')
    rrd = str(rrd)
    ping_count = _smokeping_ping_count(rrd)
    ping_defs = [f'DEF:p{i}={rrd}:ping{i}:AVERAGE' for i in range(1, ping_count + 1)]
    ping_xports = [f'XPORT:p{i}:p{i}' for i in range(1, ping_count + 1)]
    cmd = [
        'rrdtool', 'xport', '--json',
        '-s', f'now-{SMOKEPING_RANGES[rng]}h', '-e', 'now',
        f'DEF:med={rrd}:median:AVERAGE', f'DEF:loss={rrd}:loss:AVERAGE',
        *ping_defs, 'XPORT:med:median', 'XPORT:loss:loss', *ping_xports,
    ]
    proc = subprocess.run(cmd, capture_output=True, timeout=10)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode(errors='replace').strip() or 'rrdtool xport failed')
    raw = json.loads(proc.stdout)
    step, start = raw['meta']['step'], raw['meta']['start']
    band_count = ping_count // 2
    points = []
    for i, row in enumerate(raw['data']):
        med, loss = row[0], row[1]
        pings = [p for p in row[2:] if p is not None]
        pings.sort()
        bands = None
        if band_count and len(pings) == ping_count:
            bands = [[round(pings[b] * 1000, 3), round(pings[-1 - b] * 1000, 3)]
                     for b in range(band_count)]
        points.append({
            't': start + i * step,
            'median_ms': None if med is None else round(med * 1000, 3),
            # loss DS counts lost pings out of ping_count sent per interval
            'loss_pct': None if loss is None or not ping_count else round(loss / ping_count * 100, 1),
            'bands': bands,
        })
    result = {'target': target, 'range': rng, 'step': step, 'points': points}
    with _sp_lock:
        _sp_cache[key] = (now, result)
        if len(_sp_cache) > 200:
            del _sp_cache[min(_sp_cache, key=lambda k: _sp_cache[k][0])]
    return result


def _unifi_status():
    if not UNIFI_DB.exists():
        return {'error': 'no db'}
    cutoff = int(time.time()) - 600
    try:
        conn = sqlite3.connect(UNIFI_DB)
        weak = conn.execute(
            'SELECT hostname, MIN(signal) as signal, MAX(retry_pct) as retry_pct '
            'FROM weak_client_log WHERE ts >= ? GROUP BY hostname ORDER BY signal',
            (cutoff,)
        ).fetchall()
        cong = conn.execute(
            'SELECT ap, radio, MAX(cu_total) as cu_total '
            'FROM congestion_log WHERE ts >= ? GROUP BY ap, radio',
            (cutoff,)
        ).fetchall()
        ports = conn.execute(
            'SELECT sw_name, port_idx, port_name, MAX(delta) as delta, MAX(window_min) as window_min '
            'FROM port_flap_log WHERE ts >= ? GROUP BY sw_name, port_idx',
            (cutoff,)
        ).fetchall()
        speed_row = conn.execute(
            'SELECT ts, ping_ms, download_mbps, upload_mbps FROM speedtest_log ORDER BY ts DESC LIMIT 1'
        ).fetchone()
        conn.close()
        return {
            'flagged_clients':    [{'hostname': r[0], 'signal': r[1],
                                    'retry_pct': round(r[2], 1) if r[2] is not None else None} for r in weak],
            'flagged_congestion': [{'ap': r[0], 'radio': r[1], 'cu_total': r[2]} for r in cong],
            'flagged_ports':      [{'sw_name': r[0], 'port_idx': r[1], 'port_name': r[2],
                                    'delta': r[3], 'window_min': r[4]} for r in ports],
            'speedtest': {'ts': speed_row[0], 'ping_ms': speed_row[1],
                          'download_mbps': round(speed_row[2], 1),
                          'upload_mbps': round(speed_row[3], 1)} if speed_row else None,
        }
    except Exception as e:
        return {'error': str(e)}


STALE_SECONDS = 900  # poller data older than this reads as "can't tell / probably down"


def _freshness(path):
    """Returns (data_dict_or_None, is_fresh_bool) for a poller JSON file, keyed off its own 'ts'."""
    try:
        data = json.loads(path.read_text())
    except Exception:
        return None, False
    ts = data.get('ts')
    fresh = isinstance(ts, (int, float)) and (time.time() - ts) < STALE_SECONDS
    return data, fresh


def _annotate_freshness(data, max_age=STALE_SECONDS):
    """Add `_age_s` / `_stale` to a poller-JSON dict in place, keyed off its `ts`.
    A dict already carrying `error` is treated as stale. A dict with no numeric
    `ts` is left untouched (nothing to judge freshness against)."""
    ts = data.get('ts')
    if isinstance(ts, (int, float)):
        age = round(time.time() - ts)
        data['_age_s'] = age
        data['_stale'] = age > max_age or 'error' in data
    elif 'error' in data:
        data['_stale'] = True
    return data


def _fresh_json_bytes(path, max_age=STALE_SECONDS):
    """Bytes for a _jsonfile route: the file's JSON with freshness annotation, or a
    200 stale stub if it can't be read."""
    try:
        data = json.loads(path.read_text())
        if not isinstance(data, dict):
            return json.dumps(data).encode()
    except FileNotFoundError:
        return json.dumps({'_stale': True, 'error': 'no data yet'}).encode()
    except Exception as e:
        return json.dumps({'_stale': True, 'error': f'unreadable: {e}'}).encode()
    return json.dumps(_annotate_freshness(data, max_age)).encode()


def _is_it_broken_status():
    checks = {}

    up, up_fresh = _freshness(DATA / 'uplink.json')
    if not up_fresh or not (up or {}).get('probe', {}).get('connected'):
        checks['internet'] = {'state': 'down', 'detail': "Can't reach the internet right now."}
    elif (up.get('bgp') or {}).get('status') == 'alert':
        checks['internet'] = {'state': 'warn', 'detail': "Online, but something's off with the connection."}
    else:
        checks['internet'] = {'state': 'ok', 'detail': 'Internet is up.'}

    wifi, wifi_fresh = _freshness(DEVICES_JSON)
    devices = (wifi or {}).get('devices') or []
    if not wifi_fresh:
        checks['wifi'] = {'state': 'down', 'detail': "Router/WiFi isn't answering."}
    elif not devices:
        checks['wifi'] = {'state': 'warn', 'detail': 'WiFi is up, but no devices are showing as connected.'}
    else:
        n = len(devices)
        checks['wifi'] = {'state': 'ok', 'detail': f"{n} device{'s' if n != 1 else ''} connected."}

    st = _unifi_status().get('speedtest')
    if not st:
        checks['speed'] = {'state': 'warn', 'detail': 'No speed test yet.'}
    else:
        age_min = int((time.time() - st['ts']) / 60)
        age = f'{age_min} min ago' if age_min < 60 else f'{age_min // 60}h ago'
        checks['speed'] = {
            'state': 'ok',
            'detail': f"{st['download_mbps']:.0f}↓ / {st['upload_mbps']:.0f}↑ Mbps · {age}",
        }

    order = {'ok': 0, 'warn': 1, 'down': 2}
    overall = max((c['state'] for c in checks.values()), key=order.get)
    return {'overall': overall, 'checks': checks, 'ts': int(time.time())}


def _device_from_ua(ua):
    ua = ua or ''
    if 'iPad' in ua: return 'iPad'
    if 'iPhone' in ua: return 'iPhone'
    if 'Android' in ua: return 'Android'
    if 'Macintosh' in ua: return 'Mac'
    if 'Windows' in ua: return 'Windows'
    return 'a device'


PIHOLE_JSON  = DATA / 'pihole.json'
KISMET_JSON  = DATA / 'kismet.json'
STEVE_JSON   = DATA / 'steve.json'
EUFY_JSON    = DATA / 'eufy.json'
EUFY_VACUUM_JSON = DATA / 'eufy_vacuum.json'
EUFY_BATTERY_JSON = DATA / 'eufy_battery.json'
EUFY_SNAPSHOTS = DATA / 'eufy_snapshots'
_EUFY_SNAPSHOT_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]*\.(png|jpg|jpeg)$', re.I)
STEVE_DB     = DATA / 'steve_history.db'
WACKY_JSON   = DATA / 'wacky.json'
ARR_JSON     = DATA / 'arr.json'
WACKY_DB     = DATA / 'wacky_history.db'
JEFF_JSON    = DATA / 'jeff.json'
JEFF_DB      = DATA / 'jeff_history.db'
BAZZA_JSON   = DATA / 'bazza.json'
BAZZA_DB     = DATA / 'bazza_history.db'
ICKLE_JSON   = DATA / 'ickle.json'
ICKLE_DB     = DATA / 'ickle_history.db'
WEENY_JSON   = DATA / 'weeny.json'
WEENY_DB     = DATA / 'weeny_history.db'
PI4_JSON     = DATA / 'pi4.json'
TAPO_JSON    = DATA / 'tapo.json'
TAPO_SCRIPT  = BASE / 'pollers' / 'tapo_bulb.py'   # shebang = ~/venvs/tapo (TPAP-capable python-kasa)
PI4_DB       = DATA / 'pi4_history.db'
RTL433_JSON  = DATA / 'rtl433.json'
ACARS_JSON   = DATA / 'acars.json'
VPN_JSON     = DATA / 'vpn.json'
VPN_DB       = DATA / 'vpn_history.db'
V6HEALTH_JSON = DATA / 'v6health.json'
ALERT_ACKS_JSON = DATA / 'alert_acks.json'
DEVICES_JSON = UNIFI_DATA / 'devices.json'
MOISTURE_DB  = Path.home() / 'projects' / 'moisture.db'  # written by moisture_endpoint.py (:8082)
# Retired sensors whose old readings are still in the DB — hidden from the
# dashboard, since "latest per plant" never expires a silent sensor on its own.
MOISTURE_HIDDEN = ('monstera', 'palm')   # palm retired 30 Nov 2026 (silent since ~26 Sep)

KISMET_URL  = os.environ.get('KISMET_URL', 'http://localhost:2501')
KISMET_USER = os.environ.get('KISMET_USER')
KISMET_PASS = os.environ.get('KISMET_PASS')

PIHOLE_URL      = os.environ.get('PIHOLE_URL', 'http://192.168.1.246')
PIHOLE_PASSWORD = os.environ.get('PIHOLE_PASSWORD')


def _trigger_gravity():
    """Kick off a Pi-hole gravity update. The run takes minutes with big lists,
    far longer than a browser should wait, so the API call happens in a background
    thread and the reply just acks the start — the card's freshness readout (from
    the poller) shows when it actually completed."""
    if not PIHOLE_PASSWORD:
        return {'ok': False, 'error': 'PIHOLE_PASSWORD not configured on server'}

    def run():
        sid = None
        try:
            req = urllib.request.Request(
                f'{PIHOLE_URL}/api/auth',
                data=json.dumps({'password': PIHOLE_PASSWORD}).encode(),
                headers={'Content-Type': 'application/json'})
            with urllib.request.urlopen(req, timeout=10) as r:
                sid = json.load(r)['session']['sid']
            req = urllib.request.Request(f'{PIHOLE_URL}/api/action/gravity',
                                         data=b'', headers={'X-FTL-SID': sid})
            with urllib.request.urlopen(req, timeout=900) as r:
                r.read()
        except Exception as e:
            print(f'gravity update failed: {e}')
        finally:
            if sid:  # free the API seat — Pi-hole caps concurrent sessions
                try:
                    req = urllib.request.Request(f'{PIHOLE_URL}/api/auth',
                                                 headers={'X-FTL-SID': sid},
                                                 method='DELETE')
                    urllib.request.urlopen(req, timeout=10).close()
                except Exception:
                    pass

    threading.Thread(target=run, daemon=True).start()
    return {'ok': True, 'started': True}


# ── Alert acknowledgements ───────────────────────────────────────────────────
# The index page lets you tick off an alert so it drops out of the top-of-page
# tray and stops escalating its card on the status bus-bar. Acks are keyed by an
# opaque client-built string that folds in the alert's onset timestamp (or, for
# a lamp-only card, a hash of its status text) — so when a condition clears and
# later re-fires the key changes and the alert comes back un-acked on its own.
# `data/alert_acks.json` is the only copy; a backstop TTL sweep stops it growing
# without bound if the client-side GC never gets to a row.
ALERT_ACK_TTL   = 45 * 86400
ALERT_ACK_MAX   = 250
_alert_ack_lock = threading.Lock()


def _valid_ack_key(key):
    return isinstance(key, str) and 0 < len(key) <= 300


def _load_alert_acks(path=None):
    try:
        d = json.loads((path or ALERT_ACKS_JSON).read_text())
        return d if isinstance(d, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}


def _prune_alert_acks(acks, now):
    """New dict with malformed rows and anything past the backstop TTL dropped."""
    return {k: v for k, v in acks.items()
            if _valid_ack_key(k) and isinstance(v, dict)
            and now - int(v.get('ts', 0) or 0) < ALERT_ACK_TTL}


def _save_alert_acks(acks, path=None):
    p = path or ALERT_ACKS_JSON
    tmp = p.with_suffix('.json.tmp')
    tmp.write_text(json.dumps(acks, indent=1, sort_keys=True))
    tmp.replace(p)


def _alert_ack_add(key, meta, user, now, path=None):
    with _alert_ack_lock:
        acks = _prune_alert_acks(_load_alert_acks(path), now)
        if key not in acks:                       # a re-POST keeps the original ack time
            acks[key] = {
                'header': str(meta.get('header', ''))[:200],
                'source': str(meta.get('source', ''))[:40],
                'level':  str(meta.get('level', ''))[:16],
                'ts': now,
                'by': user or '',
            }
        if len(acks) > ALERT_ACK_MAX:             # oldest out first
            drop = sorted(acks, key=lambda k: acks[k].get('ts', 0))[:len(acks) - ALERT_ACK_MAX]
            for k in drop:
                del acks[k]
        _save_alert_acks(acks, path)
        return acks


def _alert_ack_remove(keys, now, path=None):
    with _alert_ack_lock:
        acks = _prune_alert_acks(_load_alert_acks(path), now)
        for k in keys:
            acks.pop(k, None)
        _save_alert_acks(acks, path)
        return acks


# ── Dashboard auth ───────────────────────────────────────────────────────────
# The whole dashboard sits behind a form login + signed session cookie, except
# PUBLIC_PATHS (the login page itself, the shared static JS, and the kids'
# /is-it-broken status page). Fails closed: unset DASH_USER/DASH_PASS means the
# login endpoint refuses every attempt, so nothing behind the gate is reachable.
DASH_USER = os.environ.get('DASH_USER')
DASH_PASS = os.environ.get('DASH_PASS')
SESSION_TTL = 30 * 86400  # seconds; also the cookie Max-Age
_SECRET_FILE = DATA / '.session_secret'

PUBLIC_PATHS = {
    '/login', '/logout', '/is-it-broken', '/api/is-it-broken',
    '/chart.min.js', '/vis-network.min.js', '/static/world_land.js', '/auth.js',
    '/hostcard.js', '/hostcard.css',
}


def _session_secret():
    """HMAC key for session cookies. Prefer DASH_SESSION_SECRET; otherwise keep a
    random key in data/.session_secret (gitignored) so it survives restarts with
    no manual setup and never enters the repo."""
    env = os.environ.get('DASH_SESSION_SECRET')
    if env:
        return env.encode()
    try:
        return _SECRET_FILE.read_bytes()
    except FileNotFoundError:
        pass
    key = secrets.token_bytes(32)
    try:
        _SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
        _SECRET_FILE.write_bytes(key)
        _SECRET_FILE.chmod(0o600)
    except OSError:
        pass  # not writable (e.g. CI checkout) — fall back to an ephemeral key
    return key


SESSION_SECRET = _session_secret()


def _make_session(user):
    exp = int(time.time()) + SESSION_TTL
    sig = hmac.new(SESSION_SECRET, f'{user}|{exp}'.encode(), 'sha256').hexdigest()
    return f'{user}|{exp}|{sig}'


def _session_user(cookie_header):
    """Username from a valid, unexpired session cookie, else None."""
    if not cookie_header:
        return None
    try:
        morsel = SimpleCookie(cookie_header).get('session')
        if morsel is None:
            return None
        user, exp, sig = morsel.value.rsplit('|', 2)
        good = hmac.new(SESSION_SECRET, f'{user}|{exp}'.encode(), 'sha256').hexdigest()
        if not hmac.compare_digest(sig, good) or int(exp) < time.time():
            return None
        return user
    except (ValueError, KeyError):
        return None


sys.path.insert(0, str(BASE / 'pollers'))
from steve import SERVICES as STEVE_SERVICES
# honeypot_attack.py is gitignored (not in the public repo) — it's the live
# recipe for attacking a specific LAN host (target IPs, the fake-login
# technique). Optional import: an environment that doesn't have this file
# (e.g. a fresh clone of the public repo) still runs the rest of the
# dashboard fine, just without /api/honeypot/run-test.
try:
    from honeypot_attack import run_honeypot_attack
except ImportError:
    def run_honeypot_attack(test):
        return {'ok': False, 'error': 'honeypot_attack module not deployed on this host'}


def _metrics_history(db_path, cols):
    """The `metrics_log` strip-chart feed behind /api/<host>/history. `cols` is
    both the SELECT list and the per-point dict keys — steve/wacky/jeff/bazza
    share the load/mem/disk set, vpn has its own."""
    if not db_path.exists():
        return {'points': []}
    try:
        conn = sqlite3.connect(db_path)
        rows = conn.execute(
            f'SELECT {", ".join(cols)} FROM metrics_log ORDER BY ts'
        ).fetchall()
        conn.close()
        return {'points': [dict(zip(cols, r)) for r in rows]}
    except Exception as e:
        return {'points': [], 'error': str(e)}


_HOST_HISTORY_COLS = ('ts', 'load1', 'mem_pct', 'disk_pct')


def _steve_history(): return _metrics_history(STEVE_DB, _HOST_HISTORY_COLS)
def _wacky_history(): return _metrics_history(WACKY_DB, _HOST_HISTORY_COLS)
def _jeff_history():  return _metrics_history(JEFF_DB, _HOST_HISTORY_COLS)
def _bazza_history(): return _metrics_history(BAZZA_DB, _HOST_HISTORY_COLS)
def _ickle_history(): return _metrics_history(ICKLE_DB, _HOST_HISTORY_COLS)
def _weeny_history(): return _metrics_history(WEENY_DB, _HOST_HISTORY_COLS)
def _pi4_history():   return _metrics_history(PI4_DB, _HOST_HISTORY_COLS)
def _vpn_history():   return _metrics_history(VPN_DB, ('ts', 'rtt_ms', 'loss_pct', 'api_ms', 'up'))


def _moisture_data(hours=24):
    """Latest reading per plant + bucket-averaged history for the chart. The sensor
    posts every 10s, so raw rows are far denser than a chart can show — average into
    buckets sized to the window (~300 points max) instead of shipping them all."""
    if not MOISTURE_DB.exists():
        return {'plants': [], 'history': {}, 'error': 'no moisture.db yet'}
    bucket = max(120, int(hours * 3600 / 300))
    cutoff = int(time.time()) - hours * 3600
    try:
        hidden = ','.join('?' * len(MOISTURE_HIDDEN))
        conn = sqlite3.connect(MOISTURE_DB)
        latest = conn.execute(
            "SELECT plant, raw, moisture_pct, battery_v, "
            "CAST(strftime('%s', recorded_at) AS INTEGER) "
            'FROM readings WHERE id IN (SELECT MAX(id) FROM readings GROUP BY plant) '
            f'AND plant NOT IN ({hidden}) ORDER BY plant',
            MOISTURE_HIDDEN,
        ).fetchall()
        rows = conn.execute(
            "SELECT plant, (CAST(strftime('%s', recorded_at) AS INTEGER) / ?) * ? AS tb, "
            'ROUND(AVG(moisture_pct), 1), CAST(ROUND(AVG(raw)) AS INTEGER) '
            "FROM readings WHERE CAST(strftime('%s', recorded_at) AS INTEGER) >= ? "
            f'AND plant NOT IN ({hidden}) GROUP BY plant, tb ORDER BY tb',
            (bucket, bucket, cutoff, *MOISTURE_HIDDEN),
        ).fetchall()
        conn.close()
    except Exception as e:
        return {'plants': [], 'history': {}, 'error': str(e)}
    history = {}
    for plant, tb, pct, raw in rows:
        history.setdefault(plant, []).append({'ts': tb, 'pct': pct, 'raw': raw})
    now = int(time.time())
    return {
        'ts': now, 'hours': hours,
        'plants': [{'plant': p, 'raw': r, 'moisture_pct': m, 'battery_v': b,
                    'last_seen': ts, 'age_s': now - ts}
                   for p, r, m, b, ts in latest],
        'history': history,
    }


def _restart_steve_service(name):
    if name not in STEVE_SERVICES:
        return {'ok': False, 'error': 'unknown service'}
    try:
        result = subprocess.run(
            ['sudo', '-n', 'systemctl', 'restart', f'{name}.service'],
            capture_output=True, text=True, timeout=15,
        )
        if result.returncode != 0:
            return {'ok': False, 'error': result.stderr.strip() or f'exit {result.returncode}'}
        return {'ok': True}
    except Exception as e:
        return {'ok': False, 'error': str(e)}


def _jeff_readsb_recover():
    """Manual trigger for jeff's readsb auto-heal (usbreset the wedged RTL-SDR +
    restart readsb). Runs the same `readsb-recover` script the on-jeff watchdog
    timer uses; the `manual` arg is the exact string the jeff sudoers line
    whitelists. Exit 1 means "ran, but the dongle stayed deaf" — surface that as
    ok:False with the tail so the card can say so."""
    try:
        result = subprocess.run(
            ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', 'jeff',
             'sudo', '-n', '/usr/local/bin/readsb-recover', 'manual'],
            capture_output=True, text=True, timeout=60,
        )
    except Exception as e:
        return {'ok': False, 'error': str(e)}
    tail = (result.stdout or result.stderr or '').strip().splitlines()[-4:]
    if result.returncode == 0:
        return {'ok': True, 'log': tail}
    return {'ok': False, 'error': 'readsb still deaf after usbreset + restart — '
            'reseat or swap the dongle', 'log': tail}


SDR_MODES = {'planes': 'readsb', 'ism': 'rtl_433', 'acars': 'acarsdec', 'waterfall': 'openwebrx'}

DONGLE_USB_ID        = '0bda:2838'
SDR_SWITCH_SETTLE_S  = 2    # let the kernel release/re-enumerate the USB interface after usbreset
SDR_VERIFY_TIMEOUT_S = 20   # planes: poll window for real accepted ADS-B messages
SDR_VERIFY_POLL_S    = 2
SDR_JOURNAL_SETTLE_S = 5    # ism/acars/waterfall: time to let the tuner-open banner land in the journal
SDR_SWITCH_TIMEOUT_S = 45   # ssh timeout for the switch script specifically (longer than a status check)


def _sdr_ssh(script, timeout=30):
    try:
        result = subprocess.run(
            ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', 'jeff', script],
            capture_output=True, text=True, timeout=timeout,
        )
        return result.stdout, result.stderr
    except Exception as e:
        return '', str(e)


def _sdr_status():
    """jeff's one RTL-SDR dongle can only feed one of SDR_MODES's services at a
    time — they're kept mutually exclusive by hand (see _sdr_switch), so which
    one is running IS the current mode."""
    units = list(SDR_MODES.values())
    out, err = _sdr_ssh(f"systemctl is-active {' '.join(units)} 2>&1")
    lines = (out.strip().splitlines() + ['unknown'] * len(units))[:len(units)]
    states = dict(zip(units, lines))
    mode = next((m for m, u in SDR_MODES.items() if states.get(u) == 'active'), 'off')
    return {'mode': mode, 'readsb': states['readsb'], 'rtl433': states['rtl_433'],
            'acarsdec': states['acarsdec'], 'openwebrx': states['openwebrx']}


def _sdr_verify_script(mode, target, switch_ts):
    """Bash appended to the switch script, run on jeff, that checks the just-started
    service is actually talking to the tuner — not just 'active' per systemd. Emits
    a line after '===VERIFY===' that _sdr_switch parses: 'ok ...' or 'fail ...'.

    Found live 2026-09-17: switching modes back-to-back can leave the USB interface
    half-claimed (kernel logs "did not claim interface 0 before use") — the new
    service reports active and even streams raw USB samples, but the R820T2 tuner
    is never actually configured over I2C. readsb showed samples_processed in the
    tens of millions while accepted stayed [0, 0] the whole time — so 'planes'
    verification deliberately checks accepted messages, NOT samples_processed,
    which would NOT have caught this.

    ism/acars have no equivalent live decode-rate file, and rtl_433/acarsdec only
    emit output on sporadic real transmissions, so an accepted-message check isn't
    reliable in a short window. Instead check that service's own journal since
    switch_ts for "Found Rafael Micro R820T tuner" — the banner both tools' shared
    librtlsdr backend prints once it has opened + I2C-probed the dongle, i.e. the
    exact step the wedge bug breaks — and for the absence of an explicit open/claim
    error. This confirms the tuner was opened, not that data is flowing end-to-end:
    a real but weaker check than the planes one. [R82XX] PLL not locked / "Invalid
    frequency" lines appear on normal healthy starts too and must NOT be treated as
    failures.

    waterfall (openwebrx) is structurally different: OpenWebRX doesn't open the
    RTL-SDR at service-start time at all — it only spawns rtl_connector once a
    browser client actually connects (confirmed live 2026-09-17: the journal shows
    no "Found tuner" line for minutes after a clean start with zero viewers). So the
    tuner-banner check above doesn't apply here and would just report a false
    "inconclusive" on every automated switch. Verify openwebrx itself instead: the
    HTTP service answering on :8073 means the process started and is ready for a
    client to connect — it can't prove the dongle isn't wedged (that only shows up
    once someone actually opens the waterfall), but that's an inherent limit of an
    on-demand SDR client, not something this check can paper over.
    """
    echo = "echo '===VERIFY==='\n"
    if mode == 'planes':
        iters = SDR_VERIFY_TIMEOUT_S // SDR_VERIFY_POLL_S
        return echo + (
            f"ok=0; acc=0\n"
            f"for i in $(seq 1 {iters}); do\n"
            f"  sleep {SDR_VERIFY_POLL_S}\n"
            f"  a=$(jq -r '.last1min.local.accepted[0] // 0' /run/readsb/stats.json 2>/dev/null || echo 0)\n"
            f"  if [ \"${{a:-0}}\" -gt 0 ] 2>/dev/null; then ok=1; acc=$a; break; fi\n"
            f"done\n"
            f"if [ \"$ok\" = 1 ]; then echo \"ok accepted=$acc\"; else "
            f"echo \"fail no accepted ADS-B messages within {SDR_VERIFY_TIMEOUT_S}s "
            f"(dongle may still be wedged, or genuinely no aircraft in range)\"; fi\n"
        )
    if mode == 'waterfall':
        return echo + (
            f"sleep {SDR_JOURNAL_SETTLE_S}\n"
            f"c=$(curl -s -o /dev/null -w '%{{http_code}}' --max-time 4 http://localhost:8073/status.json 2>/dev/null || echo 000)\n"
            f"if [ \"$c\" = 200 ]; then echo \"ok openwebrx http $c (dongle opens on first viewer, not checked here)\"\n"
            f"else echo \"fail openwebrx not answering on :8073 (http $c)\"; fi\n"
        )
    err_re = 'usb_claim_interface|failed to open rtlsdr|no supported devices|usb_open error|error opening'
    return echo + (
        f"sleep {SDR_JOURNAL_SETTLE_S}\n"
        f"j=$(journalctl -u {target} --no-pager -o cat --since '@{switch_ts}' 2>/dev/null)\n"
        f"e=$(echo \"$j\" | grep -iE '{err_re}' | tail -1)\n"
        f"if [ -n \"$e\" ]; then echo \"fail tuner/USB error in {target} journal: $e\"\n"
        f"elif echo \"$j\" | grep -qi 'found.*tuner'; then echo \"ok tuner opened\"\n"
        f"else echo \"fail no tuner-open banner seen in {target} journal within "
        f"{SDR_JOURNAL_SETTLE_S}s (inconclusive, not necessarily wedged)\"; fi\n"
    )


SDR_SWITCH_MAX_ATTEMPTS = 2   # a wedge that survives one usbreset sometimes clears on a second
                              # (seen live 2026-09-17 under rapid-cycle testing — one reset isn't
                              # always enough, matching the manual recovery earlier that session)


def _sdr_switch_attempt(mode, target, others, watchdog_cmd):
    """One stop/usbreset/start/verify cycle — see _sdr_switch for the retry wrapper
    and the full rationale (docstring kept there since that's the public entry
    point; this just factors out a single attempt so it can be retried)."""
    stop_cmds = ''.join(f"sudo -n systemctl disable --now {u} 2>&1\n" for u in others)
    switch_ts = int(time.time())
    script = (
        stop_cmds +
        f"sudo -n usbreset {DONGLE_USB_ID} 2>&1 || (sleep 1; sudo -n usbreset {DONGLE_USB_ID} 2>&1)\n"
        f"sleep {SDR_SWITCH_SETTLE_S}\n"
        f"sudo -n systemctl enable --now {target} 2>&1\n"
        f"sudo -n systemctl {watchdog_cmd} 2>&1\n" +
        _sdr_verify_script(mode, target, switch_ts)
    )
    out, err = _sdr_ssh(script, timeout=SDR_SWITCH_TIMEOUT_S)

    verify_line = ''
    if out and '===VERIFY===' in out:
        tail = out.split('===VERIFY===', 1)[1].strip().splitlines()
        verify_line = tail[0] if tail else ''
    verify_ok = verify_line.startswith('ok')
    return verify_ok, verify_line, out, err


def _sdr_switch(mode):
    """readsb-watchdog.timer usbresets the dongle + force-restarts readsb any time
    it judges readsb "deaf" — it has no notion of rtl_433/acarsdec/openwebrx
    legitimately owning the dongle, so left enabled it fights them for the device
    and wins (seen live 2026-09-17: it silently un-parked readsb ~15min after an
    ISM switch, crashing rtl_433). It must only run in 'planes' mode.

    Also bakes in a real `usbreset` + settle delay before starting the target
    service, and a real post-switch verification (see _sdr_verify_script) — not
    just `systemctl is-active`, which does NOT catch a half-claimed USB interface
    leaving the tuner unconfigured (see that function's docstring for the live
    2026-09-17 incident this fixes). `ok` now means switched AND verified, so a
    switch that "worked" per systemd but left the tuner silently unconfigured
    reports ok:False with a real reason instead of claiming success.

    Retries the whole attempt up to SDR_SWITCH_MAX_ATTEMPTS times on verify
    failure — confirmed live 2026-09-17 that a wedge can survive one usbreset
    under rapid mode-cycling (accepted stayed [0,0], noise -6.6dBFS, exactly the
    original incident's signature) but clears on a second attempt, same as the
    manual recovery earlier that session."""
    target = SDR_MODES.get(mode)
    if not target:
        return {'ok': False, 'error': 'unknown mode'}
    others = [u for u in SDR_MODES.values() if u != target]
    watchdog_cmd = ('enable --now readsb-watchdog.timer' if mode == 'planes'
                     else 'disable --now readsb-watchdog.timer')

    verify_ok, verify_line, out, err = False, '', '', ''
    attempts = 0
    for attempts in range(1, SDR_SWITCH_MAX_ATTEMPTS + 1):
        verify_ok, verify_line, out, err = _sdr_switch_attempt(mode, target, others, watchdog_cmd)
        if verify_ok:
            break

    status = _sdr_status()
    switched = status['mode'] == mode
    ok = switched and verify_ok
    result = {'ok': ok, 'switched': switched, 'verify_ok': verify_ok,
              'verify_detail': verify_line, 'attempts': attempts, **status}
    if not ok:
        lines = (out or err or 'switch failed').strip().splitlines()
        result['error'] = '\n'.join(lines[-6:])
    return result


OWRX_STATUS_URL = 'http://192.168.1.106:8073/status.json'


def _owrx_status():
    """Server-side fetch of OpenWebRX's own /status.json — avoids a cross-origin
    browser fetch to jeff's LAN-only address (same reasoning as JEFF_MAP_PREFIX).
    Checked this OpenWebRX version's owrx/controllers/status.py directly on jeff:
    this endpoint only reports static config (receiver name, max_clients, configured
    SDR profiles) — there is no connected-client-count or live-signal field in its
    HTTP API (client counts only flow over its internal websocket protocol to
    already-connected clients). So this can only tell the hub "openwebrx is up and
    configured", not "someone's listening" or "the dongle is actually receiving" —
    a known, accepted gap, not a bug."""
    try:
        req = urllib.request.Request(OWRX_STATUS_URL, headers={'User-Agent': 'home-menu/1.0'})
        with urllib.request.urlopen(req, timeout=4) as r:
            data = json.loads(r.read())
        sdrs = data.get('sdrs') or []
        return {
            'reachable': True,
            'receiver_name': (data.get('receiver') or {}).get('name'),
            'max_clients': data.get('max_clients'),
            'profile_count': sum(len(s.get('profiles') or []) for s in sdrs),
        }
    except Exception:
        # Expected whenever waterfall isn't the active mode — openwebrx.service is
        # stopped, so the port is simply closed. Not an error state, just "not running".
        return {'reachable': False}


def _kismet_bytes():
    """kismet.json with freshness annotation (_age_s/_stale) so an unplugged adapter
    shows as stale rather than as frozen-but-plausible device counts."""
    return _fresh_json_bytes(KISMET_JSON)


def _hostnames_match(a, b):
    """True if two hostnames belong to the same device — exact match, or one is a
    short numeric-suffixed extension of the other. Seen with e.g. Bosch Home Connect
    appliances, which report a slightly longer serial-suffixed name on one interface
    than another (DHCP vs mDNS/IPv6). Guarded to a >=8-char shared prefix and <=8-char
    suffix so short generic names (e.g. 'tv' / 'tv2') don't false-positive match.
    """
    a, b = (a or '').lower(), (b or '').lower()
    if not a or not b:
        return False
    if a == b:
        return True
    shorter, longer = (a, b) if len(a) <= len(b) else (b, a)
    if len(shorter) < 8:
        return False
    return longer.startswith(shorter) and (len(longer) - len(shorter)) <= 8


def _mac_is_random(mac):
    """True if the locally-administered bit is set — a randomized/private address,
    not the device's real vendor-assigned MAC (common on modern phones per-SSID)."""
    try:
        first_octet = int((mac or '').split(':')[0], 16)
    except ValueError:
        return False
    return bool(first_octet & 0x02)


def _network_anomalies(unifi_devices, result, ks):
    """Cross-layer red flags from UniFi (managed set) + Pi-hole (behaviour) + Kismet (RF)."""
    from collections import Counter, defaultdict
    # dedupe: a MAC can appear in both devices[] and unknown_clients[]
    ks_devs = list({(d.get('mac') or '').lower(): d
                    for d in ks.get('devices', []) + ks.get('unknown_clients', [])}.values())
    my_ssids = {d['ssid'] for d in unifi_devices if d.get('ssid')}
    managed  = {(d.get('mac') or '').lower() for d in unifi_devices if d.get('mac')}

    def strength(crypt):
        c = (crypt or '').upper()
        if 'WPA3' in c: return 3
        if 'WPA2' in c: return 2
        if 'WPA1' in c or 'WEP' in c: return 1
        return 0  # Open / unknown

    # Baseline the crypto each of your SSIDs normally uses, and index every BSSID broadcasting it.
    # (Your UniFi AP fans one SSID across several virtual BSSIDs — all with the *correct* crypto —
    # so an evil-twin stands out by broadcasting your SSID with weaker crypto, not by being "new".)
    ssid_crypt  = defaultdict(Counter)
    ssid_bssids = defaultdict(list)
    for d in ks_devs:
        if 'AP' in str(d.get('type', '')) and d.get('ssid') in my_ssids:
            ssid_crypt[d['ssid']][d.get('crypt') or 'Open'] += 1
            ssid_bssids[d['ssid']].append(d)

    # BSSID -> SSID, so a client's "associated AP" can be shown by name, not just MAC
    bssid_ssid = {(d.get('mac') or '').lower(): d.get('ssid')
                  for d in ks_devs if 'AP' in str(d.get('type', '')) and d.get('ssid')}

    anoms, rf_index = [], {}
    def add(sev, kind, title, detail, dev=None):
        mac = dev.get('mac') if dev else None
        anoms.append({'severity': sev, 'kind': kind, 'title': title, 'detail': detail, 'mac': mac})
        if dev and mac:
            entry = {k: dev.get(k) for k in
                ('signal', 'signal_min', 'signal_max', 'channel', 'crypt', 'type', 'manuf', 'ssid',
                 'first_time', 'last_time', 'known', 'probes', 'assoc_bssid', 'pkt_total', 'pkt_data')}
            entry['mac_random'] = _mac_is_random(mac)
            assoc = (dev.get('assoc_bssid') or '').lower()
            entry['assoc_ssid'] = bssid_ssid.get(assoc) if assoc else None
            rf_index[mac] = entry

    # 1. Evil-twin: a BSSID broadcasting your SSID with weaker crypto than that SSID normally uses
    for ssid, cnt in ssid_crypt.items():
        norm = strength(cnt.most_common(1)[0][0])
        for d in ssid_bssids[ssid]:
            if strength(d.get('crypt')) < norm:
                add('critical', 'evil_twin', f'Possible evil-twin on “{ssid}”',
                    f'{d.get("mac")} broadcasts your SSID as {d.get("crypt") or "Open"} '
                    f'(normally {cnt.most_common(1)[0][0].split()[0]}) · {d.get("signal")} dBm', d)

    # 2. Open / weak-crypto networks in range (neighbours) — strongest few only
    weak = [d for d in ks_devs if 'AP' in str(d.get('type', '')) and d.get('ssid') not in my_ssids
            and ((d.get('crypt') or '') == 'Open' or 'WEP' in (d.get('crypt') or '') or 'WPA1' in (d.get('crypt') or ''))]
    for d in sorted(weak, key=lambda x: -(x.get('signal') or -999))[:6]:
        c = d.get('crypt') or 'Open'
        add('info', 'weak_ap', f'{"Open" if c == "Open" else "Weak-crypto"} network in range',
            f'{d.get("ssid") or "(hidden)"} · {c} · {d.get("manuf", "?")} · {d.get("signal")} dBm', d)

    # 3. Managed clients whose DNS is mostly ads / trackers / malware
    for r in result:
        if (r.get('dns_pct') or 0) >= 25 and (r.get('dns_total') or 0) >= 500:
            add('warn', 'dns_block', f'Heavy ad/tracker DNS · {r.get("display_name") or r.get("ip")}',
                f'{r["dns_pct"]}% of {r["dns_total"]:,} queries blocked', r)

    # 4. Strong, persistent, unmanaged devices parked in RF range (possible lurker)
    lurk = []
    for d in ks_devs:
        if 'AP' in str(d.get('type', '')):
            continue
        if (d.get('mac') or '').lower() in managed or d.get('known'):
            continue  # skip your own gear (UniFi-managed or Kismet-resolved)
        sig = d.get('signal')
        dur = (d.get('last_time', 0) or 0) - (d.get('first_time', 0) or 0)
        if sig is not None and sig >= -55 and dur >= 900:
            lurk.append(d)
    for d in sorted(lurk, key=lambda x: -(x.get('signal') or -999))[:8]:
        mins = ((d.get('last_time', 0) or 0) - (d.get('first_time', 0) or 0)) // 60
        probes = [p for p in (d.get('probes') or []) if p]
        extra = []
        if _mac_is_random(d.get('mac')):
            extra.append('randomized MAC')
        assoc = (d.get('assoc_bssid') or '').lower()
        assoc_ssid = bssid_ssid.get(assoc) if assoc else None
        if assoc_ssid:
            extra.append(f'on “{assoc_ssid}”')
        elif probes:
            shown = ', '.join(probes[:3]) + ('…' if len(probes) > 3 else '')
            extra.append(f'probing for {shown}')
        tail = (' · ' + ' · '.join(extra)) if extra else ''
        add('info', 'lurker', 'Unrecognised device at close range',
            f'{d.get("mac")} · {d.get("manuf") or "unknown vendor"} · {d.get("signal")} dBm · seen {mins}m{tail}', d)

    # 5. Kismet's own IDS alerts (deauth floods, etc.)
    for a in ks.get('alerts', []):
        add('critical', 'kismet_alert', a.get('header', 'Kismet alert'), a.get('text', ''), {'mac': a.get('mac')})

    order = {'critical': 0, 'warn': 1, 'info': 2}
    anoms.sort(key=lambda a: order.get(a['severity'], 3))
    broadcasts = {s: [{'mac': d.get('mac'), 'manuf': d.get('manuf'), 'signal': d.get('signal'),
                       'crypt': d.get('crypt'), 'channel': d.get('channel'), 'known': d.get('known')}
                      for d in sorted(v, key=lambda x: -(x.get('signal') or -999))]
                  for s, v in ssid_bssids.items()}
    return {'anomalies': anoms, 'my_ssids': sorted(my_ssids),
            'ssid_broadcasts': broadcasts, 'rf_index': rf_index}


_cross_ref_cache = {'mtimes': None, 'result': None}
_cross_ref_lock = threading.Lock()


def _cross_ref():
    """Cached wrapper — the underlying files change on their own poll/cron schedules
    (kismet.json every 5min, etc), not on every dashboard refresh, so there's no need
    to rerun the full anomaly scan on every request between updates."""
    mtimes = tuple(p.stat().st_mtime if p.exists() else None
                   for p in (PIHOLE_JSON, DEVICES_JSON, KISMET_JSON))
    with _cross_ref_lock:
        if mtimes == _cross_ref_cache['mtimes'] and _cross_ref_cache['result'] is not None:
            return _cross_ref_cache['result']
        result = _compute_cross_ref()
        _cross_ref_cache['mtimes'] = mtimes
        _cross_ref_cache['result'] = result
        return result


def _compute_cross_ref():
    """Join Pi-hole clients_detail with UniFi devices.json + Kismet RF, and surface anomalies."""
    try:
        ph = json.loads(PIHOLE_JSON.read_text()) if PIHOLE_JSON.exists() else {}
        ud = json.loads(DEVICES_JSON.read_text()) if DEVICES_JSON.exists() else {}
        ks = json.loads(KISMET_JSON.read_text()) if KISMET_JSON.exists() else {}
    except Exception as e:
        return {'error': str(e), 'devices': []}

    kismet_by_mac = {d['mac'].lower(): d for d in ks.get('devices', [])}

    unifi_devices = ud.get('devices', [])
    ph_clients    = ph.get('clients_detail', [])
    ip_mac        = ph.get('ip_mac', {})  # Pi-hole network table: ip -> hardware MAC

    # Build lookups: ip→client and name→[clients] (name may be ambiguous)
    by_ip   = {c['ip']: c for c in ph_clients}
    by_name = {}
    for c in ph_clients:
        n = (c['name'] or '').lower()
        if n:
            by_name.setdefault(n, []).append(c)

    result = []
    for dev in unifi_devices:
        ip       = dev.get('ip', '')
        ipv6s    = dev.get('ipv6') or []
        hostname = (dev.get('hostname') or dev.get('display_name') or '').lower()

        # A device can appear under several Pi-hole rows: its IPv4 plus every rotating
        # IPv6 privacy address — merge all of them. Pi-hole's own MAC table catches
        # addresses the device has already rotated away from, which UniFi no longer lists.
        mac_key = (dev.get('mac') or '').lower()
        matched = [c for c in ph_clients if mac_key and ip_mac.get(c['ip']) == mac_key]
        matched += [c for c in (by_ip.get(a) for a in (ip, *ipv6s))
                    if c and c not in matched]
        if not matched and hostname:
            names = by_name.get(hostname, [])
            # Only trust hostname match when it's unique (not "iphone" matching 6 entries)
            if len(names) == 1:
                matched = names

        if matched:
            ph_total, ph_blocked = sum(c['total'] for c in matched), sum(c['blocked'] for c in matched)
            ph_pct, ph_ip = (round(ph_blocked / ph_total * 100, 1) if ph_total else 0.0), matched[0]['ip']
        else:
            ph_total = ph_blocked = ph_pct = ph_ip = None

        ks_dev  = kismet_by_mac.get(mac_key, {})
        result.append({
            **dev,
            'dns_total':     ph_total,
            'dns_blocked':   ph_blocked,
            'dns_pct':       ph_pct,
            'dns_ip':        ph_ip,
            'rf_signal':     ks_dev.get('signal'),
            'rf_channel':    ks_dev.get('channel'),
            'rf_manuf':      ks_dev.get('manuf'),
            'rf_last_seen':  ks_dev.get('last_time'),
            'rf_crypt':      ks_dev.get('crypt'),
            'rf_type':       ks_dev.get('type'),
            'rf_known':      ks_dev.get('known'),
        })

    # Also include Pi-hole-only clients — no UniFi/RF match, so link type is unknown
    # (NOT necessarily wired: it just means we have no wireless data for it, e.g. it's
    # offline right now). A single device can also show up under several Pi-hole IPs
    # since iOS/Android rotate IPv6 privacy addresses — merge same-named entries into one row.
    unifi_ips = set()
    for d in unifi_devices:
        if d.get('ip'):
            unifi_ips.add(d['ip'])
        unifi_ips.update(d.get('ipv6') or [])
    unifi_names = [(d.get('hostname') or '').lower() for d in unifi_devices if d.get('hostname')]
    unifi_macs  = {(d.get('mac') or '').lower() for d in unifi_devices if d.get('mac')}
    unmatched = [c for c in ph_clients
                 if c['ip'] not in unifi_ips
                 and ip_mac.get(c['ip']) not in unifi_macs
                 and not any(_hostnames_match(c['name'], n) for n in unifi_names)]

    # Cluster unmatched clients — same MAC (Pi-hole network table) is the strongest
    # signal, then (fuzzy) name — so a device doesn't fragment into several rows
    # across its rotating IPv6 privacy addresses or slight name differences.
    groups = []      # [(name_key_or_ip, [clients])]
    mac_members = {} # mac -> members list (aliases entries in groups)
    for c in unmatched:
        mac = ip_mac.get(c['ip'])
        if mac and mac in mac_members:
            mac_members[mac].append(c)
            continue
        name = (c['name'] or '').lower()
        members = None
        if name:
            for key, ms in groups:
                if key and _hostnames_match(name, key):
                    members = ms
                    ms.append(c)
                    break
        if members is None:
            members = [c]
            # unnamed clients keyed by IP so they never fuzzy-match a name
            groups.append((name or c['ip'], members))
        if mac:
            mac_members[mac] = members

    for _, group in groups:
        ipv4 = [c for c in group if ':' not in c['ip']]
        primary = max(ipv4 or group, key=lambda c: c['total'])  # prefer a stable IPv4 over a rotating IPv6
        name    = primary['name'] or next((c['name'] for c in group if c['name']), '')
        total   = sum(c['total'] for c in group)
        blocked = sum(c['blocked'] for c in group)
        other_ips = sorted({c['ip'] for c in group} - {primary['ip']})
        result.append({
            'mac': ip_mac.get(primary['ip']), 'hostname': name, 'display_name': name or primary['ip'],
            'ip': primary['ip'], 'ip_alt': other_ips,
            'vendor': '', 'ssid': '', 'ap': '', 'signal': None,
            'retry_pct': None, 'is_wired': None, 'flagged': False,
            'first_seen': None, 'last_seen': None, 'guessed': False,
            'dns_total': total, 'dns_blocked': blocked,
            'dns_pct': round(blocked / total * 100, 1) if total else 0, 'dns_ip': primary['ip'],
        })

    result.sort(key=lambda d: -(d['dns_total'] or 0))
    intel = _network_anomalies(unifi_devices, result, ks)
    return {
        'ts':       ph.get('ts'),
        'unifi_ts': ud.get('ts'),  # UniFi poll can go cold while Pi-hole's ts stays fresh
        'summary':  ph.get('summary', {}),
        'history':  ph.get('history', []),
        'devices':  result,
        **intel,
    }


def _capture_allowed_macs():
    """MACs on your own UniFi-managed network — the only devices captures may target."""
    try:
        ud = json.loads(DEVICES_JSON.read_text()) if DEVICES_JSON.exists() else {}
    except Exception:
        return set()
    return {(d.get('mac') or '').lower() for d in ud.get('devices', []) if d.get('mac')}


# (frame type, subtype) -> human label. Types: 0=management, 1=control, 2=data.
# These come straight from the always-cleartext 802.11 MAC header, so they're readable
# even for WPA2/3 traffic where the actual data payload is encrypted.
_FRAME_LABELS = {
    (0, 0): 'Assoc Request', (0, 1): 'Assoc Response', (0, 2): 'Reassoc Request',
    (0, 3): 'Reassoc Response', (0, 4): 'Probe Request', (0, 5): 'Probe Response',
    (0, 8): 'Beacon', (0, 9): 'ATIM', (0, 10): 'Disassociation',
    (0, 11): 'Authentication', (0, 12): 'Deauthentication', (0, 13): 'Action',
    (1, 8): 'Block Ack Request', (1, 9): 'Block Ack', (1, 10): 'PS-Poll',
    (1, 11): 'RTS', (1, 12): 'CTS', (1, 13): 'ACK', (1, 14): 'CF-End',
    (2, 0): 'Data', (2, 4): 'Null (keepalive)', (2, 8): 'QoS Data',
    (2, 12): 'QoS Null (keepalive)', (2, 14): 'QoS CF-Poll (keepalive)',
}
_TYPE_NAMES = {0: 'management', 1: 'control', 2: 'data'}
_MULTICAST_PREFIXES = ('ff:ff:ff:ff:ff:ff', '01:00:5e', '33:33')


def _summarize_capture(pcap_path, mac):
    """Turn a filtered pcap into a readable rundown using only 802.11 header metadata
    (frame type/subtype, addresses, signal, retry flag) — none of this requires
    decrypting the payload, so it works the same whether the traffic is WPA-protected
    or not.
    """
    fields = ['frame.time_relative', 'wlan.fc.type', 'wlan.fc.subtype',
              'wlan.sa', 'wlan.sa_resolved', 'wlan.da', 'wlan.da_resolved',
              'wlan.bssid', 'wlan.bssid_resolved', 'wlan.ssid', 'wlan.fc.retry',
              'radiotap.dbm_antsignal', 'radiotap.channel.freq']
    cmd = ['tshark', '-r', str(pcap_path), '-T', 'fields', '-E', 'separator=\t']
    for f in fields:
        cmd += ['-e', f]
    result = subprocess.run(cmd, capture_output=True, timeout=15, text=True)
    lines = [ln for ln in result.stdout.splitlines() if ln.strip()]

    from collections import Counter
    type_counts, detail_counts, freqs, peers = Counter(), Counter(), Counter(), Counter()
    retries, signals, ssids = 0, [], set()

    for line in lines:
        p = (line.split('\t') + [''] * len(fields))[:len(fields)]
        t_rel, fc_type, fc_sub, sa, sa_r, da, da_r, bssid, bssid_r, ssid, retry, sig, freq = p
        try:
            t, s = int(fc_type), int(fc_sub)
        except ValueError:
            continue
        type_counts[_TYPE_NAMES.get(t, f'type {t}')] += 1
        detail_counts[_FRAME_LABELS.get((t, s), f'type {t}/{s}')] += 1
        if retry == 'True':
            retries += 1
        if sig:
            try:
                signals.append(max(int(x) for x in sig.split(',')))
            except ValueError:
                pass
        if freq:
            try:
                freqs[int(freq.split(',')[0])] += 1
            except ValueError:
                pass
        if ssid:
            ssids.add(ssid)
        for raw, resolved in ((sa, sa_r), (da, da_r), (bssid, bssid_r)):
            if not raw or raw.lower() == mac or raw.lower().startswith(_MULTICAST_PREFIXES):
                continue
            peers[resolved or raw] += 1

    total = len(lines)
    return {
        'frame_count':      total,
        'duration_s':       max(0.0, round(float(lines[-1].split('\t')[0]), 1)) if lines else 0,
        'type_counts':      dict(type_counts),
        'detail_counts':    dict(detail_counts.most_common(8)),
        'retry_count':      retries,
        'retry_pct':        round(retries / total * 100, 1) if total else 0,
        'signal':           {'min': min(signals), 'max': max(signals),
                              'avg': round(sum(signals) / len(signals), 1)} if signals else None,
        'channel_freq_mhz': freqs.most_common(1)[0][0] if freqs else None,
        'ssids_seen':       sorted(ssids),
        'top_peers':        [{'peer': p, 'count': c} for p, c in peers.most_common(5)],
    }


def _capture_traffic(mac, duration=20):
    """Capture `duration`s of live 802.11 traffic for one device, filtered server-side
    before it's ever written to a servable file, then summarized. Hard-blocked to devices
    on your own UniFi-managed network — see [[wireless-lab authorization]] in memory for
    why capturing other devices' packet contents (as opposed to passive RF metadata)
    isn't in scope.
    """
    mac = (mac or '').strip().lower()
    if not re.fullmatch(r'([0-9a-f]{2}:){5}[0-9a-f]{2}', mac):
        return None, 'invalid MAC address'
    if mac not in _capture_allowed_macs():
        return None, 'device is not on your network — capture blocked'
    if not KISMET_USER or not KISMET_PASS:
        return None, 'KISMET_USER/KISMET_PASS not set in server.py environment'

    raw_fd, raw_path = tempfile.mkstemp(suffix='.pcapng')
    out_fd, out_path = tempfile.mkstemp(suffix='.pcap')
    os.close(out_fd)
    try:
        token = base64.b64encode(f'{KISMET_USER}:{KISMET_PASS}'.encode()).decode()
        req = urllib.request.Request(f'{KISMET_URL}/pcap/all_packets.pcapng',
                                      headers={'Authorization': f'Basic {token}'})
        deadline = time.time() + duration
        with urllib.request.urlopen(req, timeout=duration + 10) as resp, os.fdopen(raw_fd, 'wb') as f:
            while time.time() < deadline:
                chunk = resp.read(65536)
                if not chunk:
                    break
                f.write(chunk)

        # Filter to just this MAC before the data is ever exposed for download. tshark
        # exits non-zero here because we deliberately cut the live stream mid-packet at
        # the deadline — it still writes everything filtered up to that point, so trust
        # the output file rather than the exit code.
        result = subprocess.run(
            ['tshark', '-r', raw_path, '-Y', f'wlan.addr=={mac}', '-w', out_path],
            capture_output=True, timeout=30,
        )
        data = Path(out_path).read_bytes()
        if len(data) < 100:
            # An empty filtered result is the normal case when the device was idle for
            # the whole window — tshark's stderr here is just the expected mid-packet
            # truncation warning from us deliberately cutting the stream, not a real
            # error, so don't surface it as if it explains the failure.
            return None, f'no packets captured for this device — it may have been idle during this {duration}s window, try again'
        summary = _summarize_capture(out_path, mac)
        return {'summary': summary, 'pcap_b64': base64.b64encode(data).decode()}, None
    except Exception as e:
        return None, str(e)
    finally:
        for p in (raw_path, out_path):
            try:
                os.remove(p)
            except OSError:
                pass


def _unifi_device_history(hostname):
    if not hostname or not UNIFI_DB.exists():
        return {'history': [], 'events': []}
    try:
        conn = sqlite3.connect(UNIFI_DB)
        cutoff = int(time.time()) - 86400 * 7  # 7 days
        history = conn.execute(
            'SELECT ts, signal, retry_pct, essid FROM weak_client_log '
            'WHERE hostname=? AND ts>=? ORDER BY ts',
            (hostname, cutoff)
        ).fetchall()
        events = conn.execute(
            'SELECT ts, type, title, message FROM events_log '
            'WHERE message LIKE ? ORDER BY ts DESC LIMIT 50',
            (f'%{hostname}%',)
        ).fetchall()
        conn.close()
        return {
            'history': [{'ts': r[0], 'signal': r[1], 'retry_pct': r[2], 'essid': r[3]} for r in history],
            'events':  [{'ts': r[0], 'type': r[1], 'title': r[2], 'message': r[3]} for r in events],
        }
    except Exception as e:
        return {'history': [], 'events': [], 'error': str(e)}


def _unifi_mesh(hours=24):
    """Infrastructure tree from the poller's mesh.json plus recent history of
    each wireless (mesh) uplink, for the index page's mesh graph."""
    try:
        snap = json.loads((UNIFI_DATA / 'mesh.json').read_text())
    except Exception as e:
        return {'nodes': [], 'history': {}, 'error': str(e)}
    history, health = {}, {}
    if UNIFI_DB.exists():
        try:
            conn = sqlite3.connect(UNIFI_DB)
            cutoff = int(time.time()) - hours * 3600
            for ts, mac, sig, tx, rx in conn.execute(
                    'SELECT ts, ap_mac, signal, tx_mbps, rx_mbps FROM ap_link_log '
                    'WHERE ts>=? ORDER BY ts', (cutoff,)):
                history.setdefault(mac, []).append({'ts': ts, 'signal': sig, 'tx': tx, 'rx': rx})
            health_cut = int(time.time()) - 7 * 86400
            for ts, mac, cpu, mem, temp in conn.execute(
                    'SELECT ts, mac, cpu, mem, temp FROM device_health_log '
                    'WHERE ts>=? ORDER BY ts', (health_cut,)):
                health.setdefault(mac, []).append({'ts': ts, 'cpu': cpu, 'mem': mem, 'temp': temp})
            conn.close()
        except Exception:
            pass
    snap['health'] = health
    snap['history'] = history
    snap['_age_s'] = int(time.time()) - snap.get('ts', 0)
    return snap


def _unifi_radio_history(days=3):
    """Continuous per-radio utilization (for the timeline chart), hour-of-day
    averages (over a longer 14-day window — more data makes a better hourly
    signal than the timeline's shorter lookback), and the events worth
    overlaying on that timeline."""
    if not UNIFI_DB.exists():
        return {'radios': [], 'hourly': [], 'events': []}
    try:
        conn = sqlite3.connect(UNIFI_DB)
        cutoff = int(time.time()) - days * 86400

        rows = conn.execute(
            'SELECT ts, ap, radio, cu_total, num_sta, channel FROM radio_util_log WHERE ts>=? ORDER BY ts',
            (cutoff,)
        ).fetchall()
        radios = {}
        for ts, ap, radio, cu, n, ch in rows:
            radios.setdefault(f'{ap} · {radio}', []).append(
                {'ts': ts, 'cu': cu, 'num_sta': n, 'channel': ch})

        hourly_cutoff = int(time.time()) - 14 * 86400
        hrows = conn.execute(
            'SELECT ts, ap, radio, cu_total FROM radio_util_log WHERE ts>=? AND cu_total IS NOT NULL',
            (hourly_cutoff,)
        ).fetchall()
        hourly_acc = {}
        for ts, ap, radio, cu in hrows:
            key = f'{ap} · {radio}'
            hour = time.localtime(ts).tm_hour
            hourly_acc.setdefault(key, {}).setdefault(hour, []).append(cu)
        hourly = [
            {'name': key, 'hours': [{'hour': h, 'avg_cu': round(sum(vs) / len(vs), 1)}
                                     for h, vs in sorted(hours.items())]}
            for key, hours in hourly_acc.items()
        ]

        events = conn.execute(
            "SELECT ts, type, title, message FROM events_log WHERE ts>=? AND type IN "
            "('device_joined','device_left','channel_changed','congestion','resolved') ORDER BY ts",
            (cutoff,)
        ).fetchall()
        conn.close()
        return {
            'radios': [{'name': k, 'points': v} for k, v in radios.items()],
            'hourly': hourly,
            'events': [{'ts': r[0], 'type': r[1], 'title': r[2], 'message': r[3]} for r in events],
        }
    except Exception as e:
        return {'radios': [], 'hourly': [], 'events': [], 'error': str(e)}


def _trigger_gateway_speedtest():
    try:
        sys.path.insert(0, str(Path.home() / 'projects' / 'unifi_poller'))
        from unifi_client import UnifiClient
        pw = os.environ.get('UNIFI_PASSWORD', '')
        if not pw:
            return {'ok': False, 'error': 'UNIFI_PASSWORD not set'}
        client = UnifiClient('https://192.168.1.1', 'unifi', pw)
        client.trigger_speedtest()
        return {'ok': True}
    except Exception as e:
        return {'ok': False, 'error': str(e)}


def _speedtest_history():
    if not UNIFI_DB.exists():
        return {'results': []}
    try:
        conn = sqlite3.connect(UNIFI_DB)
        rows = conn.execute(
            'SELECT ts, ping_ms, download_mbps, upload_mbps FROM speedtest_log ORDER BY ts'
        ).fetchall()
        conn.close()
        return {'results': [{'ts': r[0], 'ping_ms': r[1],
                              'download_mbps': r[2], 'upload_mbps': r[3]} for r in rows]}
    except Exception as e:
        return {'results': [], 'error': str(e)}


def _unifi_events():
    if not UNIFI_DB.exists():
        return {'events': []}
    try:
        conn = sqlite3.connect(UNIFI_DB)
        rows = conn.execute(
            'SELECT ts, type, title, message FROM events_log ORDER BY ts DESC LIMIT 300'
        ).fetchall()
        conn.close()
        return {'events': [{'ts': r[0], 'type': r[1], 'title': r[2], 'message': r[3]} for r in rows]}
    except Exception as e:
        return {'events': [], 'error': str(e)}


def _tapo_control(body):
    """Whitelist-validate a bulb command, then hand it to pollers/tapo_bulb.py, which
    applies it and rewrites tapo.json. Args are built from validated ints/literals only
    — nothing from the request reaches the subprocess verbatim."""
    cmd = body.get('cmd')
    if cmd in ('on', 'off'):
        args = ['set', cmd]
    elif cmd == 'hsv':
        try:
            hue, sat = int(body.get('hue')), int(body.get('sat'))
        except (TypeError, ValueError):
            return {'ok': False, 'error': 'hue and sat must be integers'}
        if not (0 <= hue <= 360 and 0 <= sat <= 100):
            return {'ok': False, 'error': 'hue must be 0-360, sat 0-100'}
        args = ['set', 'hsv', str(hue), str(sat)]
    elif cmd in ('brightness', 'ct'):
        lo, hi = (1, 100) if cmd == 'brightness' else (2500, 6500)
        try:
            val = int(body.get('value'))
        except (TypeError, ValueError):
            return {'ok': False, 'error': 'value must be an integer'}
        if not lo <= val <= hi:
            return {'ok': False, 'error': f'{cmd} must be {lo}-{hi}'}
        args = ['set', cmd, str(val)]
    else:
        return {'ok': False, 'error': 'unknown command'}
    try:
        r = subprocess.run([str(TAPO_SCRIPT), *args], capture_output=True, timeout=40)
    except subprocess.TimeoutExpired:
        return {'ok': False, 'error': 'bulb timed out'}
    if r.returncode != 0:
        return {'ok': False, 'error': 'bulb did not respond'}
    return {'ok': True}


@dataclass(frozen=True)
class Route:
    """One dispatch-table entry. `handler(request)` writes the whole response; `json_ct`
    (POST only) rejects anything but an application/json body. The login gate is global
    (see do_GET/do_POST + PUBLIC_PATHS), not per-route."""
    handler: Callable
    json_ct: bool = False


def _page(name):
    return Route(lambda h: h._file(name, 'text/html; charset=utf-8'))


def _absfile(path, ct):
    return Route(lambda h: h._abs_file(path, ct))


def _jsonfn(fn):
    return Route(lambda h: h._json(fn()))


def _jsonfile(path, max_age=STALE_SECONDS):
    """Serve a poller's JSON file with freshness annotation: injects `_age_s` and
    `_stale` (keyed off the file's own top-level `ts`, `max_age` seconds tolerance)
    so a dead cron shows as stale rather than as frozen-but-plausible numbers. A
    missing/broken file still returns 200 — with `_stale: true` and `error` — so
    the frontend can badge it instead of the card just reading "Offline"."""
    return Route(lambda h: h._raw(_fresh_json_bytes(path, max_age), 'application/json'))


def _proxy_to(url):
    return Route(lambda h: h._proxy(url))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        # Append the Referer so index -> subpage click-throughs are visible in the
        # journal (same-site referers look like http://<host>:8080/). headers may be
        # unset when logging a malformed request line, hence the guard.
        hdrs = getattr(self, 'headers', None)
        ref = hdrs.get('Referer', '-') if hdrs else '-'
        # flush: stdout is block-buffered under systemd, so without this the journal
        # lags the actual requests by however long the pipe buffer takes to fill.
        print('%s ref=%s' % (fmt % args, ref), flush=True)

    # ── auth ──────────────────────────────────────────────────────────────────
    def _authed(self):
        # Loopback is already trusted — anything with a shell on steve can read
        # data/ and drive systemctl directly. This keeps local consumers working
        # without a login (homelab_mcp on stdio, ad-hoc curl). The exposure being
        # closed is LAN + tailnet, not 127.0.0.1.
        if self.client_address and self.client_address[0] in ('127.0.0.1', '::1'):
            return True
        return _session_user(self.headers.get('Cookie')) is not None

    def _redirect(self, location, extra=None):
        self.send_response(302)
        self.send_header('Location', location)
        self.send_header('Content-Length', '0')
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def _deny(self, path):
        # Page navigations bounce to the login screen; API/XHR/asset requests get a
        # bare 401 so a stale tab's fetch fails cleanly and its own handler redirects.
        if (path.startswith('/api/') or path.startswith('/eufy/snapshot/')
                or path.startswith(JEFF_MAP_PREFIX) or path.endswith('.png')):
            self.send_response(401)
            self.send_header('Content-Length', '0')
            self.end_headers()
        else:
            self._redirect('/login')

    def _serve_login(self):
        self._file('login.html', 'text/html; charset=utf-8')

    def _do_login(self):
        try:
            length = int(self.headers.get('Content-Length', 0))
        except ValueError:
            length = 0
        body = self.rfile.read(length).decode('utf-8', 'replace') if 0 < length <= 65536 else ''
        from urllib.parse import parse_qs
        form = parse_qs(body)
        user = form.get('username', [''])[0]
        pw = form.get('password', [''])[0]
        if not DASH_USER or not DASH_PASS:
            self.send_error(503, 'DASH_USER/DASH_PASS not configured on server')
            return
        ok = (hmac.compare_digest(user.encode(), DASH_USER.encode())
              and hmac.compare_digest(pw.encode(), DASH_PASS.encode()))
        if ok:
            cookie = (f'session={_make_session(user)}; HttpOnly; SameSite=Lax; '
                      f'Path=/; Max-Age={SESSION_TTL}')
            self._redirect('/', {'Set-Cookie': cookie})
        else:
            self._redirect('/login?e=1')

    def do_GET(self):
        path = self.path.split('?')[0]
        if path == '/login':
            self._serve_login()
            return
        if path == '/logout':
            self._redirect('/login', {'Set-Cookie': 'session=; Path=/; Max-Age=0'})
            return
        if path.startswith('/eufy/snapshot/'):
            route = ROUTES_GET.get('/eufy/snapshot/')
        elif path.startswith(JEFF_MAP_PREFIX):
            route = ROUTES_GET.get(JEFF_MAP_PREFIX)
        else:
            route = ROUTES_GET.get(path)
        if route is None:
            self.send_error(404)
            return
        if path not in PUBLIC_PATHS and not self._authed():
            self._deny(path)
            return
        route.handler(self)

    def do_POST(self):
        path = self.path.split('?')[0]
        if path == '/login':
            self._do_login()
            return
        route = ROUTES_POST.get(path)
        if route is None:
            self.send_error(404)
            return
        # Every POST route is state-changing (passwordless-sudo restart, WAN-saturating
        # speedtest, live packet capture) — all sit behind the login.
        if not self._authed():
            self.send_response(401)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        # Requiring application/json forces a cross-origin POST through a CORS preflight, which
        # we never answer — so a malicious page can't drive these from a plain <form> (text/plain
        # and form-urlencoded are CORS "simple" types that skip preflight and would otherwise
        # reach this handler with no browser pushback).
        if route.json_ct:
            ctype = self.headers.get('Content-Type', '').split(';')[0].strip().lower()
            if ctype != 'application/json':
                self.send_error(400, 'Content-Type must be application/json')
                return
        route.handler(self)

    # ── request-specific response builders (wired up in ROUTES_GET / ROUTES_POST) ──
    def _res_kismet(self):
        # _kismet_bytes() is already serialized JSON, so it bypasses _json().
        self._raw(_kismet_bytes(), 'application/json')

    def _res_unifi_device_history(self):
        from urllib.parse import urlparse, parse_qs
        qs = parse_qs(urlparse(self.path).query)
        self._json(_unifi_device_history(qs.get('hostname', [''])[0]))

    def _res_unifi_radio_history(self):
        from urllib.parse import urlparse, parse_qs
        qs = parse_qs(urlparse(self.path).query)
        try:
            days = max(1, min(int(qs.get('days', ['3'])[0]), 14))
        except ValueError:
            days = 3
        self._json(_unifi_radio_history(days))

    def _res_is_it_broken(self):
        status = _is_it_broken_status()
        status['client_ip'] = self.client_address[0]
        status['client_device'] = _device_from_ua(self.headers.get('User-Agent'))
        self._json(status)

    def _res_moisture(self):
        from urllib.parse import urlparse, parse_qs
        qs = parse_qs(urlparse(self.path).query)
        try:
            hours = max(1, min(int(qs.get('hours', ['24'])[0]), 24 * 90))
        except ValueError:
            hours = 24
        self._json(_moisture_data(hours))

    def _res_smokeping_series(self):
        from urllib.parse import urlparse, parse_qs
        qs = parse_qs(urlparse(self.path).query)
        target = qs.get('target', [''])[0]
        rng = qs.get('range', ['3h'])[0]
        if not _SP_TARGET_RE.match(target) or rng not in SMOKEPING_RANGES:
            self.send_error(400, 'bad target or range')
            return
        try:
            data = _smokeping_series(target, rng)
        except FileNotFoundError as e:
            self.send_error(404, str(e))
            return
        except Exception as e:
            self.send_error(502, f'smokeping rrd read failed: {e}')
            return
        self._json(data)

    def _res_unifi_png(self):
        self._abs_file(UNIFI_DATA / self.path.split('?')[0].split('/')[-1], 'image/png')

    def _res_eufy_snapshot(self):
        name = self.path.split('?')[0].split('/')[-1]
        if not _EUFY_SNAPSHOT_RE.match(name):
            self.send_error(404)
            return
        ct = 'image/png' if name.lower().endswith('.png') else 'image/jpeg'
        self._abs_file(EUFY_SNAPSHOTS / name, ct)

    def _res_steve_restart(self):
        name = self._body_json().get('service', '')
        if name == 'home-menu':
            # Restarting the service that's handling this very request kills the
            # process before a synchronous reply can be sent — the client just sees
            # a dropped connection even though the restart succeeds. Reply first,
            # then restart shortly after so the ack actually reaches the browser.
            if name not in STEVE_SERVICES:
                self._json({'ok': False, 'error': 'unknown service'})
            else:
                self._json({'ok': True})
                threading.Timer(0.5, subprocess.run,
                                 args=(['sudo', '-n', 'systemctl', 'restart', 'home-menu.service'],),
                                 kwargs={'capture_output': True, 'timeout': 15}).start()
        else:
            self._json(_restart_steve_service(name))

    def _res_jeff_readsb_restart(self):
        self._json(_jeff_readsb_recover())

    def _res_sdr_switch(self):
        mode = self._body_json().get('mode', '')
        self._json(_sdr_switch(mode))

    def _res_honeypot_run_test(self):
        test = self._body_json().get('test', '')
        self._json(run_honeypot_attack(test))

    def _res_alert_acks(self):
        now = int(time.time())
        with _alert_ack_lock:
            acks = _load_alert_acks()
            pruned = _prune_alert_acks(acks, now)
            if len(pruned) != len(acks):
                _save_alert_acks(pruned)
        self._json({'acked': pruned})

    def _res_alert_ack(self):
        body = self._body_json()
        key = body.get('key')
        if not _valid_ack_key(key):
            self.send_error(400, 'bad or missing key')
            return
        user = _session_user(self.headers.get('Cookie')) or ''
        acks = _alert_ack_add(key, body, user, int(time.time()))
        self._json({'ok': True, 'acked': acks})

    def _res_alert_unack(self):
        body = self._body_json()
        keys = [body['key']] if _valid_ack_key(body.get('key')) else body.get('keys')
        if not isinstance(keys, list) or not keys or not all(_valid_ack_key(k) for k in keys):
            self.send_error(400, 'bad or missing key(s)')
            return
        acks = _alert_ack_remove(keys, int(time.time()))
        self._json({'ok': True, 'acked': acks})

    def _res_capture(self):
        mac = self._body_json().get('mac', '')
        result, err = _capture_traffic(mac)
        self._json({'ok': False, 'error': err} if err else {'ok': True, **result})

    def _body_json(self):
        """Parsed JSON request body, or {} on anything malformed. Bounded so a huge
        (or garbage) Content-Length can't make us allocate an arbitrary buffer."""
        try:
            length = int(self.headers.get('Content-Length', 0))
        except ValueError:
            return {}
        if not 0 < length <= 65536:
            return {}
        try:
            data = json.loads(self.rfile.read(length))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _raw(self, body, ct, extra=None):
        """Send a 200 with a pre-serialized body and Content-Type, plus any extra headers."""
        self.send_response(200)
        self.send_header('Content-Type', ct)
        self.send_header('Content-Length', len(body))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, data):
        self._raw(json.dumps(data).encode(), 'application/json')

    def _proxy(self, url):
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'home-menu/1.0'})
            with urllib.request.urlopen(req, timeout=4) as r:
                body = r.read()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', len(body))
            self.end_headers()
            self.wfile.write(body)
        except Exception as e:
            err = json.dumps({'error': str(e)}).encode()
            self.send_response(502)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', len(err))
            self.end_headers()
            self.wfile.write(err)

    def _res_jeff_map(self):
        """Reverse-proxies tar1090's whole asset tree (HTML/JS/CSS/images plus the
        live aircraft.json/binCraft data files) from jeff through steve, one
        sub-path at a time — see JEFF_MAP_PREFIX/BASE above for why this can't
        just be an iframe straight at jeff's LAN IP."""
        from urllib.parse import urlsplit
        split = urlsplit(self.path)
        rest = split.path[len(JEFF_MAP_PREFIX):]
        upstream = f'{JEFF_MAP_BASE}/{rest}'
        if split.query:
            upstream += f'?{split.query}'
        try:
            req = urllib.request.Request(upstream, headers={'User-Agent': 'home-menu/1.0'})
            with urllib.request.urlopen(req, timeout=6) as r:
                body = r.read()
                status, ct = r.status, r.headers.get('Content-Type', 'application/octet-stream')
                cache, enc = r.headers.get('Cache-Control'), r.headers.get('Content-Encoding')
        except urllib.error.HTTPError as e:
            body = e.read()
            status, ct = e.code, e.headers.get('Content-Type', 'text/plain')
            cache, enc = e.headers.get('Cache-Control'), e.headers.get('Content-Encoding')
        except Exception as e:
            self.send_error(502, f'jeff map unreachable: {e}')
            return
        extra = {}
        if cache: extra['Cache-Control'] = cache
        if enc: extra['Content-Encoding'] = enc
        self.send_response(status)
        self.send_header('Content-Type', ct)
        self.send_header('Content-Length', len(body))
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _abs_file(self, path, ct):
        try:
            body = path.read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', ct)
            self.send_header('Content-Length', len(body))
            self.end_headers()
            self.wfile.write(body)
        except (FileNotFoundError, IsADirectoryError):
            self.send_error(404)

    def _file(self, name, ct):
        try:
            with open(PAGES / name, 'rb') as f:
                body = f.read()
            self.send_response(200)
            self.send_header('Content-Type', ct)
            self.send_header('Content-Length', len(body))
            self.end_headers()
            self.wfile.write(body)
        except FileNotFoundError:
            self.send_error(404)


# ── Route tables ──────────────────────────────────────────────────────────────
# The single source of truth for what each path serves. The login gate is global
# (do_GET/do_POST + PUBLIC_PATHS) — every route here needs a session except the
# PUBLIC_PATHS entries (login page, shared static JS, the kids' /is-it-broken).
ROUTES_GET = {
    # HTML pages
    '/':                     _page('index.html'),
    '/index.html':           _page('index.html'),
    '/unifi':                _page('unifi.html'),
    '/unifi/map':            _page('unifi_map.html'),
    '/unifi/devices':        _page('unifi_devices.html'),
    '/unifi/events':         _page('unifi_events.html'),
    '/speedtest':            _page('speedtest.html'),
    '/cross_ref':            _page('cross_ref.html'),
    '/kismet':               _page('kismet.html'),
    '/pihole':               _page('pihole.html'),
    '/atlas':                _page('atlas.html'),
    '/uplink':               _page('uplink.html'),
    '/moisture':             _page('moisture.html'),
    '/smokeping':            _page('smokeping.html'),
    '/v6health':             _page('v6health.html'),
    '/steve':                _page('steve.html'),
    '/wacky':                _page('wacky.html'),
    '/jeff':                 _page('jeff.html'),
    '/bazza':                _page('bazza.html'),
    '/ickle':                _page('ickle.html'),
    '/weeny':                _page('weeny.html'),
    '/pi4':                  _page('pi4.html'),
    '/rtl433':               _page('rtl433.html'),
    '/acars':                _page('acars.html'),
    '/sdr':                  _page('sdr.html'),
    '/vpn':                  _page('vpn.html'),
    '/eufy':                 _page('eufy.html'),
    '/arr':                  _page('arr.html'),
    '/is-it-broken':         _page('is-it-broken.html'),
    '/honeypot':             _page('honeypot.html'),
    '/power':                _page('power.html'),
    '/netsec':               _page('netsec.html'),
    '/light':                _page('light.html'),

    # Static assets
    '/vis-network.min.js':   _absfile(STATIC / 'vis-network.min.js', 'application/javascript'),
    '/static/world_land.js': _absfile(STATIC / 'world_land.js', 'application/javascript'),
    '/chart.min.js':         _absfile(STATIC / 'chart.min.js', 'application/javascript'),
    '/auth.js':              _absfile(STATIC / 'auth.js', 'application/javascript'),
    '/hostcard.js':          _absfile(STATIC / 'hostcard.js', 'application/javascript'),
    '/hostcard.css':         _absfile(STATIC / 'hostcard.css', 'text/css'),

    # JSON served straight from a file on disk (written by the pollers)
    '/api/unifi/graph':      _absfile(UNIFI_DATA / 'topology.json', 'application/json'),
    '/api/unifi/devices':    _absfile(DEVICES_JSON, 'application/json'),
    '/api/unifi/mesh':       _jsonfn(_unifi_mesh),
    '/api/pihole':           _jsonfile(PIHOLE_JSON),
    '/api/atlas':            _jsonfile(DATA / 'atlas.json', max_age=2400),   # poller runs */15
    '/api/uplink':           _jsonfile(DATA / 'uplink.json', max_age=2400),  # poller runs */15
    '/api/smokeping':        _jsonfn(_smokeping_status),
    '/api/smokeping/rrd':    _absfile(DATA / 'smokeping_rrd.json', 'application/json'),
    '/api/v6health':         _jsonfile(V6HEALTH_JSON, max_age=1500),  # poller runs */5
    '/api/steve':            _jsonfile(STEVE_JSON),
    '/api/wacky':            _jsonfile(WACKY_JSON),
    '/api/jeff':             _jsonfile(JEFF_JSON),
    '/api/bazza':            _jsonfile(BAZZA_JSON),
    '/api/ickle':            _jsonfile(ICKLE_JSON),
    '/api/weeny':            _jsonfile(WEENY_JSON),
    '/api/pi4':              _jsonfile(PI4_JSON),
    '/api/rtl433':           _jsonfile(RTL433_JSON, max_age=600),  # poller runs */5
    '/api/acars':            _jsonfile(ACARS_JSON, max_age=600),   # poller runs */5
    '/api/vpn':              _jsonfile(VPN_JSON),
    '/api/honeypot':         _jsonfile(DATA / 'honeypot.json', max_age=1800),  # poller runs */10
    '/api/arr':              _jsonfile(ARR_JSON),
    '/api/eufy':             _jsonfile(EUFY_JSON),
    '/api/eufy/vacuum':      _jsonfile(EUFY_VACUUM_JSON),
    '/api/eufy/battery':     _jsonfile(EUFY_BATTERY_JSON, max_age=7 * 3600),
    '/api/netsec':           _jsonfile(DATA / 'netsec.json', max_age=1800),  # poller runs */10
    '/api/power':            _jsonfile(DATA / 'power.json', max_age=3 * 3600),  # poller runs hourly
    '/api/tapo':             _jsonfile(TAPO_JSON, max_age=600),  # poller runs */2

    # JSON computed on demand
    '/api/unifi':            _jsonfn(_unifi_status),
    '/api/is-it-broken':     Route(Handler._res_is_it_broken),
    '/api/unifi/events':     _jsonfn(_unifi_events),
    '/api/speedtest':        _jsonfn(_speedtest_history),
    '/api/steve/history':    _jsonfn(_steve_history),
    '/api/wacky/history':    _jsonfn(_wacky_history),
    '/api/jeff/history':     _jsonfn(_jeff_history),
    '/api/bazza/history':    _jsonfn(_bazza_history),
    '/api/ickle/history':    _jsonfn(_ickle_history),
    '/api/weeny/history':    _jsonfn(_weeny_history),
    '/api/pi4/history':      _jsonfn(_pi4_history),
    '/api/vpn/history':      _jsonfn(_vpn_history),
    '/api/cross_ref':        _jsonfn(_cross_ref),
    '/api/sdr/status':       _jsonfn(_sdr_status),
    '/api/sdr/waterfall':    _jsonfn(_owrx_status),
    '/api/alerts/acks':      Route(Handler._res_alert_acks),

    # Request-specific (parse the query string / stream raw bytes)
    '/api/kismet':           Route(Handler._res_kismet),
    '/api/unifi/device':     Route(Handler._res_unifi_device_history),
    '/api/unifi/history':    Route(Handler._res_unifi_radio_history),
    '/api/moisture':         Route(Handler._res_moisture),
    '/api/smokeping/series': Route(Handler._res_smokeping_series),
    '/unifi/topology.png':   Route(Handler._res_unifi_png),
    '/unifi/dashboard.png':  Route(Handler._res_unifi_png),
    '/eufy/snapshot/':       Route(Handler._res_eufy_snapshot),
    JEFF_MAP_PREFIX:         Route(Handler._res_jeff_map),
}
# Service API pass-throughs (behind the login like everything else) — see PROXIES.
for _p, _u in PROXIES.items():
    ROUTES_GET[_p] = _proxy_to(_u)

ROUTES_POST = {
    '/api/speedtest/trigger': Route(lambda h: h._json(_trigger_gateway_speedtest()),
                                    json_ct=True),
    '/api/pihole/gravity':    Route(lambda h: h._json(_trigger_gravity()),
                                    json_ct=True),
    '/api/steve/restart':     Route(Handler._res_steve_restart, json_ct=True),
    '/api/jeff/readsb-restart': Route(Handler._res_jeff_readsb_restart, json_ct=True),
    '/api/sdr/switch':        Route(Handler._res_sdr_switch, json_ct=True),
    '/api/honeypot/run-test': Route(Handler._res_honeypot_run_test, json_ct=True),
    '/api/capture':           Route(Handler._res_capture, json_ct=True),
    '/api/tapo/control':      Route(lambda h: h._json(_tapo_control(h._body_json())),
                                    json_ct=True),
    '/api/alerts/ack':        Route(Handler._res_alert_ack, json_ct=True),
    '/api/alerts/unack':      Route(Handler._res_alert_unack, json_ct=True),
}


class _CappedServer(ThreadingHTTPServer):
    """ThreadingHTTPServer spawns one unbounded thread per connection. Cap the
    number in flight so a burst (or a slow client holding connections open)
    can't run the box out of threads — new connections just wait in the kernel
    backlog until a slot frees."""
    _slots = threading.BoundedSemaphore(64)

    def process_request(self, request, client_address):
        self._slots.acquire()
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


if __name__ == '__main__':
    srv = _CappedServer(('0.0.0.0', PORT), Handler)
    print(f'Home menu running on http://0.0.0.0:{PORT}')
    srv.serve_forever()
