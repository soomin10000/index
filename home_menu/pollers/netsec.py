"""Writes netsec.json for the "is anything nasty on the network" card and page.

Two independent lenses, because each one is blind where the other sees:

  1. UniFi IPS (Suricata on the gateway) — signature hits, read from the console's
     system-log. Inbound hits (internet -> us) are background radiation; the
     interesting ones are OUTBOUND (one of our hosts talking to something the
     rulesets call bad), which is what an infected device looks like.
  1b. UniFi traffic flows — the firewall's own drops. IPS only logs signature hits, so
     the everyday port scans never reach it; the flow log records every blocked
     incoming connection. Kept 30 d in data/netsec.db (the console only holds a short
     window) and shown as "The internet knocking".
  2. Pi-hole's query log — behaviour, not signatures: DoH/DoT bypass attempts,
     NXDOMAIN storms and DGA-looking never-seen-before domains (malware hunting for
     its C2), and beaconing (a host hitting one name on a metronome).

Nothing here is proof of compromise; every item is a *lead* to look at. The
console API exposes no signature name, only src/dst/severity, so the page says so
and points at the UniFi UI (Insights > Flows / Threat Management) for the rule.

Pi-hole queries are pulled incrementally (only what arrived since the last run) into
data/netsec.db, which keeps 25 h of them plus a first-seen table of every domain.
The first-seen table is what makes "new domain" mean anything; it needs a day to
warm up, so DNS "new domain" leads are suppressed until then.

Everything from the wire (domains, client names) is attacker-influenced: it is
length-capped and control-stripped here, and the pages escape it again.
"""

import json
import math
import re
import sqlite3
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent / "unifi"))
from pihole_client import PiholeClient
from unifi_client import UnifiClient

import os

DATA = Path(__file__).resolve().parent.parent / "data"
OUT = DATA / "netsec.json"
DB = DATA / "netsec.db"
PIHOLE_JSON = DATA / "pihole.json"

UNIFI_URL = os.environ.get("UNIFI_URL", "https://192.168.1.1")

DAY = 86400
QUERY_KEEP = 25 * 3600          # raw DNS rows kept (beacon analysis needs ~24 h)
WARMUP = 2 * DAY                # no "new domain" leads until the first-seen table is this old (weekly-only domains look new before then)
IPS_LOOKBACK = 30 * DAY
FIELD_MAX = 80
FW_KEEP = 30 * DAY
FW_PAGES = 15                   # per 1 h window: 1000 flows/page, ~5k flows/h on this network
FW_WINDOWS = 24 * 7             # max windows per run (a week of backfill)

# Outbound IPS hits to these are known and benign; they still show in the table, tagged,
# but don't raise the lamp. Each was checked, not guessed:
#   146.59.3.148  wacky, our own VPS (steve polls it over ssh; the ruleset dislikes the SSH banner)
#   100.64/10     Tailscale CGNAT — 192.168.1.170 <-> a tailnet node
KNOWN_OUTBOUND_DST = {"146.59.3.148": "wacky (our VPS)"}
#   181.214.153.63, 185.150.0.x  VPN/proxy endpoints (IPXO lease, Datacamp "VPN Consumer") that
#     noob retries every 1-2 h with no DNS lookup; Simon says these are his region-blocking
#     (usg_geo: RU,BY,IL,IR,KP) catching them. Cause not proven — the log labels them IPS.
KNOWN_OUTBOUND_PREFIX = (("100.", "tailscale"), ("185.150.0.", "region-blocked VPN endpoint"))
KNOWN_OUTBOUND_DST["181.214.153.63"] = "region-blocked VPN endpoint"

# DoH/DoT endpoints. A LAN device resolving these is very often trying to skip Pi-hole
# (browsers with "secure DNS", some IoT and malware). Asking is legitimate for a phone
# with iCloud Private Relay, so it's a lead, not an alarm.
DOH_DOMAINS = {
    "dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com",
    "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com", "dns.quad9.net",
    "dns9.quad9.net", "doh.opendns.com", "dns.adguard.com", "dns.adguard-dns.com",
    "doh.dns.sb", "dns.nextdns.io", "doh.cleanbrowsing.org", "doh.pub", "dns.alidns.com",
}
# Not bypass attempts: mask*.icloud.com and use-application-dns.net are the canary names
# Apple/Firefox ask before turning Private Relay / DoH on — Pi-hole answering them
# negatively is the standard way to keep those features off. steve resolving dns.google
# is our own upstream/RIPE-Atlas checking, not a client dodging the resolver.
DOH_IGNORE = {("steve.lan", "dns.google")}

# Rarely-benign TLDs by abuse rate (Spamhaus / Interisle style rankings) — only ever a
# score bump on a never-seen domain, never a lead on its own.
RISKY_TLDS = {"top", "xyz", "click", "icu", "cyou", "cfd", "sbs", "rest", "buzz", "gq",
              "tk", "ml", "cf", "ga", "work", "zip", "mov", "bond", "monster", "quest"}

CLEAN = re.compile(r"[^\x20-\x7e]")


def clean(s, n=FIELD_MAX):
    return CLEAN.sub("?", str(s or ""))[:n]


def is_private(ip):
    return (ip.startswith(("10.", "192.168.", "127.", "fe80", "fd", "fc"))
            or re.match(r"^172\.(1[6-9]|2\d|3[01])\.", ip) is not None)


# ── UniFi IPS ────────────────────────────────────────────────────────────────

def fetch_ips(now):
    c = UnifiClient(UNIFI_URL, os.environ["UNIFI_API_KEY"], timeout=30)
    url = f"{c.base}/proxy/network/v2/api/site/default/system-log/all"
    r = c.s.post(url, json={"timestampFrom": int((now - IPS_LOOKBACK) * 1000),
                            "pageSize": 500, "categories": ["SECURITY"]}, timeout=30)
    r.raise_for_status()
    ev = []
    for x in r.json().get("data", []):
        if x.get("event") != "THREAT_BLOCKED":
            continue
        p = x.get("parameters", {})
        src = p.get("SRC_IP", {}).get("id", "")
        dst = p.get("DST_IP", {}).get("id", "")
        direction = ("outbound" if is_private(src) and not is_private(dst)
                     else "inbound" if is_private(dst) and not is_private(src)
                     else "internal")
        known = KNOWN_OUTBOUND_DST.get(dst) or next(
            (t for pre, t in KNOWN_OUTBOUND_PREFIX if dst.startswith(pre)), None)
        ev.append({
            "ts": x["timestamp"] // 1000, "src": clean(src, 45), "dst": clean(dst, 45),
            "severity": x.get("severity", ""), "direction": direction,
            "known": known if direction != "inbound" else None,
        })
    ev.sort(key=lambda e: e["ts"])
    return ev


def summarise_ips(ev, now):
    day = [e for e in ev if e["ts"] > now - DAY]
    week = [e for e in ev if e["ts"] > now - 7 * DAY]
    unknown_out = [e for e in ev if e["direction"] != "inbound" and not e["known"]]

    def group(items):
        g = defaultdict(lambda: {"count": 0, "last": 0, "dsts": Counter(), "sev": Counter()})
        for e in items:
            x = g[e["src"]]
            x["count"] += 1
            x["last"] = max(x["last"], e["ts"])
            x["dsts"][e["dst"]] += 1
            x["sev"][e["severity"]] += 1
        return sorted(({"src": s, "count": v["count"], "last": v["last"],
                        "dsts": [{"dst": d, "count": n} for d, n in v["dsts"].most_common(4)],
                        "worst": next((s2 for s2 in ("VERY_HIGH", "HIGH", "MEDIUM", "LOW") if v["sev"][s2]), "")}
                       for s, v in g.items()), key=lambda r: -r["last"])

    out_recent = [e for e in unknown_out if e["ts"] > now - 7 * DAY]
    return {
        "total_30d": len(ev),
        "inbound_24h": sum(e["direction"] == "inbound" for e in day),
        "inbound_7d": sum(e["direction"] == "inbound" for e in week),
        "outbound_24h": sum(e["direction"] != "inbound" and not e["known"] for e in day),
        "outbound_7d": len(out_recent),
        "outbound_hosts_7d": group(out_recent),
        "known_outbound_30d": sum(1 for e in ev if e["known"]),
        "inbound_top_30d": Counter(e["src"] for e in ev if e["direction"] == "inbound").most_common(8),
        "recent": [e for e in reversed(ev) if e["direction"] != "inbound"][:12],
        "first_ts": ev[0]["ts"] if ev else None,
    }


# ── Firewall drops (UniFi traffic flows) ─────────────────────────────────────

def ingest_fw(db, now):
    """Pull blocked *incoming* flows since the last run into the fw table.

    Walks the gap in 1 h windows, oldest first: a single wide query is capped at
    FW_PAGES pages of 1000 and silently drops the rest (~5k flows/h here), so a long
    gap (first run, or steve down) would leave holes. The checkpoint only advances over
    windows fully read, so an interrupted run resumes where it stopped."""
    since = meta(db, "fw_last_ts", now - 2 * 3600)
    c = UnifiClient(UNIFI_URL, os.environ["UNIFI_API_KEY"], timeout=60)
    url = f"{c.base}/proxy/network/v2/api/site/default/traffic-flows"
    fresh = 0
    start = since - 600                         # 10 min overlap; id is the primary key
    for _ in range(FW_WINDOWS):
        end = min(start + 3600, now)
        if end <= start:
            break
        complete = True
        for page in range(FW_PAGES):
            r = c.s.post(url, json={"timestampFrom": int(start * 1000), "timestampTo": int(end * 1000),
                                    "pageSize": 1000, "pageNumber": page}, timeout=60)
            r.raise_for_status()
            j = r.json()
            for x in j.get("data", []):
                if x.get("action") != "blocked" or x.get("direction") != "incoming":
                    continue
                ts = (x.get("flow_start_time") or x.get("time") or 0) / 1000
                s_, d = x.get("source", {}), x.get("destination", {})
                src = clean(s_.get("ip"), 45)
                if not src or is_private(src):
                    continue
                db.execute("INSERT OR REPLACE INTO fw VALUES (?,?,?,?,?,?,?)",
                           (clean(x.get("id"), 80), ts, src, clean(s_.get("region"), 4),
                            clean(x.get("protocol"), 8), d.get("port") or 0, x.get("count") or 1))
                fresh += 1
            if not j.get("has_next"):
                break
        else:
            complete = False
            print(f"fw: page cap hit for window ending {int(end)}", file=sys.stderr)
        if not complete:
            break
        set_meta(db, "fw_last_ts", end)
        db.commit()
        start = end
    db.execute("DELETE FROM fw WHERE ts < ?", (now - FW_KEEP,))
    db.commit()
    return fresh


def summarise_fw(db, now):
    def q(sql, *a):
        return db.execute(sql, a).fetchall()
    one = lambda span: q("SELECT COUNT(*), COALESCE(SUM(hits),0), COUNT(DISTINCT src) "
                         "FROM fw WHERE ts >= ?", now - span)[0]
    d1, d7 = one(DAY), one(7 * DAY)
    first = q("SELECT MIN(ts) FROM fw")[0][0]
    return {
        "flows_24h": d1[0], "hits_24h": d1[1], "sources_24h": d1[2],
        "flows_7d": d7[0], "hits_7d": d7[1], "sources_7d": d7[2],
        "since": int(first) if first else None,
        "top_sources": [{"src": s, "region": r, "hits": h, "ports": p}
                        for s, r, h, p in q("SELECT src, MAX(region), SUM(hits), COUNT(DISTINCT dport) "
                                            "FROM fw WHERE ts >= ? GROUP BY src ORDER BY 3 DESC LIMIT 8",
                                            now - 7 * DAY)],
        "top_ports": [{"port": p, "proto": pr, "hits": h}
                      for p, pr, h in q("SELECT dport, proto, SUM(hits) FROM fw WHERE ts >= ? AND dport > 0 "
                                        "GROUP BY dport, proto ORDER BY 3 DESC LIMIT 8", now - 7 * DAY)],
        "top_regions": [{"region": r, "hits": h}
                        for r, h in q("SELECT region, SUM(hits) FROM fw WHERE ts >= ? AND region != '' "
                                      "GROUP BY region ORDER BY 2 DESC LIMIT 6", now - 7 * DAY)],
        "by_hour": [x[0] for x in q(
            "WITH RECURSIVE h(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM h WHERE i<23) "
            "SELECT COALESCE((SELECT SUM(hits) FROM fw WHERE ts >= ? - (i+1)*3600 AND ts < ? - i*3600),0) "
            "FROM h ORDER BY i DESC", now, now)],
    }


# ── Pi-hole DNS ──────────────────────────────────────────────────────────────

def open_db():
    db = sqlite3.connect(DB)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS q (ts REAL, client TEXT, domain TEXT, status TEXT, reply TEXT);
        CREATE INDEX IF NOT EXISTS q_ts ON q (ts);
        CREATE TABLE IF NOT EXISTS seen (domain TEXT PRIMARY KEY, first_ts REAL, first_client TEXT);
        CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v REAL);
        CREATE TABLE IF NOT EXISTS fw (id TEXT PRIMARY KEY, ts REAL, src TEXT, region TEXT,
                                       proto TEXT, dport INTEGER, hits INTEGER);
        CREATE INDEX IF NOT EXISTS fw_ts ON fw (ts);
    """)
    return db


def meta(db, k, default=None):
    r = db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return r[0] if r else default


def set_meta(db, k, v):
    db.execute("INSERT OR REPLACE INTO meta (k, v) VALUES (?,?)", (k, v))


def ingest_dns(db, now):
    ph = PiholeClient()
    try:
        since = meta(db, "last_ts", now - QUERY_KEEP)
        # overlap 5 s so rows written mid-poll aren't skipped, de-duped by ts+client+domain below
        r = ph._get("queries", **{"from": since - 5, "until": now, "length": 200000})
    finally:
        ph.logout()
    rows = r.get("queries", [])
    have = {(t, c, d) for t, c, d in db.execute(
        "SELECT ts, client, domain FROM q WHERE ts >= ?", (since - 10,))}
    if meta(db, "first_run_ts") is None:
        set_meta(db, "first_run_ts", now)
    fresh = 0
    for x in rows:
        st = x.get("status", "")
        if st == "IN_PROGRESS":       # not resolved yet; will be re-fetched next run via the overlap
            continue
        cl = x.get("client", {})
        client = cl.get("name") or cl.get("ip") or "?"
        dom = (x.get("domain") or "").lower().rstrip(".")
        key = (x["time"], client, dom)
        if key in have:
            continue
        have.add(key)
        db.execute("INSERT INTO q VALUES (?,?,?,?,?)",
                   (x["time"], client, dom, st, (x.get("reply") or {}).get("type", "")))
        db.execute("INSERT OR IGNORE INTO seen VALUES (?,?,?)", (dom, x["time"], client))
        fresh += 1
    set_meta(db, "last_ts", max([x["time"] for x in rows] + [since]))
    db.execute("DELETE FROM q WHERE ts < ?", (now - QUERY_KEEP,))
    db.commit()
    return fresh


def entropy(s):
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def registrable(dom):
    parts = dom.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "ac", "gov") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else dom


def dga_score(dom):
    """0..N: how much a never-before-seen domain looks machine-generated. Pure
    heuristics on the registrable label — long, high-entropy, digit-heavy, no vowels,
    risky TLD. >= 4 is worth a human glance; tuned to be quiet, not thorough."""
    reg = registrable(dom)
    label = reg.split(".")[0]
    tld = reg.rsplit(".", 1)[-1]
    if len(label) < 8:
        return 0
    s = 0
    if len(label) >= 14:
        s += 1
    if entropy(label) >= 3.5:
        s += 2
    digits = sum(ch.isdigit() for ch in label) / len(label)
    if digits >= 0.3:
        s += 1
    vowels = sum(ch in "aeiou" for ch in label) / len(label)
    if vowels < 0.2:
        s += 1
    if tld in RISKY_TLDS:
        s += 1
    return s


def analyse_dns(db, now):
    rows = db.execute("SELECT ts, client, domain, status, reply FROM q WHERE ts > ?",
                      (now - DAY,)).fetchall()
    total = len(rows)
    by_client = defaultdict(list)
    for r in rows:
        by_client[r[1]].append(r)

    # DoH / DoT bypass
    doh = defaultdict(Counter)
    for ts, cl, dom, st, rp in rows:
        if (cl, dom) in DOH_IGNORE:
            continue
        if dom in DOH_DOMAINS or any(dom.endswith("." + d) for d in DOH_DOMAINS):
            doh[cl][dom] += 1
    doh_leads = [{"client": clean(c), "domains": [{"domain": clean(d), "count": n} for d, n in ds.most_common(4)],
                  "count": sum(ds.values())}
                 for c, ds in sorted(doh.items(), key=lambda kv: -sum(kv[1].values()))]

    # NXDOMAIN storms: DGA malware and broken software both spray non-existent names.
    nx_leads = []
    for cl, rs in by_client.items():
        nx = [r for r in rs if r[4] == "NXDOMAIN"]
        uniq = len({r[2] for r in nx})
        if len(nx) >= 150 and uniq >= 40 and len(nx) / max(len(rs), 1) >= 0.15:
            nx_leads.append({"client": clean(cl), "nxdomain": len(nx), "unique": uniq,
                             "pct": round(100 * len(nx) / len(rs), 1),
                             "sample": [clean(d) for d, _ in Counter(r[2] for r in nx).most_common(3)]})
    nx_leads.sort(key=lambda x: -x["nxdomain"])

    # New, machine-looking domains (only once the first-seen table has had a day to fill)
    warm = now - (meta(db, "first_run_ts", now)) >= WARMUP
    new_leads = []
    if warm:
        for dom, first_ts, first_client in db.execute(
                "SELECT domain, first_ts, first_client FROM seen WHERE first_ts > ?", (now - DAY,)):
            sc = dga_score(dom)
            if sc >= 4:
                new_leads.append({"domain": clean(dom), "client": clean(first_client),
                                  "first": int(first_ts), "score": sc})
        new_leads.sort(key=lambda x: (-x["score"], -x["first"]))
    new_24h = db.execute("SELECT COUNT(*) FROM seen WHERE first_ts > ?", (now - DAY,)).fetchone()[0]

    # Beaconing: one client, one name, >= 12 lookups in 24 h at near-constant spacing.
    # Real software does this too (NTP, telemetry, keepalives), so it's ranked and
    # capped, never alarmed on. Cache hits are excluded — they'd be the client's
    # resolver re-asking, not the app's cadence.
    beacon_leads = []
    per = defaultdict(list)
    for ts, cl, dom, st, rp in rows:
        per[(cl, dom)].append(ts)
    for (cl, dom), ts in per.items():
        if len(ts) < 12 or dom.endswith(".arpa"):    # PTR sweeps by the router/TV are noise
            continue
        ts.sort()
        gaps = [b - a for a, b in zip(ts, ts[1:]) if b - a > 1]
        if len(gaps) < 10:
            continue
        mean = statistics.fmean(gaps)
        if mean < 20:
            continue
        cv = statistics.pstdev(gaps) / mean
        if cv <= 0.12:
            beacon_leads.append({"client": clean(cl), "domain": clean(dom), "count": len(ts),
                                 "every_s": int(mean), "regularity": round(1 - cv, 2)})
    beacon_leads.sort(key=lambda x: (-x["count"]))

    return {
        "queries_24h": total,
        "clients_24h": len(by_client),
        "new_domains_24h": new_24h,
        "warm": warm,
        "warm_in_h": 0 if warm else round((WARMUP - (now - meta(db, "first_run_ts", now))) / 3600, 1),
        "doh": doh_leads[:10],
        "nxdomain": nx_leads[:8],
        "new_domains": new_leads[:12],
        "beacons": beacon_leads[:10],
    }


# ── verdict ──────────────────────────────────────────────────────────────────

def names_by_ip():
    try:
        d = json.loads(PIHOLE_JSON.read_text())
        return {c["ip"]: c["name"] for c in d.get("clients_detail", []) if c.get("name")}
    except (OSError, ValueError):
        return {}


def build_alerts(ips, dns, names):
    """Structured alerts in the shape the index alert tray expects. `ts` is the ack
    signature: it changes when the situation does, so an ack re-arms on new activity."""
    alerts = []
    for h in ips["outbound_hosts_7d"]:
        recent = h["last"] > time.time() - DAY
        if not recent:
            continue
        who = names.get(h["src"])
        alerts.append({
            "id": f"ips-out-{h['src']}", "ts": h["last"], "level": "warn",
            "header": f"{who or h['src']} flagged by IPS",
            "text": f"{h['count']} outbound threat block(s) in 7 d, latest to "
                    f"{h['dsts'][0]['dst']} ({h['worst'].lower().replace('_', ' ')}). "
                    f"Check the rule in UniFi > Threat Management.",
        })
    for d in dns["doh"]:
        alerts.append({"id": f"doh-{d['client']}", "ts": d["count"] // 10, "level": "warn",
                       "header": f"{d['client']} asking for DoH servers",
                       "text": f"{d['count']} lookups of {', '.join(x['domain'] for x in d['domains'][:2])} "
                               f"in 24 h — may be bypassing Pi-hole."})
    for n in dns["nxdomain"]:
        alerts.append({"id": f"nx-{n['client']}", "ts": n["nxdomain"] // 50, "level": "warn",
                       "header": f"{n['client']} NXDOMAIN storm",
                       "text": f"{n['nxdomain']} failed lookups ({n['unique']} distinct names, {n['pct']}%) in 24 h."})
    for x in dns["new_domains"][:3]:
        alerts.append({"id": f"newdom-{x['domain']}", "ts": x["first"], "level": "warn",
                       "header": f"new odd-looking domain from {x['client']}",
                       "text": f"{x['domain']} (first seen, DGA-style score {x['score']})."})
    return alerts


def main():
    now = time.time()
    out = {"ts": int(now)}
    names = names_by_ip()
    try:
        ips = summarise_ips(fetch_ips(now), now)
        out["ips"] = ips
    except Exception as e:
        ips = {"outbound_hosts_7d": [], "inbound_24h": 0, "inbound_7d": 0, "outbound_24h": 0}
        out["ips"] = None
        out["ips_error"] = clean(e, 160)
    try:
        db = open_db()
        ingest_fw(db, now)
        out["fw"] = summarise_fw(db, now)
        db.close()
    except Exception as e:
        out["fw"] = None
        out["fw_error"] = clean(e, 160)
    try:
        db = open_db()
        fresh = ingest_dns(db, now)
        dns = analyse_dns(db, now)
        db.close()
        out["dns"] = dns
        out["dns_ingested"] = fresh
    except Exception as e:
        dns = {"doh": [], "nxdomain": [], "new_domains": [], "beacons": []}
        out["dns"] = None
        out["dns_error"] = clean(e, 160)

    for h in ips.get("outbound_hosts_7d", []):
        h["name"] = names.get(h["src"], "")
    for e in ips.get("recent", []):
        e["name"] = names.get(e["src"], "")
    out["alerts"] = build_alerts(ips, dns, names)
    OUT.write_text(json.dumps(out, indent=1))
    print(f"Saved {OUT} — ips out24h={ips.get('outbound_24h')} in24h={ips.get('inbound_24h')}, "
          f"doh={len(dns['doh'])} nx={len(dns['nxdomain'])} newdom={len(dns['new_domains'])} "
          f"beacon={len(dns['beacons'])}, alerts={len(out['alerts'])}"
          + (f" [ips_error {out['ips_error']}]" if out.get("ips_error") else "")
          + (f" fw24h={out['fw']['hits_24h']}" if out.get("fw") else "")
          + (f" [fw_error {out['fw_error']}]" if out.get("fw_error") else "")
          + (f" [dns_error {out['dns_error']}]" if out.get("dns_error") else ""))


if __name__ == "__main__":
    main()
