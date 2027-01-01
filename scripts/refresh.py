#!/usr/bin/env python3
"""Refresh JP home subscriptions in GitHub Actions (no Muse push approval).

Modes:
  home  regenerate jp.yaml from the VPN Gate list
  ai    derive jp-ai.yaml from current jp.yaml
  both  regenerate jp.yaml, then derive jp-ai.yaml from the fresh pool

Stability model (2026-12-26 redesign):
  Volunteer home nodes flip in/out and swing wildly in latency, so a single
  "alive right now" probe cannot identify a node that stays usable. Every
  run therefore records each candidate in history.json (committed by the
  workflow) and ranks by a 7-day rolling score: historical availability,
  current probe success, connect-time jitter, continuous uptime, session
  load and advertised speed. Node names carry a stable identity hash
  (IP+port+hostname) instead of a per-refresh sequence number, so a good
  node keeps its name across refreshes and a manual pin in Clash survives
  subscription updates while the node remains in the pool.

  Tiers in jp.yaml:
    日本精选  top <=8 eligible nodes, fallback in score order (default exit)
    日本观察  next alive nodes, manual/select only
    日本手动  every alive home node (<=20), manual choice preserved
    日本自动  url-test over 精选+观察, calm tolerance/interval
    日本备胎  public-vpn spares, last resort only
  Health checks are lazy and slow on purpose: probing all 15-20 fragile
  OpenVPN-over-TCP nodes every 60-180s through the front proxy both burns
  front traffic and destabilises the nodes being measured.

  AI edition takes the 精选 tier (<=6, topped up from 观察 to >=5) with
  incumbent hysteresis: if the previous AI edition's first node is still
  ranked top-3 it stays first, so the pinned exit does not churn on small
  score movements. No spare, fail-closed to REJECT.

Failure policy: any failure exits non-zero BEFORE replacing the subscription
files, so the workflow commits nothing and the last good config stays live.
Generated files are validated with Mihomo (when --mihomo is given) before
they replace the old ones; history.json is only replaced after validation.

Config invariants (do not change casually):
  SpeedCat main front 127.0.0.1:7890, v2rayN backup front 127.0.0.1:10808,
  总出口 all-dead -> REJECT (never degrade to a non-JP exit),
  AI edition manual pin first, no spare.
"""
import argparse
import copy
import csv
import hashlib
import io
import json
import math
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request

# Domestic traffic goes direct; everything else exits via 节点选择.
# A hand-written domain whitelist is NOT enough: domestic apps load most
# content from CDN/API domains (amemv.com, yangkeduo.com, alicdn...) that
# a short list misses, and those fell through to MATCH,proxy (2026-12-28).
CN_DIRECT_RULES = [
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "GEOSITE,private,DIRECT",
    "GEOIP,private,DIRECT,no-resolve",
    "DOMAIN-SUFFIX,cn,DIRECT",
    "GEOSITE,cn,DIRECT",
    "GEOIP,CN,DIRECT,no-resolve",
    "MATCH,节点选择",
]
from concurrent.futures import ThreadPoolExecutor

# User-confirmed clean favorites by stable identity suffix. Kept in 日本收藏
# whenever alive, regardless of score rank; history never pruned.
BLOCKLIST = {"74bb91", "13d331", "0b94b2"}  # user-confirmed high risk 34-40%, 2026-12-27
FAVORITES = {"28c56d":(6,1),"0ef65c":(3,1),"f0410d":(4,1),"32d18e":(3,1),"35fda1":(4,1),"5cfb01":(5,10),"ad5b5f":(5,10),"ea2744":(7,1),"66d8ad":(9,10),"ff8e1b":(1,1),"f809e1":(9,1),"edbec4":(2,1),"747d3d":(8,1),"bca8d0":(6,1)}  # id:(risk%,shared_min)

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MIRROR = "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv"
BUILD_CLASH = os.path.join(ROOT, "scripts", "vendor", "build_clash.py")
HISTORY_PATH = os.path.join(ROOT, "history.json")
HISTORY_KEEP_DAYS = 14
SCORE_WINDOW_DAYS = 7

AI_HEADER = ("# 日本家宽 AI 专用低频版（每天更新一次；精选家宽，手动固定优先，无备胎，断线不降级）\n"
             "# 用法：节点选择=AI固定，选一个活节点整段会话别换；节点名带固定身份码，"
             "订阅更新后只要节点还在，你选的那个不会被改名。重要账号/支付不要走志愿者线。\n")


def node_id(ip, port, host):
    return hashlib.sha1(f"{ip}:{port}:{host}".encode()).hexdigest()[:6]


def clamp01(x):
    return max(0.0, min(1.0, x))


def load_history():
    try:
        with open(HISTORY_PATH, encoding="utf-8") as f:
            h = json.load(f)
        if isinstance(h.get("nodes"), dict):
            return h
    except Exception:
        pass
    return {"version": 1, "nodes": {}}


def probe(p):
    """3 TCP connects; return (successes, median_ms, max_ms)."""
    times = []
    for _ in range(3):
        t0 = time.monotonic()
        try:
            with socket.create_connection((p["server"], int(p["port"])), timeout=4):
                times.append((time.monotonic() - t0) * 1000)
        except Exception:
            pass
    if not times:
        return 0, None, None
    return len(times), statistics.median(times), max(times)


def score_row(row, hist_entry, now):
    """0-100 rolling stability score. Cold-start nodes get a neutral
    availability prior, so uptime/sessions/probe decide until history
    accumulates; they cannot outrank a proven node on one lucky probe."""
    checks = []
    if hist_entry:
        cutoff = now - SCORE_WINDOW_DAYS * 86400
        checks = [c for c in hist_entry.get("checks", []) if c[0] >= cutoff]
    n = len(checks)
    ok_checks = sum(1 for c in checks if c[1])
    availability = (ok_checks + 2) / (n + 4)          # Bayesian prior 0.5
    resets = 0
    prev_up = None
    for c in checks:
        if prev_up is not None and c[4] < prev_up - 0.05:
            resets += 1
        prev_up = c[4]

    probe_now = row["probe_ok"] / 3
    if row["median_ms"] is None:
        latency = 0.0
    else:
        lat = clamp01(1 - (row["median_ms"] - 80) / 600)
        jitter = clamp01(1 - (row["max_ms"] - row["median_ms"]) / 800)
        latency = 0.6 * lat + 0.4 * jitter
    uptime = clamp01(math.log1p(row["uptime_days"]) / math.log1p(14))
    load = 1 / (1 + row["sessions"] / 40)
    speed = clamp01(math.log1p(row["speed_mbps"]) / math.log1p(300))

    score = (35 * availability + 15 * probe_now + 15 * latency
             + 15 * uptime + 12 * load + 8 * speed - 4 * resets)
    return round(max(0.0, score), 1), {"checks_7d": n, "availability": round(availability, 2),
                                       "resets": resets}


def build_home_config(workdir):
    """Fetch VPN Gate list, probe JP TCP nodes, rank by stability.
    Returns (config, header, history_dict)."""
    req = urllib.request.Request(MIRROR, headers={"User-Agent": "Mozilla/5.0"})
    data = urllib.request.urlopen(req, timeout=60).read()
    if len(data) < 100_000:
        raise SystemExit("CSV too small, aborting, old config kept")
    csv_path = os.path.join(workdir, "vpngate-latest.csv")
    with open(csv_path, "wb") as f:
        f.write(data)

    raw_path = os.path.join(workdir, "vpngate-jp-latest-all.yaml")
    subprocess.run(
        [sys.executable, BUILD_CLASH,
         "--country", "JP", "--tcp-only", "--top-n", "80",
         "--csv", csv_path, "--out", raw_path, "--no-ur"],
        check=True, stdout=subprocess.DEVNULL)

    with open(raw_path, encoding="utf-8") as f:
        proxies = yaml.safe_load(f)["proxies"]
    meta = {}
    lines = [l for l in data.decode("utf-8", "replace").splitlines()
             if l and not l.startswith("*")]
    lines = [l[1:] if l.startswith("#") else l for l in lines]
    for r in csv.DictReader(io.StringIO("\n".join(lines))):
        if r.get("CountryShort") != "JP":
            continue
        # build_clash keeps the highest-Score row per IP; mirror that.
        old = meta.get(r["IP"])
        if old is None or int(r.get("Score") or 0) > int(old.get("Score") or 0):
            meta[r["IP"]] = r

    with ThreadPoolExecutor(max_workers=32) as ex:
        probes = list(ex.map(probe, proxies))

    now = int(time.time())
    history = load_history()
    nodes_hist = history["nodes"]

    rows = []
    for p, (ok_n, med, mx) in zip(proxies, probes):
        m = meta.get(p["server"], {})
        host = m.get("HostName", "")
        nid = node_id(p["server"], p["port"], host)
        row = {
            "p": p, "id": nid, "host": host,
            "public": "pubvpn" in p["name"] or host.startswith("public-vpn"),
            "probe_ok": ok_n, "median_ms": med, "max_ms": mx,
            "sessions": int(m.get("NumVpnSessions") or 0),
            "uptime_days": round(int(m.get("Uptime") or 0) / 86400000, 2),
            "speed_mbps": int(m.get("Speed") or 0) / 1e6,
        }
        row["score"], row["detail"] = score_row(row, nodes_hist.get(nid), now)
        rows.append(row)

        entry = nodes_hist.setdefault(nid, {"host": host, "ip": p["server"],
                                            "port": int(p["port"]),
                                            "first": now, "checks": []})
        entry["last"] = now
        entry["checks"].append([now, 1 if ok_n >= 2 else 0,
                                round(med) if med else 0,
                                row["sessions"], row["uptime_days"]])

    # Prune history: drop old checks and long-unseen nodes.
    cutoff = now - HISTORY_KEEP_DAYS * 86400
    for nid in list(nodes_hist):
        e = nodes_hist[nid]
        e["checks"] = [c for c in e["checks"] if c[0] >= cutoff][-120:]
        if e.get("last", 0) < cutoff and nid not in FAVORITES:
            del nodes_hist[nid]

    alive_home = sorted([r for r in rows if not r["public"] and r["probe_ok"] >= 2 and r["id"] not in BLOCKLIST],
                        key=lambda r: -r["score"])
    spare = sorted([r for r in rows if r["public"] and r["probe_ok"] >= 2],
                   key=lambda r: -r["score"])[:4]
    if len(alive_home) < 5:
        raise SystemExit(f"only {len(alive_home)} alive home nodes, aborting, old config kept")

    def eligible(r):
        proven = r["detail"]["checks_7d"] >= 8 and r["detail"]["availability"] >= 0.8
        return (r["score"] >= 55 and r["sessions"] <= 60
                and (r["uptime_days"] >= 1.5 or proven))

    elite = [r for r in alive_home if eligible(r)][:8]
    if len(elite) < 3:  # cold start / bad day: best available, still ranked
        elite = alive_home[:3]
    elite_ids = {r["id"] for r in elite}
    watch = [r for r in alive_home if r["id"] not in elite_ids][:12]
    fav = [r for r in alive_home if r["id"] in FAVORITES]
    manual = fav + [r for r in alive_home[:20] if r["id"] not in FAVORITES]
    # Elite/watch are picked from the whole alive pool and can rank past the
    # manual top-20 cut when ineligible nodes crowd the top; pull any such
    # tier members into manual so group/name lookups cannot KeyError.
    _manual_ids = {r["id"] for r in manual}
    manual += [r for r in elite + watch if r["id"] not in _manual_ids]

    out = [{"name": "SpeedCat主前置", "type": "socks5", "server": "127.0.0.1",
            "port": 7890, "udp": False},
           {"name": "v2rayN备前置", "type": "socks5", "server": "127.0.0.1",
            "port": 10808, "udp": False}]
    name_of = {}
    for r in manual:
        p = dict(r["p"])
        p["name"] = f"日本收藏{FAVORITES[r['id']][0]}%-{FAVORITES[r['id']][1]}-{r['id']}" if r["id"] in FAVORITES else f"日本家宽-{r['id']}"
        p["dialer-proxy"] = "前置组"
        out.append(p)
        name_of[r["id"]] = p["name"]
    sn = []
    for r in spare:
        p = dict(r["p"])
        p["name"] = f"日本备胎-{r['id']}"
        p["dialer-proxy"] = "前置组"
        out.append(p)
        sn.append(p["name"])

    en = [name_of[r["id"]] for r in elite]
    wn = [name_of[r["id"]] for r in watch]
    mn = [name_of[r["id"]] for r in manual]
    fn = [name_of[r["id"]] for r in fav]

    def health(interval, timeout=10000, max_failed=None, lazy=True):
        # OpenVPN-over-TCP double-hop probes are slow to handshake; short
        # timeouts mark live home nodes dead. Lazy + long intervals keep
        # probe churn (and front-proxy traffic) off fragile volunteer nodes.
        h = {"url": "https://1.1.1.1/cdn-cgi/trace", "expected-status": 200,
             "interval": interval, "timeout": timeout, "lazy": lazy}
        if max_failed is not None:
            h["max-failed-times"] = max_failed
        return h

    config = {
        "mixed-port": 7897, "allow-lan": False, "mode": "rule",
        "log-level": "info", "ipv6": False,
        # CN domains: domestic DNS + real IPs (fake-ip-filter) so domestic
        # apps hit nearby CDN nodes directly. Foreign domains: fake-ip,
        # resolved through the selected exit for region consistency.
        "dns": {"enable": True, "ipv6": False, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "fake-ip-filter": ["*.lan", "+.local",
                                   "geosite:private", "geosite:cn"],
                "default-nameserver": ["223.5.5.5", "119.29.29.29"],
                "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"],
                "direct-nameserver": ["223.5.5.5", "119.29.29.29"],
                "nameserver-policy": {
                    "geosite:cn,private": ["223.5.5.5", "119.29.29.29"]},
                "nameserver": ["https://8.8.8.8/dns-query#节点选择",
                               "https://1.1.1.1/dns-query#节点选择"]},
        "proxies": out,
        "proxy-groups": [
            {"name": "前置组", "type": "fallback",
             **health(120, timeout=3000, max_failed=2, lazy=False),
             "proxies": ["SpeedCat主前置", "v2rayN备前置"]},
            {"name": "日本收藏", "type": "select",
             **health(600), "proxies": fn or en},
            {"name": "日本精选", "type": "fallback",
             **health(300, max_failed=3), "proxies": en},
            {"name": "日本观察", "type": "select",
             **health(600), "proxies": wn or en},
            {"name": "日本自动", "type": "url-test",
             **health(300), "tolerance": 100, "proxies": en + wn},
            {"name": "日本手动", "type": "select",
             **health(600), "proxies": mn},
            {"name": "日本备胎", "type": "fallback",
             **health(600), "proxies": sn},
            {"name": "总出口", "type": "fallback",
             **health(300, max_failed=3, lazy=False),
             "proxies": ["日本精选", "日本观察", "日本备胎", "REJECT"]},
            {"name": "节点选择", "type": "select",
             "proxies": ["总出口", "日本收藏", "日本精选", "日本自动", "日本手动",
                         "日本观察", "日本备胎"] + mn + sn},
            {"name": "GLOBAL", "type": "select",
             "proxies": ["节点选择", "总出口", "日本收藏"] + mn},
        ],
        "rules": CN_DIRECT_RULES,
    }

    stamp = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now))
    elite_desc = "；".join(
        f"{name_of[r['id']]} 分{r['score']} 在线{r['uptime_days']}天 会话{r['sessions']}"
        for r in elite)
    header = (f"# 日本家宽订阅（自动刷新 {stamp}；精选{len(elite)} + 观察{len(watch)}"
              f" + 备胎{len(sn)}，按7天稳定性评分排序）\n"
              f"# 精选：{elite_desc}\n"
              "# SpeedCat 主前置 + v2rayN 备前置（v2rayN 路由须全局、系统代理清除）；"
              "重要账号/密码/支付不要走这条线。\n")
    print(f"home pool: alive={len(alive_home)} elite={len(elite)} "
          f"watch={len(watch)} spare={len(sn)}")
    for r in elite:
        print(f"  elite {name_of[r['id']]} score={r['score']} "
              f"uptime={r['uptime_days']}d sessions={r['sessions']} "
              f"checks7d={r['detail']['checks_7d']} avail={r['detail']['availability']}")
    return config, header, history


def build_ai_config(src):
    """Derive the low-frequency AI edition from a home config dict."""
    proxies = src["proxies"]
    fronts = [copy.deepcopy(p) for p in proxies
              if p["name"] in ("SpeedCat主前置", "v2rayN备前置")]
    by_name = {p["name"]: p for p in proxies}
    groups = {g["name"]: g.get("proxies", []) for g in src.get("proxy-groups", [])}

    ranked = [n for n in groups.get("日本精选", []) if n in by_name]
    if not ranked:  # legacy jp.yaml without tiers
        ranked = [p["name"] for p in proxies if p["name"].startswith(("日本家宽-", "日本收藏-"))]
    fill = [n for n in groups.get("日本观察", []) + groups.get("日本手动", [])
            if n in by_name and n not in ranked]
    names = ranked[:6]
    for n in fill:
        if len(names) >= 5:
            break
        names.append(n)
    if len(names) < 3:
        raise SystemExit(f"only {len(names)} home nodes for AI edition, aborting")

    # Incumbent hysteresis: keep the previous edition's first node first
    # while it is still ranked top-3, so the pinned exit does not churn.
    try:
        with open(os.path.join(ROOT, "jp-ai.yaml"), encoding="utf-8") as f:
            prev = yaml.safe_load(f)
        prev_groups = {g["name"]: g.get("proxies", [])
                       for g in prev.get("proxy-groups", [])}
        incumbent = next((n for n in prev_groups.get("AI固定", [])
                          if n != "REJECT"), None)
        if incumbent in names and names.index(incumbent) <= 2 and incumbent != names[0]:
            names.remove(incumbent)
            names.insert(0, incumbent)
            print(f"ai incumbent kept first: {incumbent}")
    except Exception:
        pass

    home = [copy.deepcopy(by_name[n]) for n in names]
    health = {"url": "https://1.1.1.1/cdn-cgi/trace", "interval": 600,
              "timeout": 10000, "expected-status": 200, "lazy": True}
    stable_health = {"url": "https://1.1.1.1/cdn-cgi/trace", "interval": 300,
                     "timeout": 10000, "max-failed-times": 3,
                     "expected-status": 200, "lazy": False}
    # Front group probes faster: switching SpeedCat<->v2rayN keeps the same
    # pinned home node/exit IP, so there is no reason to wait to notice a
    # dead front during an AI session.
    front_health = {"url": "https://1.1.1.1/cdn-cgi/trace", "interval": 120,
                    "timeout": 3000, "max-failed-times": 2,
                    "expected-status": 200, "lazy": False}
    cfg = {
        "mixed-port": 7897, "allow-lan": False, "mode": "rule", "ipv6": False,
        "log-level": "info",
        "dns": copy.deepcopy(src["dns"]),
        "proxies": fronts + home,
        "proxy-groups": [
            {"name": "前置组", "type": "fallback",
             "proxies": ["SpeedCat主前置", "v2rayN备前置"], **front_health},
            {"name": "AI固定", "type": "select", "proxies": names + ["REJECT"], **health},
            {"name": "AI稳定", "type": "fallback", "proxies": names + ["REJECT"],
             **stable_health},
            {"name": "节点选择", "type": "select",
             "proxies": ["AI固定", "AI稳定"] + names},
        ],
        "rules": CN_DIRECT_RULES,
    }
    print(f"ai edition: home={len(home)} first={names[0]}")
    return cfg


def write_validated(outputs, mihomo, extra_text=None):
    """outputs: list of (filename, header, config). Validate all temp files
    with Mihomo first; only then replace the live files (and extra_text
    files such as history.json), so a validation failure leaves every old
    subscription untouched."""
    staged = []
    for filename, header, config in outputs:
        tmp = os.path.join(ROOT, filename + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(header)
            yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False, width=120)
        staged.append((tmp, os.path.join(ROOT, filename)))
    extra_staged = []
    for filename, text in (extra_text or []):
        tmp = os.path.join(ROOT, filename + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        extra_staged.append((tmp, os.path.join(ROOT, filename)))
    try:
        if mihomo:
            if not os.path.exists(mihomo):
                raise SystemExit(f"mihomo binary not found: {mihomo}")
            for tmp, _ in staged:
                subprocess.run([mihomo, "-t", "-d", ROOT, "-f", tmp],
                               check=True, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
                print(f"mihomo validation OK: {os.path.basename(tmp)}")
        for tmp, dest in staged + extra_staged:
            os.replace(tmp, dest)
            print(f"updated {os.path.basename(dest)}")
    except BaseException:
        for tmp, _ in staged + extra_staged:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["home", "ai", "both"], default="both")
    ap.add_argument("--mihomo", default=None,
                    help="path to mihomo binary; generated configs must pass "
                         "`mihomo -t` before replacing the old ones")
    args = ap.parse_args()

    outputs = []
    extra_text = []
    if args.mode in ("home", "both"):
        with tempfile.TemporaryDirectory() as workdir:
            home_config, home_header, history = build_home_config(workdir)
        outputs.append(("jp.yaml", home_header, home_config))
        extra_text.append(("history.json",
                           json.dumps(history, ensure_ascii=False,
                                      separators=(",", ":")) + "\n"))
        if args.mode == "both":
            outputs.append(("jp-ai.yaml", AI_HEADER, build_ai_config(home_config)))
    else:  # ai only: derive from the committed jp.yaml (kept fresh every 3h)
        with open(os.path.join(ROOT, "jp.yaml"), encoding="utf-8") as f:
            home_config = yaml.safe_load(f)
        outputs.append(("jp-ai.yaml", AI_HEADER, build_ai_config(home_config)))

    write_validated(outputs, args.mihomo, extra_text)
    print(f"OK mode={args.mode}")


if __name__ == "__main__":
    main()
