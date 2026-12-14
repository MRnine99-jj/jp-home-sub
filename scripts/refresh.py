#!/usr/bin/env python3
"""Refresh JP home subscriptions in GitHub Actions (no Muse push approval).

Modes:
  home  regenerate jp.yaml (20 home + 4 public-vpn spare) from VPN Gate list
  ai    derive jp-ai.yaml (8 home, manual pin, no spare) from current jp.yaml
  both  regenerate jp.yaml, then derive jp-ai.yaml from the fresh pool

Failure policy: any failure exits non-zero BEFORE replacing the subscription
files, so the workflow commits nothing and the last good config stays live.
Generated files are validated with Mihomo (when --mihomo is given) before
they replace the old ones.

Config invariants (do not change casually):
  SpeedCat main front 127.0.0.1:7890, v2rayN backup front 127.0.0.1:10808,
  日本稳定 fallback first, 日本自动 tolerance 50ms / 60s re-eval,
  总出口 all-dead -> REJECT (never degrade to a non-JP exit),
  AI edition 8 home nodes, no spare, AI固定 manual group first.
"""
import argparse
import copy
import csv
import io
import os
import socket
import subprocess
import sys
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MIRROR = "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv"
BUILD_CLASH = os.path.join(ROOT, "scripts", "vendor", "build_clash.py")

HOME_HEADER = ("# 日本家宽订阅（自动刷新；20 家宽 + 备胎，日本稳定优先）\n"
               "# SpeedCat 主前置 + v2rayN 备前置（v2rayN 路由须全局、系统代理清除）；"
               "重要账号/密码/支付不要走这条线。\n")
AI_HEADER = ("# 日本家宽 AI 专用低频版（每天更新一次；8 家宽，手动固定优先，无备胎，断线不降级）\n"
             "# 用法：节点选择=AI固定，选一个活节点整段会话别换；重要账号/支付不要走志愿者线。\n")


def build_home_config(workdir):
    """Fetch VPN Gate list, probe JP TCP nodes, return the home config dict."""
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
         "--country", "JP", "--tcp-only", "--top-n", "60",
         "--csv", csv_path, "--out", raw_path, "--no-ur"],
        check=True, stdout=subprocess.DEVNULL)

    with open(raw_path, encoding="utf-8") as f:
        proxies = yaml.safe_load(f)["proxies"]
    meta = {}
    lines = [l for l in data.decode("utf-8", "replace").splitlines()
             if l and not l.startswith("*")]
    lines = [l[1:] if l.startswith("#") else l for l in lines]
    for r in csv.DictReader(io.StringIO("\n".join(lines))):
        if r.get("CountryShort") == "JP":
            meta[r["IP"]] = r

    def alive(p):
        try:
            with socket.create_connection((p["server"], int(p["port"])), timeout=4):
                return True
        except Exception:
            return False

    with ThreadPoolExecutor(max_workers=24) as ex:
        oks = list(ex.map(alive, proxies))

    rows = []
    for p, ok in zip(proxies, oks):
        m = meta.get(p["server"], {})
        rows.append({"p": p, "ok": ok, "public": "pubvpn" in p["name"],
                     "score": int(m.get("Score") or 0),
                     "sessions": int(m.get("NumVpnSessions") or 0)})

    def rank(r):
        return (0 if r["ok"] else 1, -(r["score"] / (1 + r["sessions"] / 150)))

    home = sorted([r for r in rows if not r["public"] and r["ok"]], key=rank)[:20]
    spare = sorted([r for r in rows if r["public"] and r["ok"]], key=rank)[:4]
    if len(home) < 5:
        raise SystemExit(f"only {len(home)} alive home nodes, aborting, old config kept")

    out = [{"name": "SpeedCat主前置", "type": "socks5", "server": "127.0.0.1",
            "port": 7890, "udp": False},
           {"name": "v2rayN备前置", "type": "socks5", "server": "127.0.0.1",
            "port": 10808, "udp": False}]
    hn, sn = [], []
    for i, r in enumerate(home, 1):
        p = dict(r["p"]); p["name"] = f"日本家宽-{i:02d}"
        p["dialer-proxy"] = "前置组"; out.append(p); hn.append(p["name"])
    for i, r in enumerate(spare, 1):
        p = dict(r["p"]); p["name"] = f"日本备胎-{i:02d}"
        p["dialer-proxy"] = "前置组"; out.append(p); sn.append(p["name"])

    def health(interval, timeout=8000, max_failed=None):
        # OpenVPN-over-TCP double-hop probes are slow to handshake; the
        # Mihomo default timeout can mark live home nodes dead and drop
        # 总出口 to the public-vpn spare (seen 2026-12-13 evening).
        # Home/spare groups therefore get 8s, matching the AI edition.
        h = {"url": "https://1.1.1.1/cdn-cgi/trace", "expected-status": 200,
             "interval": interval, "timeout": timeout, "lazy": False}
        if max_failed is not None:
            h["max-failed-times"] = max_failed
        return h

    config = {
        "mixed-port": 7897, "allow-lan": False, "mode": "rule",
        "log-level": "info", "ipv6": False,
        "dns": {"enable": True, "ipv6": False, "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "nameserver": ["https://8.8.8.8/dns-query#节点选择",
                               "https://1.1.1.1/dns-query#节点选择"],
                "proxy-server-nameserver": ["223.5.5.5", "8.8.8.8"],
                "default-nameserver": ["223.5.5.5"]},
        "proxies": out,
        "proxy-groups": [
            {"name": "前置组", "type": "fallback",
             **health(60, timeout=3000, max_failed=2),
             "proxies": ["SpeedCat主前置", "v2rayN备前置"]},
            {"name": "日本稳定", "type": "fallback", **health(90), "proxies": hn},
            {"name": "日本自动", "type": "url-test", **health(60),
             "tolerance": 50, "proxies": hn},
            {"name": "日本手动", "type": "select", **health(180), "proxies": hn},
            {"name": "日本备胎", "type": "fallback", **health(90), "proxies": sn},
            {"name": "总出口", "type": "fallback", **health(90),
             "proxies": ["日本稳定", "日本备胎", "REJECT"]},
            {"name": "节点选择", "type": "select",
             "proxies": ["总出口", "日本手动", "日本稳定", "日本自动", "日本备胎"] + hn + sn},
        ],
        "rules": ["MATCH,节点选择"],
    }
    print(f"home pool: home={len(home)} spare={len(spare)}")
    return config


def build_ai_config(src):
    """Derive the low-frequency AI edition from a home config dict."""
    proxies = src["proxies"]
    fronts = [copy.deepcopy(p) for p in proxies
              if p["name"] in ("SpeedCat主前置", "v2rayN备前置")]
    home = [copy.deepcopy(p) for p in proxies
            if p["name"].startswith("日本家宽-")][:8]
    if len(home) < 3:
        raise SystemExit(f"only {len(home)} home nodes for AI edition, aborting")
    names = [p["name"] for p in home]
    health = {"url": "https://1.1.1.1/cdn-cgi/trace", "interval": 600,
              "timeout": 8000, "expected-status": 200, "lazy": False}
    # Front group probes fast: switching SpeedCat<->v2rayN keeps the same
    # pinned home node/exit IP, so there is no reason to wait 600s to notice
    # a dead front during an AI session.
    front_health = {"url": "https://1.1.1.1/cdn-cgi/trace", "interval": 60,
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
            {"name": "AI稳定", "type": "fallback", "proxies": names + ["REJECT"], **health},
            {"name": "节点选择", "type": "select",
             "proxies": ["AI固定", "AI稳定"] + names},
        ],
        "rules": ["MATCH,节点选择"],
    }
    print(f"ai edition: home={len(home)}")
    return cfg


def write_validated(outputs, mihomo):
    """outputs: list of (filename, header, config). Validate all temp files
    with Mihomo first; only then replace the live files, so a validation
    failure leaves every old subscription untouched."""
    staged = []
    for filename, header, config in outputs:
        tmp = os.path.join(ROOT, filename + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(header)
            yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False, width=120)
        staged.append((tmp, os.path.join(ROOT, filename)))
    try:
        if mihomo:
            if not os.path.exists(mihomo):
                raise SystemExit(f"mihomo binary not found: {mihomo}")
            for tmp, _ in staged:
                subprocess.run([mihomo, "-t", "-d", ROOT, "-f", tmp],
                               check=True, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
                print(f"mihomo validation OK: {os.path.basename(tmp)}")
        for tmp, dest in staged:
            os.replace(tmp, dest)
            print(f"updated {os.path.basename(dest)}")
    except BaseException:
        for tmp, _ in staged:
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
    if args.mode in ("home", "both"):
        with tempfile.TemporaryDirectory() as workdir:
            home_config = build_home_config(workdir)
        outputs.append(("jp.yaml", HOME_HEADER, home_config))
        if args.mode == "both":
            outputs.append(("jp-ai.yaml", AI_HEADER, build_ai_config(home_config)))
    else:  # ai only: derive from the committed jp.yaml (kept fresh every 3h)
        with open(os.path.join(ROOT, "jp.yaml"), encoding="utf-8") as f:
            home_config = yaml.safe_load(f)
        outputs.append(("jp-ai.yaml", AI_HEADER, build_ai_config(home_config)))

    write_validated(outputs, args.mihomo)
    print(f"OK mode={args.mode}")


if __name__ == "__main__":
    main()
