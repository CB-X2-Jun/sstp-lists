#!/usr/bin/env python3
"""
SSTP Checker

读取 list.txt（[user:password@]host:port:CC:type）。
对每条记录：
  1. 启动 sstpc 建立 SSTP 隧道（pppd 协商出 ppp0）
  2. 等待 ppp0 拿到 IPv4 地址（不只看 link 存在）
  3. 给三个出口 IP 源加 /32 路由，避免 nodefaultroute 导致 ENETUNREACH
  4. 通过 ppp0 依次尝试三个出口 IP 源，每源一次、两轮，取第一个成功的
  5. 用 ipinfo.io lite 查询出口 IP 的国家和 ASN
  6. 清理隧道（ppp0 删除会连带清掉 /32 路由）

记录真延迟（只计成功那次 curl 的耗时；隧道启动、ppp0 就绪、失败重试均不计入）。

结果写入 public/sstps.json 与 data/history.json。
必须以 root 运行（需要操作 ppp 接口与路由）。
"""
import json
import os
import re
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from country_map import COUNTRY_MAP

BASE          = Path(__file__).resolve().parent.parent
LIST_FILE     = BASE / "list.txt"
PUBLIC_FILE   = BASE / "public" / "sstps.json"
HISTORY_FILE  = BASE / "data" / "history.json"

CONNECT_TIMEOUT = 30
CURL_TIMEOUT    = 14
PPP_IFACE       = "ppp0"
IPINFO_TOKEN    = os.environ.get("IPINFO_TOKEN", "").strip()

EXIT_IP_SOURCES = [
    {"name": "ipify",       "url": "https://api64.ipify.org", "fmt": "text"},
    {"name": "ifconfig.me", "url": "https://ifconfig.me/ip",  "fmt": "text"},
    {"name": "api.i.pn",    "url": "https://api.i.pn/json",   "fmt": "json", "key": "query"},
]

TYPE_MAP = {"d": "机房", "r": "住宅", "m": "移动"}

LINE_RE = re.compile(
    r"^(?:(?P<user>[^:@]+):(?P<pass>[^@]+)@)?"
    r"(?P<host>[^:]+):(?P<port>\d+):(?P<cc>[A-Za-z]{2}):(?P<type>[drm])$"
)


def parse_line(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    m = LINE_RE.match(line)
    if not m:
        return None
    return {
        "user": m.group("user") or "vpn",
        "pass": m.group("pass") or "vpn",
        "host": m.group("host"),
        "port": int(m.group("port")),
        "country": m.group("cc").upper(),
        "type": m.group("type").lower(),
    }


def run(cmd, timeout=None):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        class R:
            returncode = -1
            stdout = ""
            stderr = "timeout"
        return R()


def resolve(host):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def resolve_targets():
    ips = []
    for src in EXIT_IP_SOURCES:
        host = urllib.parse.urlparse(src["url"]).hostname
        if not host:
            continue
        try:
            ip = socket.gethostbyname(host)
            ips.append(ip)
            print(f"[target] {host} → {ip}")
        except Exception as e:
            print(f"[target] {host} 解析失败: {e}")
    return ips


def setup_routes(target_ips):
    for ip in target_ips:
        r = run(["ip", "route", "replace", f"{ip}/32", "dev", PPP_IFACE])
        if not r or r.returncode != 0:
            err = (r.stderr or "").strip()[:120] if r else "timeout"
            print(f"    [route] 加路由 {ip}/32 失败: {err}")


def cleanup():
    run(["pkill", "-9", "-f", "sstpc"])
    run(["pkill", "-9", "-f", "pppd"])
    time.sleep(1)
    run(["ip", "link", "delete", PPP_IFACE])
    time.sleep(0.5)


def wait_for_ppp(ifname=PPP_IFACE, timeout=CONNECT_TIMEOUT):
    """等 ppp0 拿到 IPv4 地址；只等 link 存在不够，IPCP 还没完成时 curl 会 EADDRNOTAVAIL。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = run(["ip", "-4", "addr", "show", ifname])
        if r and r.returncode == 0 and "inet " in r.stdout:
            return True
        time.sleep(0.5)
    return False


def _parse_exit_body(src, body):
    if src["fmt"] == "text":
        s = body.strip()
        if not s or "\n" in s or " " in s:
            return None
        return s
    if src["fmt"] == "json":
        try:
            data = json.loads(body)
        except Exception:
            return None
        v = data.get(src["key"])
        if isinstance(v, str) and v.strip():
            return v.strip()
        return None
    return None


def curl_exit_ip(ifname=PPP_IFACE):
    """返回 (exit_ip, curl_duration_ms)。
    curl_duration_ms 只算成功那一次的耗时，失败重试的时间不计入延迟。"""
    for round_idx in range(2):
        for src in EXIT_IP_SOURCES:
            curl_start = time.time()
            r = run([
                "curl", "-sS",
                "--interface", ifname,
                "--max-time", str(CURL_TIMEOUT),
                "--connect-timeout", str(CURL_TIMEOUT),
                src["url"],
            ], timeout=CURL_TIMEOUT + 3)

            if not r or r.returncode != 0:
                rc  = r.returncode if r else "None"
                err = (r.stderr or "").strip()[:120] if r else "timeout"
                print(f"    [exit-ip:{src['name']}] round {round_idx + 1} rc={rc} err={err}")
                continue

            ip = _parse_exit_body(src, r.stdout)
            if not ip:
                print(f"    [exit-ip:{src['name']}] invalid body: {r.stdout[:80]!r}")
                continue

            curl_duration_ms = int((time.time() - curl_start) * 1000)
            return ip, curl_duration_ms

        if round_idx == 0:
            time.sleep(1)

    return None, None


def check_one(rec, target_ips):
    cleanup()

    cmd = [
        "sstpc",
        "--cert-warn",
        "--user", rec["user"],
        "--password", rec["pass"],
        "--log-level", "1",
        f"{rec['host']}:{rec['port']}",
        "--", "noauth", "nodefaultroute", "nodetach",
    ]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as e:
        print(f"    [启动失败] {e}")
        return None

    try:
        if not wait_for_ppp(PPP_IFACE, CONNECT_TIMEOUT):
            print("    [等待 ppp0 inet 超时]")
            ppp0 = run(["ip", "-4", "addr", "show", PPP_IFACE])
            print(f"    [ppp0] {(ppp0.stdout or '').strip()[:200]}")
            return None

        setup_routes(target_ips)

        exit_ip, curl_dur = curl_exit_ip(PPP_IFACE)
        if not exit_ip:
            print("    [curl 失败]")
            ppp0 = run(["ip", "-4", "addr", "show", PPP_IFACE])
            routes = run(["ip", "route"])
            print(f"    [ppp0] {(ppp0.stdout or '').strip()[:200]}")
            print(f"    [routes] {(routes.stdout or '').strip()[:400]}")
            return None

        # 延迟 = 成功那次 curl 的耗时；等待启动、ppp0 就绪、失败重试都不计入
        latency = curl_dur
        return exit_ip, latency
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        cleanup()


_ipinfo_cache = {}


def ipinfo_lookup(ip):
    if not IPINFO_TOKEN:
        return None
    clean = ip.strip("[]")
    if clean in _ipinfo_cache:
        return _ipinfo_cache[clean]

    url = f"https://api.ipinfo.io/lite/{urllib.parse.quote(clean, safe='')}?token={IPINFO_TOKEN}"
    info = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "sstp-check/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            info = {
                "country": (data.get("country_code") or "").upper() or None,
                "asn": data.get("asn") or None,
                "as_name": data.get("as_name") or None,
            }
    except urllib.error.HTTPError as e:
        if e.code == 429:
            print("    [ipinfo] 429 超限")
        else:
            print(f"    [ipinfo] HTTP {e.code}")
    except Exception as e:
        print(f"    [ipinfo] {e}")

    _ipinfo_cache[clean] = info
    return info


def main():
    target_ips = resolve_targets()
    if not target_ips:
        print("无法解析任何目标 IP，退出")
        return

    history = {}
    if HISTORY_FILE.exists():
        try:
            for rec in json.loads(HISTORY_FILE.read_text(encoding="utf-8")):
                history[rec["id"]] = rec
        except Exception:
            pass

    results = []
    now = int(time.time())

    for raw in LIST_FILE.read_text(encoding="utf-8").splitlines():
        parsed = parse_line(raw)
        if not parsed:
            if raw.strip() and not raw.strip().startswith("#"):
                print(f"[skip] 格式错误: {raw!r}")
            continue

        pid = f"{parsed['host']}_{parsed['port']}"
        rec = history.get(pid) or {"id": pid, "success": 0, "total": 0}

        rec.update({
            "host": parsed["host"],
            "port": parsed["port"],
            "user": parsed["user"],
            "pass": parsed["pass"],
            "type": parsed["type"],
        })
        rec.setdefault("country", parsed["country"])
        rec.setdefault("country_cn", COUNTRY_MAP.get(parsed["country"], parsed["country"]))
        rec["total"] = rec.get("total", 0) + 1

        host_ip = resolve(parsed["host"])
        if host_ip:
            rec["host_ip"] = host_ip

        print(f"[*] {parsed['host']}:{parsed['port']} ({parsed['country']}/{parsed['type']}) → {host_ip} ...")
        res = check_one(parsed, target_ips)
        if not res:
            print("    ✗ 失败")
            history[pid] = rec
            continue

        exit_ip, latency = res
        old_exit_ip = rec.get("exit_ip")

        rec["exit_ip"] = exit_ip
        rec["latency"] = latency
        rec["last_check"] = now
        rec["success"] = rec.get("success", 0) + 1

        info = ipinfo_lookup(exit_ip)
        if info and info.get("country"):
            rec["country"] = info["country"]
            rec["country_cn"] = COUNTRY_MAP.get(info["country"], info["country"])
            rec["asn"] = info.get("asn")
            rec["as_name"] = info.get("as_name")
            rec["country_source"] = "ipinfo"
        else:
            rec["country"] = parsed["country"]
            rec["country_cn"] = COUNTRY_MAP.get(parsed["country"], parsed["country"])
            rec["country_source"] = "fallback"
            if old_exit_ip != exit_ip:
                rec.pop("asn", None)
                rec.pop("as_name", None)

        print(f"    ✓ {latency}ms  exit={exit_ip}  → {rec['country']} ({rec.get('country_source')})")
        results.append(rec)
        history[pid] = rec

    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    PUBLIC_FILE.parent.mkdir(parents=True, exist_ok=True)
    HISTORY_FILE.write_text(
        json.dumps(list(history.values()), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    PUBLIC_FILE.write_text(
        json.dumps(results, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(f"\n完成：可用 {len(results)} / 累计 {len(history)}")


if __name__ == "__main__":
    main()
