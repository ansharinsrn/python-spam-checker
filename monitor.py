#!/usr/bin/env python3
"""Periodic spam blacklist monitor — reports to Telegram."""

import configparser
import concurrent.futures
import sys
import urllib.request
import urllib.parse
import json
from datetime import datetime, timezone
from pathlib import Path

from check_spam import check_ip, parse_target, DNSBL_LIST


def load_config(path="config.ini") -> configparser.ConfigParser:
    cfg = configparser.ConfigParser()
    cfg.read(path)
    return cfg


def load_ips(path: str) -> list[str]:
    ips = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        ips.extend(parse_target(line))
    return ips


def run_checks(ips: list[str], workers: int) -> list:
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(check_ip, ip, DNSBL_LIST): ip for ip in ips}
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda r: r.ip)
    return results


def build_message(results: list, report_mode: str) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    listed = [r for r in results if not r.clean]
    total = len(results)

    lines = [
        f"🔍 *Spam Blacklist Report*",
        f"🕐 {now}",
        f"📊 Checked: {total} IP(s) | Listed: {len(listed)}",
        "",
    ]

    if listed:
        lines.append("🚨 *BLACKLISTED IPs:*")
        for r in listed:
            lines.append(f"`{r.ip}` — {', '.join(r.listed)}")
    else:
        lines.append("✅ All IPs clean.")

    if report_mode == "all" and not listed:
        lines.append("")
        lines.append("✅ *Clean IPs:*")
        for r in results:
            if r.clean:
                lines.append(f"`{r.ip}`")

    return "\n".join(lines)


def send_telegram(token: str, chat_id: str, text: str) -> bool:
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps({
        "chat_id": chat_id,
        "text": text,
        "parse_mode": "Markdown",
    }).encode()
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status == 200
    except Exception as e:
        print(f"[ERROR] Telegram send failed: {e}", file=sys.stderr)
        return False


def run_once(cfg: configparser.ConfigParser):
    ip_file = cfg.get("monitor", "ip_list_file", fallback="ip_list.txt")
    workers = cfg.getint("monitor", "workers", fallback=10)
    report_mode = cfg.get("monitor", "report_mode", fallback="listed_only")
    token = cfg.get("telegram", "bot_token")
    chat_id = cfg.get("telegram", "chat_id")

    print(f"[{datetime.now().strftime('%H:%M:%S')}] Loading IPs from {ip_file}...")
    ips = load_ips(ip_file)
    if not ips:
        print("[WARN] No IPs loaded. Check ip_list.txt.", file=sys.stderr)
        return

    print(f"[{datetime.now().strftime('%H:%M:%S')}] Checking {len(ips)} IP(s)...")
    results = run_checks(ips, workers)

    listed = [r for r in results if not r.clean]
    print(f"[{datetime.now().strftime('%H:%M:%S')}] Done. {len(listed)}/{len(ips)} listed.")

    # Skip sending if nothing to report and mode is listed_only
    if report_mode == "listed_only" and not listed:
        print("[INFO] No listed IPs — skipping Telegram report.")
        return

    msg = build_message(results, report_mode)
    ok = send_telegram(token, chat_id, msg)
    if ok:
        print("[INFO] Report sent to Telegram.")
    else:
        print("[ERROR] Failed to send Telegram report.", file=sys.stderr)


def main():
    cfg = load_config()
    try:
        run_once(cfg)
    except Exception as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
