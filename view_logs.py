#!/usr/bin/env python3
# ============================================================
#  view_logs.py  —  Pretty-print captured events
#  Run: python view_logs.py
# ============================================================

import json
import os
import sys
from datetime import datetime

LOG_JSON = os.path.join(os.path.dirname(__file__), "logs", "events.json")

COLORS = {
    "connection":   "\033[92m",   # green
    "auth_attempt": "\033[93m",   # yellow
    "command":      "\033[96m",   # cyan
    "http_request": "\033[94m",   # blue
    "disconnect":   "\033[90m",   # grey
    "rate_limit":   "\033[91m",   # red
    "error":        "\033[91m",   # red
}
RESET = "\033[0m"
BOLD  = "\033[1m"

ICONS = {
    "connection":   "🔌",
    "auth_attempt": "🔑",
    "command":      "💻",
    "http_request": "🌐",
    "disconnect":   "🔴",
    "rate_limit":   "🚫",
    "error":        "❌",
}


def format_event(e: dict) -> str:
    etype  = e.get("event_type", "unknown")
    ts     = e.get("timestamp", "")[:19].replace("T", " ")
    proto  = e.get("protocol", "")
    sid    = e.get("session_id", "")
    ip     = e.get("ip", "")
    color  = COLORS.get(etype, "")
    icon   = ICONS.get(etype, "•")

    base = f"{color}{icon}  {ts}  [{proto:6}]  {sid:8}  {ip:15}{RESET}"

    if etype == "connection":
        return base + f"  NEW CONNECTION  port={e.get('port', '')}"

    if etype == "auth_attempt":
        return base + f"  LOGIN  user={BOLD}{e.get('username','')}{RESET}  pass={BOLD}{e.get('password','')}{RESET}"

    if etype == "command":
        cmd = (e.get("command", "") or "")[:60]
        return base + f"  CMD  {cmd!r}"

    if etype == "http_request":
        return base + f"  {e.get('method','')} {e.get('path','')}"

    if etype == "disconnect":
        return base + f"  DISCONNECTED  duration={e.get('duration_sec',0):.1f}s"

    if etype == "rate_limit":
        return base + "  RATE LIMITED"

    if etype == "error":
        return base + f"  ERROR: {e.get('error','')}"

    return base + f"  {e}"


def main():
    filter_type  = sys.argv[1] if len(sys.argv) > 1 else None
    filter_ip    = sys.argv[2] if len(sys.argv) > 2 else None

    if not os.path.exists(LOG_JSON):
        print("No events.json found yet. Start the honeypot first.")
        return

    events = []
    with open(LOG_JSON, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

    if filter_type:
        events = [e for e in events if e.get("event_type") == filter_type]
    if filter_ip:
        events = [e for e in events if e.get("ip") == filter_ip]

    print(f"\n  {BOLD}Honeypot Event Log  —  {len(events)} events{RESET}\n")

    if filter_type or filter_ip:
        ft = f"type={filter_type}" if filter_type else ""
        fi = f"ip={filter_ip}"    if filter_ip    else ""
        print(f"  Filters: {ft} {fi}\n")

    for e in events:
        print("  " + format_event(e))

    print()
    print("  ─────────────────────────────────────────────────────")
    # Summary stats
    from collections import Counter
    types = Counter(e.get("event_type") for e in events)
    ips   = Counter(e.get("ip") for e in events if e.get("ip"))
    print(f"  Event types: {dict(types)}")
    print(f"  Top IPs:     {ips.most_common(5)}")
    print()


if __name__ == "__main__":
    print("Usage: python view_logs.py [event_type] [ip]")
    print("       python view_logs.py auth_attempt")
    print("       python view_logs.py command 127.0.0.1\n")
    main()
