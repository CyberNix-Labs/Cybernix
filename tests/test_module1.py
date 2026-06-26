#!/usr/bin/env python3
# ============================================================
#  tests/test_module1.py  —  Automated Tests
#  Run: python tests/test_module1.py
# ============================================================

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import socket
import threading
import time
import json

# ── Helpers ──────────────────────────────────────────────────

PASS = "\033[92m✓ PASS\033[0m"
FAIL = "\033[91m✗ FAIL\033[0m"
HEAD = "\033[1m\033[94m"
RESET = "\033[0m"

results = []

def test(name, condition, detail=""):
    status = PASS if condition else FAIL
    results.append(condition)
    print(f"  {status}  {name}" + (f"  ({detail})" if detail else ""))


# ── 1. Config ─────────────────────────────────────────────────
print(f"\n{HEAD}[1] Config / Settings{RESET}")
from config import settings
test("SSH_PORT is int",       isinstance(settings.SSH_PORT, int))
test("TELNET_PORT is int",    isinstance(settings.TELNET_PORT, int))
test("HTTP_PORT is int",      isinstance(settings.HTTP_PORT, int))
test("MAX_CONNECTIONS > 0",   settings.MAX_CONNECTIONS > 0)
test("SSH banner not empty",  bool(settings.SSH_BANNER))


# ── 2. Session Manager ────────────────────────────────────────
print(f"\n{HEAD}[2] Session Manager{RESET}")
from sessions.session_manager import SessionManager
sm = SessionManager()

s1 = sm.create("SSH", "10.0.0.1", 54321)
test("Session created",          s1 is not None)
test("Session has ID",           bool(s1.id))
test("Session IP correct",       s1.ip == "10.0.0.1")
test("Session protocol correct", s1.protocol == "SSH")

s1.record_auth("admin", "password123")
test("Auth recorded",            s1.username == "admin")
test("Password recorded",        s1.password == "password123")

s1.record_command("ls", "Desktop Documents")
test("Command recorded",         len(s1.commands) == 1)
test("Command content correct",  s1.commands[0]["command"] == "ls")

test("Active count = 1",         sm.active_count() == 1)

sm.close(s1.id)
test("Session removed after close", sm.active_count() == 0)

# Rate limiting
for i in range(settings.MAX_CONNECTIONS_PER_IP):
    sm.create("SSH", "5.5.5.5", 1000 + i)
test("Rate limit triggered",    sm.is_rate_limited("5.5.5.5"))
test("Clean IP not limited",    not sm.is_rate_limited("9.9.9.9"))


# ── 3. Fake OS Responses ─────────────────────────────────────
print(f"\n{HEAD}[3] Fake OS Responses{RESET}")
from listener.fake_os import get_response
from sessions.session_manager import Session

sess = Session("SSH", "127.0.0.1", 9999)

test("whoami → user",         get_response("whoami", sess) == "user")
test("pwd → /home/user",      get_response("pwd", sess) == "/home/user")
test("uname returns string",  len(get_response("uname -a", sess)) > 10)
test("ls returns output",     len(get_response("ls", sess)) > 0)
test("unknown cmd → not found", "command not found" in get_response("fakecommand123", sess))
test("exit → __EXIT__",       get_response("exit", sess) == "__EXIT__")
test("sudo denied",           "Authentication failure" in get_response("sudo su", sess) or
                               "incorrect password" in get_response("sudo su", sess))
test("/etc/passwd returned",  "root:" in get_response("cat /etc/passwd", sess))
test("/etc/shadow denied",    "Permission denied" in get_response("cat /etc/shadow", sess))
test("find suid returns paths", "/usr/bin" in get_response("find / -perm -4000 2>/dev/null", sess))

# cd navigation
get_response("cd /tmp", sess)
test("cd changes current_dir", sess.current_dir == "/tmp")


# ── 4. Event Logger ───────────────────────────────────────────
print(f"\n{HEAD}[4] Event Logger{RESET}")
import tempfile, importlib

log_json = os.path.join(os.path.dirname(__file__), "..", "logs", "test_events.json")
os.makedirs(os.path.dirname(log_json), exist_ok=True)

from honeypot_logging import event_logger as el

el.log_connection("SSH", "TESTID1", "1.2.3.4", 22)
el.log_auth_attempt("SSH", "TESTID1", "1.2.3.4", "root", "toor")
el.log_command("SSH", "TESTID1", "1.2.3.4", "uname -a", "Linux ...")
el.log_disconnect("SSH", "TESTID1", "1.2.3.4", 12.5)

log_path = os.path.join(os.path.dirname(__file__), "..", "logs", "events.json")
test("Log JSON file created", os.path.exists(log_path))

if os.path.exists(log_path):
    with open(log_path) as f:
        lines = [l.strip() for l in f if l.strip()]
    if lines:
        last = json.loads(lines[-1])
        test("Log has timestamp field",   "timestamp" in last)
        test("Log has event_type field",  "event_type" in last)
        test("Log has ip field",          "ip" in last)


# ── 5. HTTP Response Builder ──────────────────────────────────
print(f"\n{HEAD}[5] HTTP Listener — Route Map{RESET}")
from listener.http_listener import ROUTE_MAP, _parse_request, _extract_post_creds

test("/ route exists",             "/" in ROUTE_MAP)
test("/wp-login.php route exists", "/wp-login.php" in ROUTE_MAP)
test("/phpmyadmin route exists",   "/phpmyadmin" in ROUTE_MAP)
test("/robots.txt route exists",   "/robots.txt" in ROUTE_MAP)

# Parse a real GET request
raw = b"GET /wp-login.php HTTP/1.1\r\nHost: localhost\r\nUser-Agent: curl/7.68\r\n\r\n"
method, path, headers, body = _parse_request(raw)
test("Parse GET method",  method == "GET")
test("Parse path",        path == "/wp-login.php")
test("Parse host header", headers.get("host") == "localhost")

# Parse POST with credentials
post_body = "log=admin&pwd=secret123&wp-submit=Log+In"
u, p = _extract_post_creds(post_body)
test("Extract WP username",  u == "admin")
test("Extract WP password",  p == "secret123")

pma_body = "pma_username=root&pma_password=mysql_pass"
u2, p2 = _extract_post_creds(pma_body)
test("Extract phpMyAdmin user", u2 == "root")
test("Extract phpMyAdmin pass", p2 == "mysql_pass")


# ── 6. Live socket test ───────────────────────────────────────
print(f"\n{HEAD}[6] Live Socket Connectivity{RESET}")

def _start_test_server(start_fn):
    t = threading.Thread(target=start_fn, daemon=True)
    t.start()
    time.sleep(0.8)

from listener.http_listener   import start_http_listener
from listener.telnet_listener import start_telnet_listener

_start_test_server(start_http_listener)
_start_test_server(start_telnet_listener)
time.sleep(0.5)

# HTTP connectivity
try:
    s = socket.socket()
    s.settimeout(3)
    s.connect(("127.0.0.1", settings.HTTP_PORT))
    s.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
    resp = s.recv(4096)
    s.close()
    test("HTTP responds to GET /",        b"HTTP/1.1 200" in resp)
    test("HTTP returns Apache server hdr", b"Apache" in resp)
    test("HTTP body contains 'works'",    b"works" in resp)
except Exception as e:
    test("HTTP live test", False, str(e))
    test("HTTP server header", False)
    test("HTTP body content", False)

# Telnet connectivity
try:
    s = socket.socket()
    s.settimeout(3)
    s.connect(("127.0.0.1", settings.TELNET_PORT))
    banner = s.recv(1024)
    s.close()
    test("Telnet banner received",    len(banner) > 0)
    test("Telnet shows login prompt", b"login" in banner.lower() or b"ubuntu" in banner.lower())
except Exception as e:
    test("Telnet connectivity", False, str(e))
    test("Telnet banner content", False)


# ── Summary ───────────────────────────────────────────────────
print()
total  = len(results)
passed = sum(results)
failed = total - passed
pct    = int(passed / total * 100) if total else 0

bar_filled = int(pct / 5)
bar = "█" * bar_filled + "░" * (20 - bar_filled)

print(f"  ─────────────────────────────────────────────────────")
print(f"  Results:  {passed}/{total} passed  [{bar}] {pct}%")
if failed:
    print(f"\033[91m  {failed} test(s) failed.\033[0m")
else:
    print(f"\033[92m  All tests passed!\033[0m")
print()
