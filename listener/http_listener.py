# ============================================================
#  listener/http_listener.py  —  HTTP Honeypot
#  Adaptive Generative AI Honeypot  |  Module 1
#
#  Simulates an Apache web server with a WordPress login page.
#  Captures: login attempts, path scans, SQL injections, etc.
# ============================================================

import socket
import threading
from datetime import datetime, timezone

from config import settings
from sessions.session_manager import session_manager
from honeypot_logging.event_logger import (
    log_connection, log_http_request,
    log_auth_attempt, log_disconnect,
    log_error, log_rate_limit
)

# ── Fake HTTP responses ──────────────────────────────────────

FAKE_INDEX_HTML = b"""<!DOCTYPE html>
<html>
<head><title>Ubuntu Server - Apache2 Default Page</title></head>
<body>
<h1>Apache2 Ubuntu Default Page</h1>
<p>It works!</p>
<p>This is the default welcome page used to test the correct operation
of the Apache2 server after installation on Ubuntu systems.</p>
</body>
</html>"""

FAKE_WP_LOGIN = b"""<!DOCTYPE html>
<html lang="en-US">
<head>
  <meta charset="UTF-8" />
  <title>Log In &lsaquo; ubuntu-server &mdash; WordPress</title>
</head>
<body class="login">
<div id="login">
  <h1><a href="https://wordpress.org/">WordPress</a></h1>
  <form name="loginform" id="loginform" action="/wp-login.php" method="post">
    <p><label for="user_login">Username or Email Address<br>
    <input type="text" name="log" id="user_login" size="20"/></label></p>
    <p><label for="user_pass">Password<br>
    <input type="password" name="pwd" id="user_pass" size="20"/></label></p>
    <p class="submit"><input type="submit" name="wp-submit" value="Log In"/></p>
    <input type="hidden" name="redirect_to" value="/wp-admin/"/>
    <input type="hidden" name="testcookie" value="1"/>
  </form>
</div>
</body>
</html>"""

FAKE_PHPMYADMIN = b"""<!DOCTYPE html>
<html>
<head><title>phpMyAdmin</title></head>
<body>
<form method="post" action="/phpmyadmin/index.php">
  <label>Username: <input type="text" name="pma_username"/></label><br/>
  <label>Password: <input type="password" name="pma_password"/></label><br/>
  <input type="submit" value="Go"/>
</form>
</body>
</html>"""

FAKE_404 = b"""<!DOCTYPE HTML><html><head><title>404 Not Found</title></head>
<body><h1>Not Found</h1>
<p>The requested URL was not found on this server.</p>
<hr><address>Apache/2.4.41 (Ubuntu) Server at ubuntu-server Port 80</address>
</body></html>"""

FAKE_WP_CONFIG = b"""<?php
// ** MySQL settings ** //
define( 'DB_NAME', 'wordpress' );
define( 'DB_USER', 'wp_user' );
define( 'DB_PASSWORD', 'W0rdPr3ss_S3cr3t!' );
define( 'DB_HOST', 'localhost' );
define( 'DB_CHARSET', 'utf8' );
define( 'AUTH_KEY', 'put your unique phrase here' );
define( 'SECURE_AUTH_KEY', 'put your unique phrase here' );
?>"""

ROUTE_MAP = {
    "/":                  (200, "text/html", FAKE_INDEX_HTML),
    "/index.html":        (200, "text/html", FAKE_INDEX_HTML),
    "/wp-login.php":      (200, "text/html", FAKE_WP_LOGIN),
    "/wp-admin":          (200, "text/html", FAKE_WP_LOGIN),
    "/wp-admin/":         (200, "text/html", FAKE_WP_LOGIN),
    "/phpmyadmin":        (200, "text/html", FAKE_PHPMYADMIN),
    "/phpmyadmin/":       (200, "text/html", FAKE_PHPMYADMIN),
    "/phpmyadmin/index.php": (200, "text/html", FAKE_PHPMYADMIN),
    "/wp-config.php":     (200, "application/octet-stream", FAKE_WP_CONFIG),
    "/robots.txt":        (200, "text/plain", b"User-agent: *\nDisallow: /wp-admin/\n"),
}


def _build_response(status: int, content_type: str,
                    body: bytes, extra_headers: str = "") -> bytes:
    date = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
    header = (
        f"HTTP/1.1 {status} {'OK' if status == 200 else 'Not Found'}\r\n"
        f"Date: {date}\r\n"
        f"Server: {settings.HTTP_SERVER}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"{extra_headers}"
        f"\r\n"
    )
    return header.encode() + body


def _parse_request(raw: bytes) -> tuple[str, str, dict, str]:
    """Returns (method, path, headers_dict, body_str)."""
    try:
        if b"\r\n\r\n" in raw:
            header_part, body_raw = raw.split(b"\r\n\r\n", 1)
        else:
            header_part, body_raw = raw, b""

        lines = header_part.decode("utf-8", errors="ignore").split("\r\n")
        first = lines[0].split()
        method = first[0] if len(first) > 0 else "GET"
        path   = first[1].split("?")[0] if len(first) > 1 else "/"

        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        body = body_raw.decode("utf-8", errors="ignore")
        return method, path, headers, body
    except Exception:
        return "GET", "/", {}, ""


def _extract_post_creds(body: str) -> tuple[str, str]:
    """Parse URL-encoded form body for common credential fields."""
    params = {}
    for part in body.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
            params[k] = v

    username = (params.get("log") or params.get("pma_username") or
                params.get("username") or params.get("user") or "")
    password = (params.get("pwd") or params.get("pma_password") or
                params.get("password") or params.get("pass") or "")
    return username, password


# ── Per-connection handler ───────────────────────────────────

def _handle_connection(client_sock, client_addr):
    ip, port = client_addr
    session = session_manager.create("HTTP", ip, port)
    log_connection("HTTP", session.id, ip, port)

    try:
        client_sock.settimeout(settings.CONNECTION_TIMEOUT)
        raw = b""
        while True:
            chunk = client_sock.recv(4096)
            if not chunk:
                break
            raw += chunk
            # Stop once we have the full request
            if b"\r\n\r\n" in raw:
                # Read body if Content-Length present
                if b"Content-Length:" in raw or b"content-length:" in raw:
                    break
                break

        method, path, headers, body = _parse_request(raw)
        log_http_request(session.id, ip, method, path, headers, body)

        # Log credential harvesting from POST login forms
        if method == "POST" and body:
            username, password = _extract_post_creds(body)
            if username or password:
                log_auth_attempt("HTTP", session.id, ip, username, password)

        # Route request
        status, ctype, rbody = ROUTE_MAP.get(
            path, (404, "text/html", FAKE_404)
        )

        # POST to wp-login: redirect back (simulate failed login)
        extra = ""
        if method == "POST" and "wp-login" in path:
            extra = "Location: /wp-login.php?loggedout=true\r\n"
            status = 302
            rbody  = b""

        client_sock.sendall(_build_response(status, ctype, rbody, extra))

    except Exception as e:
        log_error("HTTP", session.id, ip, str(e))
    finally:
        client_sock.close()
        duration = session.duration()
        session_manager.close(session.id)
        log_disconnect("HTTP", session.id, ip, duration)


# ── Listener entry point ─────────────────────────────────────

def start_http_listener():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((settings.HTTP_HOST, settings.HTTP_PORT))
    srv.listen(settings.MAX_CONNECTIONS)
    print(f"  [HTTP]   Listening on {settings.HTTP_HOST}:{settings.HTTP_PORT}")

    while True:
        try:
            client_sock, client_addr = srv.accept()
            ip = client_addr[0]

            if session_manager.is_rate_limited(ip):
                log_rate_limit("HTTP", ip)
                client_sock.close()
                continue

            t = threading.Thread(
                target=_handle_connection,
                args=(client_sock, client_addr),
                daemon=True
            )
            t.start()

        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"[HTTP] Listener error: {e}")
