# ============================================================
#  listener/telnet_listener.py  —  Telnet Honeypot (Module 2)
#  Now uses LLM Persona Engine for dynamic responses
# ============================================================

import socket
import threading

from config import settings
from sessions.session_manager import session_manager
from honeypot_logging.event_logger import (
    log_connection, log_auth_attempt,
    log_command, log_disconnect,
    log_error, log_rate_limit
)
from engine.persona_engine import engine, get_response
from engine.prompt_utils   import get_shell_prompt, get_motd

# ── Telnet control codes ─────────────────────────────────────
IAC  = bytes([255])
DONT = bytes([254])
DO   = bytes([253])
WONT = bytes([252])
WILL = bytes([251])
ECHO        = bytes([1])
SUPPRESS_GA = bytes([3])
LINEMODE    = bytes([34])


def _telnet_negotiate(sock):
    sock.sendall(IAC + WILL + ECHO)
    sock.sendall(IAC + WILL + SUPPRESS_GA)
    sock.sendall(IAC + DONT + LINEMODE)


def _strip_telnet_codes(data: bytes) -> bytes:
    result = bytearray()
    i = 0
    while i < len(data):
        if data[i] == 255 and i + 2 < len(data):
            i += 3
        else:
            result.append(data[i])
            i += 1
    return bytes(result)


def _recv_line(sock, timeout=30) -> str:
    sock.settimeout(timeout)
    buf = b""
    while True:
        try:
            chunk = sock.recv(256)
        except socket.timeout:
            return ""
        if not chunk:
            return ""
        buf += chunk
        clean = _strip_telnet_codes(buf)
        if b"\r" in clean or b"\n" in clean:
            line = clean.split(b"\r")[0].split(b"\n")[0]
            return line.decode("utf-8", errors="ignore").strip()


# ── Per-connection handler ───────────────────────────────────

def _handle_connection(client_sock, client_addr):
    ip, port = client_addr
    session  = session_manager.create("TELNET", ip, port)
    log_connection("TELNET", session.id, ip, port)

    try:
        _telnet_negotiate(client_sock)

        # Banner and login prompt
        client_sock.sendall(get_motd().encode() + b"ubuntu-server login: ")

        username = _recv_line(client_sock, timeout=30)
        if not username:
            return

        client_sock.sendall(b"Password: ")
        password = _recv_line(client_sock, timeout=30)

        session.record_auth(username, password)
        log_auth_attempt("TELNET", session.id, ip, username, password)

        client_sock.sendall(
            b"\r\nLast login: Mon Apr 13 09:01:44 2026 from 192.168.1.10\r\n"
        )

        # Create LLM context
        ctx = engine.create_session_context(session.id)
        client_sock.sendall(get_shell_prompt(ctx.current_dir).encode())

        client_sock.settimeout(settings.CONNECTION_TIMEOUT)
        buf = b""

        while True:
            try:
                data = client_sock.recv(512)
            except socket.timeout:
                client_sock.sendall(b"\r\nConnection timed out.\r\n")
                break

            if not data:
                break

            buf += _strip_telnet_codes(data)

            while b"\r" in buf or b"\n" in buf:
                for delim in [b"\r\n", b"\r", b"\n"]:
                    if delim in buf:
                        idx  = buf.index(delim)
                        line = buf[:idx]
                        buf  = buf[idx + len(delim):]
                        cmd  = line.decode("utf-8", errors="ignore").strip()

                        if not cmd:
                            fresh_ctx = engine.get_session_context(session.id)
                            client_sock.sendall(
                                ("\r\n" + get_shell_prompt(
                                    fresh_ctx.current_dir if fresh_ctx else None
                                )).encode()
                            )
                            break

                        response = get_response(cmd, session)
                        session.record_command(cmd, response)
                        log_command("TELNET", session.id, ip, cmd, response)

                        if response == "__EXIT__":
                            client_sock.sendall(b"\r\nlogout\r\n")
                            return

                        out = "\r\n"
                        if response:
                            out += response.replace("\n", "\r\n") + "\r\n"

                        fresh_ctx = engine.get_session_context(session.id)
                        out += get_shell_prompt(
                            fresh_ctx.current_dir if fresh_ctx else None
                        )
                        client_sock.sendall(out.encode("utf-8", errors="replace"))
                        break

    except Exception as e:
        log_error("TELNET", session.id, ip, str(e))
    finally:
        engine.close_session_context(session.id)
        client_sock.close()
        duration = session.duration()
        session_manager.close(session.id)
        log_disconnect("TELNET", session.id, ip, duration)


# ── Listener entry point ─────────────────────────────────────

def start_telnet_listener():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((settings.TELNET_HOST, settings.TELNET_PORT))
    srv.listen(settings.MAX_CONNECTIONS)
    print(f"  [TELNET] Listening on {settings.TELNET_HOST}:{settings.TELNET_PORT}")

    while True:
        try:
            client_sock, client_addr = srv.accept()
            ip = client_addr[0]

            if session_manager.is_rate_limited(ip):
                log_rate_limit("TELNET", ip)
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
            print(f"[TELNET] Listener error: {e}")
