# ============================================================
#  listener/ssh_listener.py  —  SSH Honeypot  (Module 2)
#  Now uses LLM Persona Engine for dynamic responses
#  Fixed for Windows OpenSSH client compatibility
# ============================================================

import socket
import threading
import os
import paramiko

from config import settings
from sessions.session_manager import session_manager
from listener.threat_helper import process_command
from honeypot_logging.event_logger import (
    log_connection, log_auth_attempt,
    log_command, log_disconnect,
    log_error, log_rate_limit
)
from engine.persona_engine import engine, get_response
from engine.prompt_utils   import get_shell_prompt, get_motd

# Load or generate persistent RSA host key
def _load_or_create_key():
    key_file = settings.SSH_KEY_FILE
    if os.path.exists(key_file):
        print(f"  [SSH]    Loaded existing host key from {key_file}")
        return paramiko.RSAKey(filename=key_file)
    else:
        key = paramiko.RSAKey.generate(settings.SSH_KEY_BITS)
        key.write_private_key_file(key_file)
        print(f"  [SSH]    Generated new host key -> {key_file}")
        return key

_HOST_KEY = _load_or_create_key()


# ── Paramiko server interface ────────────────────────────────

class _SSHServer(paramiko.ServerInterface):
    def __init__(self, session):
        self.session      = session
        self.shell_event  = threading.Event()
        self.exec_event   = threading.Event()
        self.exec_command = None

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        self.session.record_auth(username, password)
        log_auth_attempt("SSH", self.session.id, self.session.ip,
                         username, password)
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username, key):
        log_auth_attempt("SSH", self.session.id, self.session.ip,
                         username, f"<pubkey:{key.get_name()}>")
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_channel_shell_request(self, channel):
        self.shell_event.set()
        return True

    def check_channel_pty_request(self, channel, term, w, h, pw, ph, modes):
        return True

    def check_channel_exec_request(self, channel, command):
        self.exec_command = command.decode("utf-8", errors="ignore").strip()
        self.exec_event.set()
        return True

    def check_channel_subsystem_request(self, channel, name):
        return False


# ── Shell session loop ───────────────────────────────────────

def _run_shell(channel, session, ip):
    """Interactive shell with LLM-powered responses."""

    # Create LLM context for this session
    ctx = engine.create_session_context(session.id)

    # Send MOTD
    channel.sendall(get_motd().encode())
    channel.sendall(get_shell_prompt(ctx.current_dir).encode())

    channel.settimeout(settings.CONNECTION_TIMEOUT)
    buf = b""

    try:
        while True:
            try:
                data = channel.recv(1024)
            except socket.timeout:
                channel.sendall(b"\r\nConnection timed out.\r\n")
                break
            except Exception:
                break

            if not data:
                break

            # Echo character by character (Windows SSH sends char-by-char)
            for byte in data:
                b = bytes([byte])
                if b in (b"\x7f", b"\x08"):       # backspace
                    if buf:
                        buf = buf[:-1]
                        channel.sendall(b"\x08 \x08")
                    continue
                if b == b"\x03":                   # Ctrl+C
                    channel.sendall(b"^C\r\n")
                    buf = b""
                    channel.sendall(get_shell_prompt(ctx.current_dir).encode())
                    continue
                if byte >= 32:
                    channel.sendall(b)
                buf += b

            # Process complete lines
            while b"\r" in buf or b"\n" in buf:
                for delim in [b"\r\n", b"\r", b"\n"]:
                    if delim in buf:
                        idx  = buf.index(delim)
                        line = buf[:idx]
                        buf  = buf[idx + len(delim):]
                        cmd  = line.decode("utf-8", errors="ignore").strip()

                        channel.sendall(b"\r\n")

                        if not cmd:
                            channel.sendall(get_shell_prompt(ctx.current_dir).encode())
                            break

                        # Get response from LLM engine
                        response = get_response(cmd, session)
                        if response != "__EXIT__":
                            process_command("SSH", session, ip, cmd, response)

                        if response == "__EXIT__":
                            channel.sendall(b"logout\r\n")
                            return

                        if response:
                            resp_out = response.replace("\n", "\r\n")
                            channel.sendall((resp_out + "\r\n").encode("utf-8", errors="replace"))

                        # Update prompt to reflect current dir after cd
                        fresh_ctx = engine.get_session_context(session.id)
                        prompt = get_shell_prompt(fresh_ctx.current_dir if fresh_ctx else None)
                        channel.sendall(prompt.encode())
                        break
    finally:
        engine.close_session_context(session.id)


# ── Per-connection handler ───────────────────────────────────

def _handle_connection(client_sock, client_addr):
    ip, port = client_addr
    session  = session_manager.create("SSH", ip, port)
    log_connection("SSH", session.id, ip, port)

    transport = None
    try:
        transport = paramiko.Transport(client_sock)
        transport.local_version = settings.SSH_BANNER
        transport._preferred_compression = ("none",)
        transport.add_server_key(_HOST_KEY)

        server = _SSHServer(session)

        nego_thread = threading.Thread(
            target=transport.start_server,
            kwargs={"server": server},
            daemon=True
        )
        nego_thread.start()
        nego_thread.join(timeout=15)

        if not transport.is_active():
            return

        channel = transport.accept(timeout=20)
        if channel is None:
            return

        got_shell = server.shell_event.wait(timeout=10)
        got_exec  = server.exec_event.is_set()

        if got_exec and server.exec_command:
            cmd = server.exec_command
            ctx = engine.create_session_context(session.id)
            response = get_response(cmd, session)
            if response != "__EXIT__":
                process_command("SSH", session, ip, cmd, response)
            if response and response != "__EXIT__":
                channel.sendall((response.replace("\n", "\r\n") + "\r\n").encode())
            channel.send_exit_status(0)
            engine.close_session_context(session.id)
        else:
            _run_shell(channel, session, ip)

    except Exception as e:
        log_error("SSH", session.id, ip, str(e))
    finally:
        if transport:
            try:
                transport.close()
            except Exception:
                pass
        duration = session.duration()
        session_manager.close(session.id)
        log_disconnect("SSH", session.id, ip, duration)


# ── Listener entry point ─────────────────────────────────────

def start_ssh_listener():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((settings.SSH_HOST, settings.SSH_PORT))
    srv.listen(settings.MAX_CONNECTIONS)
    print(f"  [SSH]    Listening on {settings.SSH_HOST}:{settings.SSH_PORT}")

    while True:
        try:
            client_sock, client_addr = srv.accept()
            ip = client_addr[0]

            if session_manager.is_rate_limited(ip):
                log_rate_limit("SSH", ip)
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
            print(f"[SSH] Listener error: {e}")
