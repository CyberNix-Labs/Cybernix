# ============================================================
#  siem/siem_forwarder.py  —  SIEM Integration Adapter
#  Adaptive Generative AI Honeypot  |  Module 5
#
#  Per MOD-05 spec: real-time event streaming to SIEM tools
#  Supported backends:
#    - Elasticsearch / Elastic SIEM
#    - Splunk HEC (HTTP Event Collector)
#    - Wazuh REST API
#    - Syslog (UDP/TCP — RFC 5424)
#    - Webhook (generic JSON POST)
# ============================================================

import json
import socket
import threading
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Optional


# ── Syslog severity mapping ───────────────────────────────
_SYSLOG_SEVERITY = {
    "critical": 2,
    "high":     3,
    "medium":   4,
    "low":      6,
    "info":     6,
}

_EVENT_SYSLOG_MAP = {
    "connection":    6,   # informational
    "auth_attempt":  4,   # warning
    "command":       5,   # notice
    "threat_alert":  3,   # error
    "ioc_detected":  3,   # error
    "ip_blocked":    4,   # warning
    "exfil_attempt": 2,   # critical
    "cred_harvest":  3,   # error
}

FACILITY = 16   # local0


def _syslog_priority(severity: str, event_type: str) -> int:
    sev = _SYSLOG_SEVERITY.get(severity, _EVENT_SYSLOG_MAP.get(event_type, 6))
    return (FACILITY * 8) + sev


# ── Base forwarder ────────────────────────────────────────

class BaseSIEMForwarder:
    def __init__(self, name: str):
        self.name    = name
        self.enabled = True
        self._sent   = 0
        self._errors = 0

    def send(self, event: dict) -> bool:
        raise NotImplementedError

    def stats(self) -> dict:
        return {
            "forwarder": self.name,
            "enabled":   self.enabled,
            "sent":      self._sent,
            "errors":    self._errors,
        }


# ── Elasticsearch Forwarder ───────────────────────────────

class ElasticsearchForwarder(BaseSIEMForwarder):
    """
    Forwards events to Elasticsearch via REST API.
    Index pattern: honeypot-events-YYYY.MM.DD
    """

    def __init__(self, host: str = "http://localhost:9200",
                 index_prefix: str = "honeypot-events",
                 api_key: str = ""):
        super().__init__("elasticsearch")
        self.host         = host.rstrip("/")
        self.index_prefix = index_prefix
        self.api_key      = api_key

    def _index_name(self) -> str:
        return f"{self.index_prefix}-{datetime.now().strftime('%Y.%m.%d')}"

    def send(self, event: dict) -> bool:
        if not self.enabled:
            return False
        url  = f"{self.host}/{self._index_name()}/_doc"
        body = json.dumps(event).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"ApiKey {self.api_key}"
        try:
            req = urllib.request.Request(url, data=body,
                                         headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=5):
                self._sent += 1
                return True
        except Exception as e:
            self._errors += 1
            print(f"  [Elastic] Send error: {e}")
            return False


# ── Splunk HEC Forwarder ──────────────────────────────────

class SplunkHECForwarder(BaseSIEMForwarder):
    """
    Forwards events to Splunk via HTTP Event Collector (HEC).
    Requires a Splunk HEC token.
    """

    def __init__(self, host: str = "http://localhost:8088",
                 token: str = "",
                 index: str = "honeypot",
                 source: str = "ai-honeypot"):
        super().__init__("splunk_hec")
        self.url    = f"{host.rstrip('/')}/services/collector/event"
        self.token  = token
        self.index  = index
        self.source = source

    def send(self, event: dict) -> bool:
        if not self.enabled or not self.token:
            return False
        payload = json.dumps({
            "time":       datetime.now(timezone.utc).timestamp(),
            "host":       "honeypot",
            "source":     self.source,
            "index":      self.index,
            "sourcetype": f"honeypot:{event.get('event_type','unknown')}",
            "event":      event,
        }).encode("utf-8")
        headers = {
            "Content-Type":  "application/json",
            "Authorization": f"Splunk {self.token}",
        }
        try:
            req = urllib.request.Request(self.url, data=payload,
                                         headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=5):
                self._sent += 1
                return True
        except Exception as e:
            self._errors += 1
            print(f"  [Splunk] Send error: {e}")
            return False


# ── Wazuh Forwarder ───────────────────────────────────────

class WazuhForwarder(BaseSIEMForwarder):
    """
    Forwards events to Wazuh via REST API.
    Wazuh manager must have the API enabled.
    """

    def __init__(self, host: str = "https://localhost:55000",
                 user: str = "wazuh",
                 password: str = "wazuh"):
        super().__init__("wazuh")
        self.host     = host.rstrip("/")
        self.user     = user
        self.password = password
        self._token: Optional[str] = None

    def _get_token(self) -> Optional[str]:
        import base64
        creds   = base64.b64encode(f"{self.user}:{self.password}".encode()).decode()
        url     = f"{self.host}/security/user/authenticate"
        headers = {"Authorization": f"Basic {creds}",
                   "Content-Type": "application/json"}
        try:
            import ssl
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            req = urllib.request.Request(url, headers=headers, method="GET")
            with urllib.request.urlopen(req, context=ctx, timeout=5) as r:
                data = json.loads(r.read())
                return data.get("data", {}).get("token")
        except Exception as e:
            print(f"  [Wazuh] Auth error: {e}")
            return None

    def send(self, event: dict) -> bool:
        if not self.enabled:
            return False
        if not self._token:
            self._token = self._get_token()
        if not self._token:
            return False

        url     = f"{self.host}/events"
        payload = json.dumps({"events": [event]}).encode("utf-8")
        headers = {
            "Content-Type":  "application/json",
            "Authorization": f"Bearer {self._token}",
        }
        try:
            import ssl
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            req = urllib.request.Request(url, data=payload,
                                         headers=headers, method="POST")
            with urllib.request.urlopen(req, context=ctx, timeout=5):
                self._sent += 1
                return True
        except Exception as e:
            self._errors += 1
            print(f"  [Wazuh] Send error: {e}")
            return False


# ── Syslog Forwarder ──────────────────────────────────────

class SyslogForwarder(BaseSIEMForwarder):
    """
    Forwards events via UDP/TCP syslog (RFC 5424).
    Works with any syslog-compatible SIEM (Graylog, rsyslog, etc.)
    """

    def __init__(self, host: str = "127.0.0.1",
                 port: int = 514,
                 protocol: str = "udp",
                 app_name: str = "ai-honeypot"):
        super().__init__("syslog")
        self.host     = host
        self.port     = port
        self.protocol = protocol.lower()
        self.app_name = app_name

    def _format_message(self, event: dict) -> bytes:
        priority   = _syslog_priority(
            event.get("severity", "info"),
            event.get("event_type", "info")
        )
        timestamp  = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        hostname   = "honeypot"
        proc_id    = "-"
        msg_id     = event.get("event_type", "-").upper()
        structured = "-"
        # Compact JSON as message body
        msg        = json.dumps({
            "session":  event.get("session_id", "-"),
            "ip":       event.get("ip", "-"),
            "cmd":      event.get("command", "")[:120],
            "score":    event.get("threat_score", 0),
            "class":    event.get("classification", "-"),
        }, ensure_ascii=False)

        line = (f"<{priority}>1 {timestamp} {hostname} {self.app_name} "
                f"{proc_id} {msg_id} {structured} {msg}")
        return line.encode("utf-8")

    def send(self, event: dict) -> bool:
        if not self.enabled:
            return False
        msg = self._format_message(event)
        try:
            if self.protocol == "udp":
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.sendto(msg, (self.host, self.port))
            else:   # tcp
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(5)
                    s.connect((self.host, self.port))
                    s.sendall(msg + b"\n")
            self._sent += 1
            return True
        except Exception as e:
            self._errors += 1
            print(f"  [Syslog] Send error: {e}")
            return False


# ── Webhook Forwarder ────────────────────────────────────

class WebhookForwarder(BaseSIEMForwarder):
    """
    Generic JSON POST webhook — works with Slack, Discord, custom SIEM.
    """

    def __init__(self, url: str,
                 secret_header: Optional[str] = None,
                 secret_value: Optional[str] = None):
        super().__init__("webhook")
        self.url           = url
        self.secret_header = secret_header
        self.secret_value  = secret_value

    def send(self, event: dict) -> bool:
        if not self.enabled or not self.url:
            return False
        body = json.dumps(event).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.secret_header and self.secret_value:
            headers[self.secret_header] = self.secret_value
        try:
            req = urllib.request.Request(self.url, data=body,
                                         headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=5):
                self._sent += 1
                return True
        except Exception as e:
            self._errors += 1
            print(f"  [Webhook] Send error: {e}")
            return False


# ── SIEM Manager ─────────────────────────────────────────

class SIEMManager:
    """
    Central SIEM dispatch manager.
    Register forwarders once at startup.
    Call send(event) for every honeypot event.
    Runs sends in background thread to avoid blocking the main loop.
    """

    def __init__(self):
        self._forwarders: list[BaseSIEMForwarder] = []
        self._lock = threading.Lock()
        self._queue: list[dict] = []
        self._thread = threading.Thread(
            target=self._worker, daemon=True, name="siem-worker"
        )
        self._thread.start()

    def add(self, forwarder: BaseSIEMForwarder):
        with self._lock:
            self._forwarders.append(forwarder)
        print(f"  [SIEM] Registered forwarder: {forwarder.name}")

    def send(self, event: dict):
        """Queue event for async sending to all forwarders."""
        with self._lock:
            self._queue.append(event)

    def _worker(self):
        import time
        while True:
            batch = []
            with self._lock:
                if self._queue:
                    batch = self._queue[:]
                    self._queue.clear()
            for event in batch:
                for fwd in self._forwarders:
                    try:
                        fwd.send(event)
                    except Exception as e:
                        print(f"  [SIEM] {fwd.name} error: {e}")
            time.sleep(0.1)

    def stats(self) -> list[dict]:
        return [f.stats() for f in self._forwarders]

    def forwarder_count(self) -> int:
        return len(self._forwarders)


# ── Global singleton ──────────────────────────────────────
siem_manager = SIEMManager()
