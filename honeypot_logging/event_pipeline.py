# ============================================================
#  logging/event_pipeline.py  —  Central Event Pipeline
#  Adaptive Generative AI Honeypot  |  Module 5
#
#  Wires together:
#    - event_logger   (structured JSON logging)
#    - alert_rules    (rule evaluation engine)
#    - siem_forwarder (real-time SIEM streaming)
#    - ioc_extractor  (per-command IOC extraction)
#
#  All honeypot components call pipeline.emit() for every event.
# ============================================================

import os
import json
import threading
from datetime import datetime, timezone

from honeypot_logging.event_logger import (
    log_connection, log_auth_attempt, log_command,
    log_disconnect, log_http_request, log_threat_alert,
    log_ioc_detected, log_rate_limit, log_ip_blocked,
    log_error, register_stream_hook
)
from honeypot_logging.alert_rules  import alert_engine
from honeypot_logging.ioc_extractor import extract_from_command
from siem.siem_forwarder   import siem_manager

LOG_DIR     = os.path.join(os.path.dirname(__file__), "..", "logs")
ALERTS_FILE = os.path.join(LOG_DIR, "alerts.json")
_alert_lock = threading.Lock()


def _save_alert(alert: dict):
    with _alert_lock:
        with open(ALERTS_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(alert, ensure_ascii=False) + "\n")


# Wire alert engine → file persistence
alert_engine.register_callback(_save_alert)

# Wire alert engine → console print for high/critical
def _console_alert(alert: dict):
    sev   = alert["severity"].upper()
    icons = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
    icon  = icons.get(sev, "⚪")
    if alert["severity"] in ("critical", "high"):
        print(
            f"\n  {icon} [{sev}] {alert['rule_name']}\n"
            f"     Rule     : {alert['rule_id']} — {alert['description']}\n"
            f"     Session  : {alert['session_id']}  IP: {alert['ip']}\n"
            f"     Command  : {alert.get('command','')[:80]}\n"
            f"     Tags     : {', '.join(alert.get('tags',[]))}\n"
        )

alert_engine.register_callback(_console_alert)

# Wire stream hook → SIEM manager
register_stream_hook(siem_manager.send)


class EventPipeline:
    """
    Single entry point for all honeypot events.
    Handles logging + rule evaluation + IOC extraction + SIEM forwarding.
    """

    # ── Connection ────────────────────────────────────────

    def connection(self, protocol: str, session_id: str,
                   ip: str, port: int, persona: str = "unknown"):
        log_connection(protocol, session_id, ip, port, persona)

    # ── Auth ──────────────────────────────────────────────

    def auth_attempt(self, protocol: str, session_id: str,
                     ip: str, username: str, password: str):
        log_auth_attempt(protocol, session_id, ip, username, password)

    # ── Command (main pipeline entry) ─────────────────────

    def command(self, protocol: str, session_id: str, ip: str,
                command: str, response: str,
                threat_score: int = 0,
                lure_triggered: bool = False,
                persona: str = "unknown"):

        # 1. Structured log
        log_command(
            protocol, session_id, ip, command, response,
            threat_score, lure_triggered, persona
        )

        # 2. Build event dict for rule evaluation
        event = {
            "schema_version": "1.0",
            "timestamp":      datetime.now(timezone.utc).isoformat(),
            "event_type":     "command",
            "protocol":       protocol,
            "session_id":     session_id,
            "ip":             ip,
            "persona":        persona,
            "command":        command,
            "response":       response[:300],
            "threat_score":   threat_score,
            "lure_triggered": lure_triggered,
        }

        # 3. Evaluate alert rules
        alerts = alert_engine.evaluate(event)
        for alert in alerts:
            log_threat_alert(
                session_id, ip, threat_score,
                alert["severity"], "auto",
                alert["rule_name"]
            )

        # 4. IOC extraction
        ioc_result = extract_from_command(command, session_id)
        for ioc in ioc_result["iocs"]:
            log_ioc_detected(
                session_id, ip,
                ioc["ioc_type"], ioc["value"],
                ioc["severity"]
            )

    # ── HTTP Request ──────────────────────────────────────

    def http_request(self, session_id: str, ip: str,
                     method: str, path: str,
                     headers: dict, body: str = ""):
        log_http_request(session_id, ip, method, path, headers, body)

        # Evaluate HTTP alert rules
        event = {
            "schema_version": "1.0",
            "timestamp":      datetime.now(timezone.utc).isoformat(),
            "event_type":     "http_request",
            "session_id":     session_id,
            "ip":             ip,
            "method":         method,
            "path":           path,
        }
        alert_engine.evaluate(event)

    # ── Disconnect ────────────────────────────────────────

    def disconnect(self, protocol: str, session_id: str,
                   ip: str, duration_sec: float,
                   threat_score: int = 0,
                   flagged: bool = False,
                   ioc_summary: dict = None):
        log_disconnect(
            protocol, session_id, ip,
            duration_sec, threat_score, flagged, ioc_summary
        )

    # ── Misc ──────────────────────────────────────────────

    def rate_limit(self, protocol: str, ip: str):
        log_rate_limit(protocol, ip)

    def ip_blocked(self, ip: str, reason: str = "auto"):
        log_ip_blocked(ip, reason)

    def error(self, protocol: str, session_id: str, ip: str, error: str):
        log_error(protocol, session_id, ip, error)

    # ── Stats ─────────────────────────────────────────────

    def pipeline_stats(self) -> dict:
        return {
            "alert_rules":    alert_engine.rule_count(),
            "active_alerts":  len(alert_engine.get_alerts()),
            "siem_forwarders": siem_manager.forwarder_count(),
            "siem_stats":     siem_manager.stats(),
        }


# ── Global singleton ──────────────────────────────────────
pipeline = EventPipeline()
