# ============================================================
#  honeypot_logging/event_logger.py  —  Core Logging Engine
#  Adaptive Generative AI Honeypot  |  Module 5
# ============================================================

import os, json, threading, re
import logging as _logging
from datetime import datetime, timezone

LOG_DIR       = os.environ.get("LOG_DIR", os.path.join(os.path.dirname(__file__), "..", "logs"))
os.makedirs(LOG_DIR, exist_ok=True)
LOG_FILE      = os.path.join(LOG_DIR, "honeypot.log")
LOG_JSON_FILE = os.path.join(LOG_DIR, "events.json")
ALERTS_JSON_FILE = os.path.join(LOG_DIR, "alerts.json")
_json_lock    = threading.Lock()
_stream_hooks = []

# ── Event type constants ───────────────────────────────────
class EventType:
    CONNECTION    = "connection"
    AUTH_ATTEMPT  = "auth_attempt"
    COMMAND       = "command"
    HTTP_REQUEST  = "http_request"
    DISCONNECT    = "disconnect"
    THREAT_ALERT  = "threat_alert"
    IOC_DETECTED  = "ioc_detected"
    RATE_LIMIT    = "rate_limit"
    IP_BLOCKED    = "ip_blocked"
    ERROR         = "error"
    EXFIL_ATTEMPT = "exfil_attempt"
    CRED_HARVEST  = "cred_harvest"

# ── Command classification ─────────────────────────────────
class CommandClass:
    RECONNAISSANCE    = "reconnaissance"
    EXPLOITATION      = "exploitation"
    LATERAL_MOVEMENT  = "lateral_movement"
    PERSISTENCE       = "persistence"
    EXFILTRATION      = "exfiltration"
    CREDENTIAL_ACCESS = "credential_access"
    EXECUTION         = "execution"
    DISCOVERY         = "discovery"
    IMPACT            = "impact"
    UNKNOWN           = "unknown"

_CLASSIFICATION_MAP = {
    CommandClass.RECONNAISSANCE:    ["whoami","id","uname","hostname","ifconfig","ip a","netstat","ss ","ps aux","cat /etc/passwd","find /","ls /root","arp ","route"],
    CommandClass.CREDENTIAL_ACCESS: [".pgpass","wp-config",".env","id_rsa","shadow","credentials","hydra","medusa","passwd","authorized_keys","pg_hba","redis.conf"],
    CommandClass.LATERAL_MOVEMENT:  ["ssh ","scp ","rsync ","psexec","winrm","net use "],
    CommandClass.EXECUTION:         ["wget ","curl ","python3 ","perl ","ruby ","bash -","chmod ","./","nc ","ncat "],
    CommandClass.PERSISTENCE:       ["crontab","systemctl enable","useradd","adduser","authorized_keys","rc.local","startup"],
    CommandClass.EXFILTRATION:      ["tar ","zip ","pg_dump","mysqldump","ftp ","curl -T","wget --post"],
    CommandClass.IMPACT:            ["rm -rf","mkfs","dd if","shred","wipe"],
    CommandClass.DISCOVERY:         ["nmap","masscan","ping ","traceroute","dig ","nslookup"],
    CommandClass.EXPLOITATION:      ["exploit","payload","msfconsole","sqlmap","shellcode"],
}

_EXFIL_PATTERNS = [
    r'curl\s+.*-T\s', r'wget\s+.*--post', r'scp\s+.*@', r'ftp\s+',
    r'base64.*\|.*curl', r'cat.*\|.*nc\s', r'pg_dump', r'mysqldump', r'tar.*\|.*curl',
]

_CRED_PATTERNS = [
    r'cat.*passwd', r'cat.*shadow', r'cat.*\.pgpass', r'cat.*wp-config',
    r'cat.*\.env', r'cat.*credentials', r'cat.*id_rsa', r'cat.*authorized_keys', r'cat.*pg_hba',
]


def classify_command(command: str) -> str:
    cmd_l = command.lower().strip()
    for cls, keywords in _CLASSIFICATION_MAP.items():
        if any(kw in cmd_l for kw in keywords):
            return cls
    return CommandClass.UNKNOWN


def is_exfil_attempt(command: str) -> bool:
    return any(re.search(p, command.lower()) for p in _EXFIL_PATTERNS)


def is_cred_harvest(command: str) -> bool:
    return any(re.search(p, command.lower()) for p in _CRED_PATTERNS)


def _build_event(**kwargs) -> dict:
    return {"schema_version": "1.0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "ai-honeypot", **kwargs}


def _setup_logger():
    logger = _logging.getLogger("honeypot")
    if logger.handlers: return logger
    logger.setLevel(_logging.DEBUG)
    fmt = _logging.Formatter("%(asctime)s  [%(levelname)-8s]  %(message)s",
                             datefmt="%Y-%m-%d %H:%M:%S")
    ch = _logging.StreamHandler(); ch.setLevel(_logging.INFO); ch.setFormatter(fmt)
    fh = _logging.FileHandler(LOG_FILE, encoding="utf-8"); fh.setLevel(_logging.DEBUG); fh.setFormatter(fmt)
    logger.addHandler(ch); logger.addHandler(fh)
    return logger


logger = _setup_logger()


def register_stream_hook(fn):
    _stream_hooks.append(fn)


def _fire_hooks(event: dict):
    for fn in _stream_hooks:
        try: fn(event)
        except Exception: pass


def _write_json(event: dict):
    line = json.dumps(event, ensure_ascii=False)
    with _json_lock:
        with open(LOG_JSON_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    _fire_hooks(event)


# ── Public API ─────────────────────────────────────────────

def log_connection(protocol, session_id, ip, port, persona="unknown"):
    event = _build_event(event_type=EventType.CONNECTION, protocol=protocol,
                         session_id=session_id, ip=ip, port=port, persona=persona)
    logger.info(f"[{protocol}] NEW CONNECTION  session={session_id}  ip={ip}  port={port}  persona={persona}")
    _write_json(event)


def log_auth_attempt(protocol, session_id, ip, username, password):
    event = _build_event(event_type=EventType.AUTH_ATTEMPT, protocol=protocol,
                         session_id=session_id, ip=ip, username=username, password=password)
    logger.warning(f"[{protocol}] AUTH ATTEMPT  session={session_id}  ip={ip}  user={username}  pass={password}")
    _write_json(event)


def log_command(protocol, session_id, ip, command, response,
                threat_score=0, lure_triggered=False, persona="unknown"):
    cmd_class = classify_command(command)
    is_exfil  = is_exfil_attempt(command)
    is_cred   = is_cred_harvest(command)

    event = _build_event(
        event_type=EventType.COMMAND, protocol=protocol,
        session_id=session_id, ip=ip, persona=persona,
        command=command, response=response[:300],
        threat_score=threat_score, lure_triggered=lure_triggered,
        classification=cmd_class, exfil_attempt=is_exfil, cred_harvest=is_cred,
    )

    tags = []
    if lure_triggered: tags.append("LURE")
    if is_exfil:       tags.append("EXFIL")
    if is_cred:        tags.append("CRED")
    tag_str = "  [" + "|".join(tags) + "]" if tags else ""
    logger.info(f"[{protocol}] COMMAND  session={session_id}  ip={ip}  score={threat_score:02d}  class={cmd_class}  cmd={command[:60]!r}{tag_str}")
    _write_json(event)

    if is_exfil:
        _write_json(_build_event(event_type=EventType.EXFIL_ATTEMPT, session_id=session_id, ip=ip, command=command))
    if is_cred:
        _write_json(_build_event(event_type=EventType.CRED_HARVEST, session_id=session_id, ip=ip, command=command))


def log_disconnect(protocol, session_id, ip, duration_sec,
                   threat_score=0, flagged=False, ioc_summary=None):
    event = _build_event(event_type=EventType.DISCONNECT, protocol=protocol,
                         session_id=session_id, ip=ip,
                         duration_sec=round(duration_sec, 2),
                         threat_score=threat_score, flagged=flagged, ioc_summary=ioc_summary or {})
    logger.info(f"[{protocol}] DISCONNECTED  session={session_id}  ip={ip}  duration={duration_sec:.1f}s  score={threat_score}  flagged={flagged}")
    _write_json(event)


def log_http_request(session_id, ip, method, path, headers, body=""):
    event = _build_event(event_type=EventType.HTTP_REQUEST, protocol="HTTP",
                         session_id=session_id, ip=ip, method=method, path=path,
                         headers=dict(headers), body=body[:500])
    logger.info(f"[HTTP] REQUEST  session={session_id}  ip={ip}  {method} {path}")
    _write_json(event)


def log_threat_alert(session_id, ip, threat_score, severity, skill_level, rule_name="threshold",
                     command="", rule_id=""):
    event = _build_event(event_type=EventType.THREAT_ALERT, session_id=session_id,
                         ip=ip, threat_score=threat_score, severity=severity,
                         skill_level=skill_level, rule_name=rule_name,
                         command=command, rule_id=rule_id)
    logger.warning(f"[ALERT] {severity}  session={session_id}  ip={ip}  score={threat_score}  rule={rule_name}")
    _write_json(event)
    # Also append to alerts.json so the dashboard Alerts page can read it
    try:
        line = json.dumps(event, ensure_ascii=False)
        with _json_lock:
            with open(ALERTS_JSON_FILE, "a", encoding="utf-8") as f:
                f.write(line + "\n")
    except Exception:
        pass


def log_ioc_detected(session_id, ip, ioc_type, value, severity="medium"):
    event = _build_event(event_type=EventType.IOC_DETECTED,
                         session_id=session_id, ip=ip,
                         ioc_type=ioc_type, value=value, severity=severity)
    logger.warning(f"[IOC] {ioc_type.upper()}  session={session_id}  ip={ip}  value={value}")
    _write_json(event)


def log_rate_limit(protocol, ip):
    event = _build_event(event_type=EventType.RATE_LIMIT, protocol=protocol, ip=ip)
    logger.warning(f"[{protocol}] RATE LIMITED  ip={ip}")
    _write_json(event)


def log_ip_blocked(ip, reason="auto"):
    event = _build_event(event_type=EventType.IP_BLOCKED, ip=ip, reason=reason)
    logger.warning(f"[BLOCK] IP BLOCKED  ip={ip}  reason={reason}")
    _write_json(event)


def log_error(protocol, session_id, ip, error):
    event = _build_event(event_type=EventType.ERROR, protocol=protocol,
                         session_id=session_id, ip=ip, error=error)
    logger.error(f"[{protocol}] ERROR  session={session_id}  ip={ip}  err={error}")
    _write_json(event)
