# ============================================================
#  listener/threat_helper.py
#  Shared command scoring + IOC logging for all listeners
#  Module 8 (FIXED)
# ============================================================

import re
from honeypot_logging.event_logger import (
    classify_command, is_cred_harvest, is_exfil_attempt,
    log_command, log_threat_alert, log_ioc_detected,
)

# keyword -> score delta
_SCORE_KW = [
    ("rm -rf", 25), ("mkfs", 25), ("dd if=", 25), ("shred", 25),
    ("pg_dump", 20), ("mysqldump", 20), ("/etc/shadow", 20), ("id_rsa", 20),
    ("wget ", 20), ("curl http", 20), ("nc ", 18), ("ncat", 18),
    (".pgpass", 15), ("wp-config", 15), (".env", 15), ("authorized_keys", 15),
    ("crontab", 15), ("useradd", 15), ("adduser", 15), ("sudo ", 15), ("su root", 15),
    ("ssh ", 12), ("scp ", 12), ("nmap", 12), ("masscan", 12),
    ("/etc/passwd", 10), ("sqlmap", 22), ("msfconsole", 22),
]

_RE_PUB_IP = re.compile(r'\b(?:(?!10\.|192\.168\.|172\.1[6-9]\.|172\.2\d\.|172\.3[01]\.|127\.)\d{1,3}\.){3}\d{1,3}\b')
_RE_URL    = re.compile(r'https?://[^\s\'"]+', re.I)
_RE_CVE    = re.compile(r'CVE-\d{4}-\d{4,7}', re.I)

_CRED_FILES = ["id_rsa", "authorized_keys", ".pgpass", "wp-config", ".env", "shadow", "credentials", "pg_hba", "redis.conf"]


def score_command(cmd: str, prev_score: int = 0) -> tuple:
    """Return (new_score, classification, lure_triggered)."""
    cl = cmd.lower()
    delta = 0
    for kw, sc in _SCORE_KW:
        if kw in cl:
            delta = max(delta, sc)
    new_score = min(100, prev_score + delta)
    classification = classify_command(cmd)
    lure = any(f in cl for f in _CRED_FILES)
    return new_score, classification, lure


def process_command(protocol, session, ip, cmd, response):
    """Score, log the command event, log IOCs, and fire alerts. Returns the new score."""
    new_score, classification, lure = score_command(cmd, session.threat_score)

    # record into the session object (saved to disk on close)
    session.record_command(cmd, response, threat_score=new_score,
                            classification=classification, lure_triggered=lure)

    # write the command event to events.json (with real score + persona)
    log_command(protocol, session.id, ip, cmd, response,
                threat_score=new_score, lure_triggered=lure,
                persona=getattr(session, "persona_name", "unknown"))

    # extract + log IOCs so the IOC tracker fills up
    for m in _RE_PUB_IP.findall(cmd):
        log_ioc_detected(session.id, ip, "ipv4", m, "high")
    for u in _RE_URL.findall(cmd):
        log_ioc_detected(session.id, ip, "url", u, "high")
    for c in _RE_CVE.findall(cmd):
        log_ioc_detected(session.id, ip, "cve", c.upper(), "high")

    # fire a threat alert when the score crosses the threshold
    if new_score >= 50:
        sev = "critical" if new_score >= 75 else "high"
        log_threat_alert(session.id, ip, new_score, sev, session._skill_level(),
                         rule_name=f"{classification.replace('_',' ').title()} Activity",
                         command=cmd, rule_id=f"R-{classification[:4].upper()}")

    return new_score
