# ============================================================
#  logging/ioc_extractor.py  —  IOC Extraction Pipeline
#  Adaptive Generative AI Honeypot  |  Module 5
#
#  Per MOD-05 spec: automatic IOC extraction from commands
#  Extracts: IPs, URLs, hashes, CVEs, Base64, MITRE tactics
#  Outputs structured IOC records for SIEM ingestion
# ============================================================

import re
import hashlib
from datetime import datetime, timezone
from typing import Optional

# ── Regex patterns ─────────────────────────────────────────
_RE_IPV4   = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_RE_IPV6   = re.compile(r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b')
_RE_URL    = re.compile(r'https?://[^\s\'";\]>]+', re.I)
_RE_MD5    = re.compile(r'\b[0-9a-fA-F]{32}\b')
_RE_SHA256 = re.compile(r'\b[0-9a-fA-F]{64}\b')
_RE_SHA1   = re.compile(r'\b[0-9a-fA-F]{40}\b')
_RE_CVE    = re.compile(r'CVE-\d{4}-\d{4,7}', re.I)
_RE_B64    = re.compile(r'(?:[A-Za-z0-9+/]{40,}={0,2})')
_RE_DOMAIN = re.compile(r'\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|de|uk|info|xyz|top|cc)\b')
_RE_EMAIL  = re.compile(r'\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b')

_PRIVATE_PREFIXES = (
    "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.30.", "172.31.", "127.", "0.", "255.", "169.254."
)

# ── MITRE ATT&CK technique map ────────────────────────────
_MITRE_MAP = {
    "whoami":              ("T1033", "System Owner/User Discovery",          "Discovery"),
    "id":                  ("T1033", "System Owner/User Discovery",          "Discovery"),
    "hostname":            ("T1082", "System Information Discovery",         "Discovery"),
    "uname":               ("T1082", "System Information Discovery",         "Discovery"),
    "ifconfig":            ("T1016", "System Network Configuration Discovery","Discovery"),
    "ip a":                ("T1016", "System Network Configuration Discovery","Discovery"),
    "netstat":             ("T1049", "System Network Connections Discovery",  "Discovery"),
    "ps ":                 ("T1057", "Process Discovery",                    "Discovery"),
    "cat /etc/passwd":     ("T1087.001","Account Discovery: Local Account",  "Discovery"),
    "cat /etc/shadow":     ("T1003.008","OS Credential Dumping: /etc/shadow","Credential Access"),
    "find / -perm":        ("T1083", "File and Directory Discovery",         "Discovery"),
    ".pgpass":             ("T1552.001","Credentials In Files",              "Credential Access"),
    "wp-config":           ("T1552.001","Credentials In Files",              "Credential Access"),
    ".env":                ("T1552.001","Credentials In Files",              "Credential Access"),
    "id_rsa":              ("T1552.004","Private Keys",                      "Credential Access"),
    "authorized_keys":     ("T1098.004","Account Manipulation: SSH Keys",    "Persistence"),
    "wget ":               ("T1105",  "Ingress Tool Transfer",               "Command and Control"),
    "curl ":               ("T1105",  "Ingress Tool Transfer",               "Command and Control"),
    "python3 ":            ("T1059.006","Command Scripting: Python",         "Execution"),
    "perl ":               ("T1059.006","Command Scripting: Perl",           "Execution"),
    "bash ":               ("T1059.004","Command Scripting: Bash",           "Execution"),
    "chmod ":              ("T1222",  "File/Directory Permissions Mod",       "Defense Evasion"),
    "crontab":             ("T1053.003","Scheduled Task: Cron",              "Persistence"),
    "useradd":             ("T1136.001","Create Account: Local Account",     "Persistence"),
    "adduser":             ("T1136.001","Create Account: Local Account",     "Persistence"),
    "ssh ":                ("T1021.004","Remote Services: SSH",              "Lateral Movement"),
    "scp ":                ("T1021.004","Remote Services: SSH",              "Lateral Movement"),
    "tar ":                ("T1560",  "Archive Collected Data",              "Collection"),
    "pg_dump":             ("T1005",  "Data from Local System",              "Collection"),
    "mysqldump":           ("T1005",  "Data from Local System",              "Collection"),
    "rm -rf":              ("T1485",  "Data Destruction",                    "Impact"),
    "mkfs":                ("T1485",  "Data Destruction",                    "Impact"),
    "dd if":               ("T1485",  "Data Destruction",                    "Impact"),
    "hydra":               ("T1110",  "Brute Force",                         "Credential Access"),
    "nmap":                ("T1046",  "Network Service Discovery",           "Discovery"),
    "masscan":             ("T1046",  "Network Service Discovery",           "Discovery"),
    "base64":              ("T1027",  "Obfuscated Files or Information",      "Defense Evasion"),
    "sqlmap":              ("T1190",  "Exploit Public-Facing Application",    "Initial Access"),
}


# ── IOC record ────────────────────────────────────────────

class IOCRecord:
    def __init__(self, ioc_type: str, value: str,
                 severity: str, session_id: str,
                 source_command: str = ""):
        self.ioc_id         = hashlib.md5(f"{ioc_type}{value}{session_id}".encode()).hexdigest()[:12]
        self.ioc_type       = ioc_type
        self.value          = value
        self.severity       = severity
        self.session_id     = session_id
        self.source_command = source_command[:200]
        self.extracted_at   = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        return {
            "ioc_id":         self.ioc_id,
            "ioc_type":       self.ioc_type,
            "value":          self.value,
            "severity":       self.severity,
            "session_id":     self.session_id,
            "source_command": self.source_command,
            "extracted_at":   self.extracted_at,
        }


# ── Helpers ───────────────────────────────────────────────

def _is_public_ip(ip: str) -> bool:
    return not any(ip.startswith(p) for p in _PRIVATE_PREFIXES)


def _ip_severity(ip: str) -> str:
    # Heuristic: known ranges used in examples are medium
    return "high"


def _mitre_for(command: str) -> list[dict]:
    cmd_l = command.lower().strip()
    seen  = set()
    techs = []
    for keyword, (tid, name, tactic) in _MITRE_MAP.items():
        if keyword in cmd_l and tid not in seen:
            seen.add(tid)
            techs.append({
                "technique_id":   tid,
                "technique_name": name,
                "tactic":         tactic,
            })
    return techs


# ── Main extraction function ──────────────────────────────

def extract_from_command(command: str, session_id: str) -> dict:
    """
    Extract all IOCs from a single command string.
    Returns structured dict with all found indicators.
    """
    iocs: list[IOCRecord] = []
    cmd_l = command.lower()

    # IPv4 — public only
    for ip in set(_RE_IPV4.findall(command)):
        if _is_public_ip(ip):
            iocs.append(IOCRecord("ipv4", ip, _ip_severity(ip), session_id, command))

    # URLs
    for url in set(_RE_URL.findall(command)):
        iocs.append(IOCRecord("url", url[:300], "high", session_id, command))

    # Domains (from commands like wget, curl, ssh)
    for domain in set(_RE_DOMAIN.findall(command)):
        if not any(domain in url for url in _RE_URL.findall(command)):
            iocs.append(IOCRecord("domain", domain, "medium", session_id, command))

    # File hashes
    for h in set(_RE_MD5.findall(command)):
        iocs.append(IOCRecord("md5", h, "medium", session_id, command))
    for h in set(_RE_SHA256.findall(command)):
        iocs.append(IOCRecord("sha256", h, "medium", session_id, command))
    for h in set(_RE_SHA1.findall(command)):
        iocs.append(IOCRecord("sha1", h, "low", session_id, command))

    # CVEs
    for cve in set(_RE_CVE.findall(command)):
        iocs.append(IOCRecord("cve", cve.upper(), "high", session_id, command))

    # Base64 blobs (potential payloads)
    for blob in list(set(_RE_B64.findall(command)))[:3]:
        iocs.append(IOCRecord("base64_payload", blob[:100], "medium", session_id, command))

    # MITRE techniques
    mitre = _mitre_for(command)

    # Credential files accessed
    cred_files = []
    for pattern in [".pgpass", "id_rsa", "authorized_keys", "wp-config",
                    ".env", "/etc/shadow", "credentials", "pg_hba", "redis.conf"]:
        if pattern in cmd_l:
            cred_files.append(pattern)

    return {
        "session_id":    session_id,
        "command":       command,
        "iocs":          [i.to_dict() for i in iocs],
        "ioc_count":     len(iocs),
        "mitre":         mitre,
        "cred_files":    cred_files,
        "has_indicators": len(iocs) > 0 or len(mitre) > 0,
    }


def extract_from_session(session) -> dict:
    """
    Extract all IOCs from an entire session object.
    Returns aggregated IOC report.
    """
    all_iocs:   list[dict] = []
    all_mitre:  dict       = {}
    all_creds:  list[str]  = []
    c2_ips:     list[str]  = []
    urls:       list[str]  = []
    cves:       list[str]  = []

    for rec in session.commands:
        result = extract_from_command(rec.command, session.id)
        for ioc in result["iocs"]:
            all_iocs.append(ioc)
            if ioc["ioc_type"] == "ipv4":
                c2_ips.append(ioc["value"])
            elif ioc["ioc_type"] == "url":
                urls.append(ioc["value"])
            elif ioc["ioc_type"] == "cve":
                cves.append(ioc["value"])
        for tech in result["mitre"]:
            tid = tech["technique_id"]
            if tid not in all_mitre:
                all_mitre[tid] = {**tech, "count": 0}
            all_mitre[tid]["count"] += 1
        all_creds.extend(result["cred_files"])

    # Auth credentials attempted
    auth_creds = [
        {"username": a["username"], "password": a["password"]}
        for a in getattr(session, "auth_attempts", [])
    ]

    sm = session.summary() if hasattr(session, "summary") else {}

    return {
        "session_id":        session.id,
        "ip":                session.ip,
        "protocol":          session.protocol,
        "persona":           getattr(session, "persona_name", "unknown"),
        "threat_score":      getattr(session, "threat_score", 0),
        "flagged":           getattr(session, "flagged", False),
        "skill_level":       sm.get("skill_level", "unknown"),
        "tool_guess":        sm.get("tool_guess"),
        "duration_sec":      round(session.duration(), 2),
        "command_count":     len(session.commands),
        "iocs":              all_iocs,
        "ioc_count":         len(all_iocs),
        "c2_ips":            list(set(c2_ips)),
        "urls":              list(set(urls)),
        "cves":              list(set(cves)),
        "cred_files_accessed": list(set(all_creds)),
        "auth_credentials":  auth_creds,
        "lures_hit":         getattr(session, "lure_triggers", []),
        "mitre_techniques":  list(all_mitre.values()),
        "mitre_count":       len(all_mitre),
    }


def top_techniques(sessions: list) -> list[dict]:
    """Aggregate MITRE techniques across multiple sessions, sorted by frequency."""
    totals: dict = {}
    for s in sessions:
        report = extract_from_session(s)
        for tech in report["mitre_techniques"]:
            tid = tech["technique_id"]
            if tid not in totals:
                totals[tid] = {**tech, "count": 0, "sessions": 0}
            totals[tid]["count"]    += tech.get("count", 1)
            totals[tid]["sessions"] += 1
    return sorted(totals.values(), key=lambda x: x["count"], reverse=True)
