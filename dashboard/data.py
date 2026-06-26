# ============================================================
#  dashboard/data.py  —  Data Access Layer
#  CyberNix Aegis SIEM  |  Module 8
# ============================================================

import os, json, glob, threading, re, hashlib
from datetime import datetime, timezone
from collections import defaultdict

BASE         = os.path.dirname(os.path.dirname(__file__))
LOG_DIR      = os.environ.get("LOG_DIR", os.path.join(BASE, "logs"))
EVENTS_FILE  = os.path.join(LOG_DIR, "events.json")
ALERTS_FILE  = os.path.join(LOG_DIR, "alerts.json")
SESSIONS_DIR = os.path.join(LOG_DIR, "sessions")
STATE_FILE   = os.path.join(LOG_DIR, "persona_state.json")
_lock        = threading.Lock()

PERSONAS = [
    {"id":"ubuntu_server",   "name":"Ubuntu 20.04 LTS",    "type":"Linux Web Server",  "services":"Apache, MySQL, WordPress","icon":"🐧","ports":"22,80,443,3306","color":"#f97316"},
    {"id":"windows_server",  "name":"Windows Server 2019", "type":"Windows Server",    "services":"IIS, RDP, SMB",          "icon":"🪟","ports":"22,80,445,3389","color":"#3b82f6"},
    {"id":"iot_device",      "name":"IoT Router",          "type":"BusyBox Linux",     "services":"Telnet, HTTP",           "icon":"📡","ports":"23,80",          "color":"#10b981"},
    {"id":"cisco_router",    "name":"Cisco IOS Router",    "type":"Network Device",    "services":"SSH, SNMP, Telnet",      "icon":"🔀","ports":"22,23,161",      "color":"#6366f1"},
    {"id":"wordpress_site",  "name":"WordPress 6.x",       "type":"CMS Web Server",    "services":"Apache, PHP, MySQL",     "icon":"📝","ports":"22,80,443",      "color":"#ec4899"},
    {"id":"database_server", "name":"Database Server",     "type":"Ubuntu 22.04",      "services":"PostgreSQL, Redis",      "icon":"🗄️","ports":"22,5432,6379",  "color":"#14b8a6"},
    {"id":"web_dev_machine", "name":"Dev Workstation",     "type":"Developer Machine", "services":"Node.js, Docker, AWS",   "icon":"💻","ports":"22,3000,8080",  "color":"#a855f7"},
]

# ── Auth ──────────────────────────────────────────────────
AUTH_EMAIL    = "yasar@cybernix.tech"
AUTH_PASSWORD = "mrfool00"

def check_credentials(email, password):
    return email == AUTH_EMAIL and password == AUTH_PASSWORD

# ── Persona state ─────────────────────────────────────────
def get_active_persona():
    os.makedirs(LOG_DIR, exist_ok=True)
    if os.path.isfile(STATE_FILE):
        try:
            return json.load(open(STATE_FILE)).get("active","ubuntu_server")
        except: pass
    return "ubuntu_server"

def set_active_persona(pid):
    if pid not in [p["id"] for p in PERSONAS]:
        return False
    os.makedirs(LOG_DIR, exist_ok=True)
    with _lock:
        with open(STATE_FILE,"w") as f:
            json.dump({"active":pid,"changed_at":datetime.now(timezone.utc).isoformat()},f)
    try:
        import sys; sys.path.insert(0,BASE)
        from config import settings
        settings.ACTIVE_PERSONA = pid
    except: pass
    return True

# ── JSONL reader ──────────────────────────────────────────
def _read(path, limit=None):
    if not os.path.isfile(path): return []
    lines = []
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line:
                try: lines.append(json.loads(line))
                except: pass
    return list(reversed(lines))[:limit] if limit else lines

# ── Events ────────────────────────────────────────────────
def get_events(limit=200, event_type=None):
    ev = _read(EVENTS_FILE)
    if event_type:
        ev = [e for e in ev if e.get("event_type")==event_type]
    return list(reversed(ev))[:limit]

def get_commands(limit=100):
    return get_events(limit, "command")

def get_stats():
    events = _read(EVENTS_FILE)
    stats  = defaultdict(int)
    scores, cls_map, ips, tl = [], defaultdict(int), defaultdict(int), defaultdict(int)
    for e in events:
        stats[e.get("event_type","?")] += 1
        if e.get("threat_score"): scores.append(e["threat_score"])
        if e.get("classification"): cls_map[e["classification"]] += 1
        if e.get("ip"): ips[e["ip"]] += 1
        ts = e.get("timestamp","")
        if ts:
            try: tl[ts[:13]] += 1
            except: pass
    return {
        "total_events":    len(events),
        "connections":     stats.get("connection",0),
        "commands":        stats.get("command",0),
        "alerts":          stats.get("threat_alert",0),
        "cred_harvests":   stats.get("cred_harvest",0),
        "exfil_attempts":  stats.get("exfil_attempt",0),
        "iocs_detected":   stats.get("ioc_detected",0),
        "avg_threat_score":round(sum(scores)/len(scores),1) if scores else 0,
        "max_threat_score":max(scores) if scores else 0,
        "classifications": dict(cls_map),
        "top_ips":         sorted(ips.items(),key=lambda x:x[1],reverse=True)[:10],
        "timeline":        dict(sorted(tl.items())),
        "flagged_sessions":sum(1 for e in events if e.get("flagged")),
    }

# ── Sessions ──────────────────────────────────────────────
def get_sessions(limit=100):
    if not os.path.isdir(SESSIONS_DIR): return []
    sessions=[]
    for path in sorted(glob.glob(os.path.join(SESSIONS_DIR,"*.json")),reverse=True)[:limit]:
        try: sessions.append(json.load(open(path,encoding="utf-8")))
        except: pass
    return sessions

def get_session(sid):
    path = os.path.join(SESSIONS_DIR,f"{sid}.json")
    if not os.path.isfile(path): return None
    try: return json.load(open(path,encoding="utf-8"))
    except: return None

# ── Alerts ────────────────────────────────────────────────
def get_alerts(limit=200):
    return _read(ALERTS_FILE, limit)

def get_alert_stats():
    alerts = _read(ALERTS_FILE)
    by_sev, by_rule = defaultdict(int), defaultdict(int)
    for a in alerts:
        by_sev[a.get("severity","unknown")] += 1
        by_rule[a.get("rule_name","unknown")] += 1
    return {
        "total":    len(alerts),
        "critical": by_sev.get("critical",0),
        "high":     by_sev.get("high",0),
        "medium":   by_sev.get("medium",0),
        "low":      by_sev.get("low",0),
        "by_rule":  dict(sorted(by_rule.items(),key=lambda x:x[1],reverse=True)[:10]),
    }

# ── MITRE ─────────────────────────────────────────────────
MITRE_MAP = {
    "reconnaissance":    ("T1033","Discovery"),
    "credential_access": ("T1552","Credential Access"),
    "execution":         ("T1059","Execution"),
    "lateral_movement":  ("T1021","Lateral Movement"),
    "persistence":       ("T1053","Persistence"),
    "exfiltration":      ("T1041","Exfiltration"),
    "impact":            ("T1485","Impact"),
    "discovery":         ("T1046","Discovery"),
    "exploitation":      ("T1190","Initial Access"),
}

def get_mitre_stats():
    events = _read(EVENTS_FILE)
    tactics = defaultdict(int)
    for e in events:
        if e.get("event_type")=="command" and e.get("classification"):
            tactics[e["classification"]] += 1
    result=[]
    for cls,count in tactics.items():
        if cls in MITRE_MAP:
            tid,tactic = MITRE_MAP[cls]
            result.append({"technique_id":tid,"technique_name":cls.replace("_"," ").title(),"tactic":tactic,"count":count})
    return sorted(result,key=lambda x:x["count"],reverse=True)

# ── IOC summary ───────────────────────────────────────────
def get_ioc_summary():
    events = _read(EVENTS_FILE)
    ips, urls, creds = set(), set(), set()
    re_ip  = re.compile(r'\b(?:(?!10\.|192\.168\.|172\.1[6-9]\.|172\.2\d\.|172\.3[01]\.|127\.)\d{1,3}\.){3}\d{1,3}\b')
    re_url = re.compile(r'https?://[^\s\'"]+',re.I)
    re_cred= ['id_rsa','authorized_keys','.pgpass','wp-config','.env','shadow','credentials']
    for e in events:
        cmd = e.get("command","")
        for ip in re_ip.findall(cmd): ips.add(ip)
        for url in re_url.findall(cmd): urls.add(url)
        for kw in re_cred:
            if kw in cmd.lower(): creds.add(kw)
    return {
        "c2_ips":   list(ips)[:20],
        "urls":     list(urls)[:20],
        "cred_files":list(creds),
        "ip_count": len(ips),
        "url_count":len(urls),
    }

# ── Search ────────────────────────────────────────────────
def search_events(query, limit=100):
    if not query: return []
    events = _read(EVENTS_FILE)
    q = query.lower()
    results=[]
    for e in events:
        searchable = " ".join([
            e.get("command",""), e.get("ip",""),
            e.get("event_type",""), e.get("classification",""),
            e.get("session_id","")
        ]).lower()
        if q in searchable:
            results.append(e)
        if len(results)>=limit: break
    return results

# ── Timeline data for chart ───────────────────────────────
def get_timeline(hours=24):
    events = _read(EVENTS_FILE)
    hourly = defaultdict(int)
    for e in events:
        ts = e.get("timestamp","")
        if ts:
            try: hourly[ts[:13]] += 1
            except: pass
    keys = sorted(hourly.keys())[-hours:]
    return {"labels":[k[11:]+"h" for k in keys],"values":[hourly[k] for k in keys]}
