# ============================================================
#  honeypot_logging/alert_rules.py  —  Alert Rule Engine
#  Adaptive Generative AI Honeypot  |  Module 5
# ============================================================

import os, re, yaml
from datetime import datetime, timezone

RULES_FILE = os.path.join(os.path.dirname(__file__), "rules", "alert_rules.yaml")


class AlertRule:
    def __init__(self, data: dict):
        self.id          = data["id"]
        self.name        = data["name"]
        self.description = data.get("description", "")
        self.severity    = data.get("severity", "medium")
        self.enabled     = data.get("enabled", True)
        self.conditions  = data.get("conditions", {})
        self.tags        = data.get("tags", [])

    def matches(self, event: dict) -> bool:
        if not self.enabled:
            return False
        c = self.conditions

        if "event_type" in c and event.get("event_type") != c["event_type"]:
            return False

        if "command_contains" in c:
            cmd = event.get("command", "").lower()
            patterns = c["command_contains"]
            if isinstance(patterns, str):
                patterns = [patterns]
            if not any(p.lower() in cmd for p in patterns):
                return False

        if "command_regex" in c:
            if not re.search(c["command_regex"], event.get("command", ""), re.I):
                return False

        if "min_threat_score" in c:
            if event.get("threat_score", 0) < c["min_threat_score"]:
                return False

        if "classification" in c:
            if event.get("classification") != c["classification"]:
                return False

        for flag in ("lure_triggered", "exfil_attempt", "cred_harvest", "flagged"):
            if flag in c and c[flag]:
                if not event.get(flag, False):
                    return False

        if "path_contains" in c:
            path = event.get("path", "").lower()
            patterns = c["path_contains"]
            if isinstance(patterns, str):
                patterns = [patterns]
            if not any(p.lower() in path for p in patterns):
                return False

        return True

    def to_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "description": self.description,
                "severity": self.severity, "enabled": self.enabled, "tags": self.tags}


class AlertRuleEngine:
    def __init__(self, rules_file: str = RULES_FILE):
        self._rules_file = rules_file
        self._rules: list = []
        self._callbacks: list = []
        self._fired: list = []
        self.load_rules()

    def load_rules(self):
        if not os.path.isfile(self._rules_file):
            self._rules = self._default_rules()
            return
        try:
            with open(self._rules_file, encoding="utf-8") as f:
                data = yaml.safe_load(f)
            self._rules = [AlertRule(r) for r in data.get("rules", [])]
            print(f"  [AlertEngine] Loaded {len(self._rules)} rules")
        except Exception as e:
            print(f"  [AlertEngine] Failed: {e} — using defaults")
            self._rules = self._default_rules()

    def _default_rules(self) -> list:
        """Built-in rules — IDs match alert_rules.yaml exactly."""
        raw = [
            {"id":"R001","name":"High Threat Score","severity":"high",
             "conditions":{"event_type":"command","min_threat_score":60},"tags":["threat_score"]},
            {"id":"R001b","name":"Critical Threat Score","severity":"critical",
             "conditions":{"event_type":"command","min_threat_score":85},"tags":["threat_score"]},
            {"id":"R002","name":"Credential Lure Triggered","severity":"high",
             "conditions":{"event_type":"command","lure_triggered":True},"tags":["lure"]},
            {"id":"R003","name":"Credential Harvesting","severity":"high",
             "conditions":{"event_type":"command","cred_harvest":True},"tags":["credential_access"]},
            {"id":"R004","name":"SSH Private Key Access","severity":"critical",
             "conditions":{"event_type":"command","command_contains":["id_rsa","id_ed25519","id_ecdsa"]},"tags":["ssh"]},
            {"id":"R005","name":"Malware Download Attempt","severity":"critical",
             "conditions":{"event_type":"command","command_contains":["wget http","wget https","curl http","curl https"]},"tags":["execution"]},
            {"id":"R006","name":"Python Execution","severity":"medium",
             "conditions":{"event_type":"command","command_contains":["python3 -c","python -c"]},"tags":["execution"]},
            {"id":"R007","name":"Chmod Executable","severity":"high",
             "conditions":{"event_type":"command","command_contains":["chmod +x","chmod 777"]},"tags":["execution"]},
            {"id":"R009","name":"Privilege Escalation Attempt","severity":"high",
             "conditions":{"event_type":"command","command_contains":["sudo ","su root","su -","sudo su"]},"tags":["privilege_escalation"]},
            {"id":"R010","name":"Data Exfiltration Attempt","severity":"critical",
             "conditions":{"event_type":"command","exfil_attempt":True},"tags":["exfiltration"]},
            {"id":"R011","name":"Database Dump","severity":"critical",
             "conditions":{"event_type":"command","command_contains":["pg_dump","mysqldump","mongodump"]},"tags":["exfiltration"]},
            {"id":"R012","name":"Cron Persistence","severity":"high",
             "conditions":{"event_type":"command","command_contains":["crontab -e","crontab -l","/etc/cron"]},"tags":["persistence"]},
            {"id":"R013","name":"New User Created","severity":"critical",
             "conditions":{"event_type":"command","command_contains":["useradd","adduser","net user /add"]},"tags":["persistence"]},
            {"id":"R014","name":"SSH Key Planted","severity":"critical",
             "conditions":{"event_type":"command","command_contains":["authorized_keys",">> ~/.ssh",".ssh/authorized"]},"tags":["persistence"]},
            {"id":"R015","name":"Lateral Movement via SSH","severity":"high",
             "conditions":{"event_type":"command","command_contains":["ssh ","scp ","rsync -e ssh"]},"tags":["lateral_movement"]},
            {"id":"R016","name":"Destructive Command","severity":"critical",
             "conditions":{"event_type":"command","command_contains":["rm -rf","mkfs","dd if=","shred","wipe"]},"tags":["impact"]},
            {"id":"R017","name":"WordPress Admin Access","severity":"medium",
             "conditions":{"event_type":"http_request","path_contains":["/wp-admin","/wp-login.php"]},"tags":["web","wordpress"]},
            {"id":"R018","name":"phpMyAdmin Access","severity":"high",
             "conditions":{"event_type":"http_request","path_contains":["/phpmyadmin","/pma","/myadmin"]},"tags":["web"]},
            {"id":"R019","name":"Sensitive File Request","severity":"high",
             "conditions":{"event_type":"http_request","path_contains":["wp-config.php",".env",".git/config"]},"tags":["web"]},
            {"id":"R020","name":"Password File Read","severity":"high",
             "conditions":{"event_type":"command","command_contains":["cat /etc/passwd","cat /etc/shadow","/etc/shadow"]},"tags":["reconnaissance"]},
        ]
        return [AlertRule(r) for r in raw]

    def register_callback(self, fn):
        self._callbacks.append(fn)

    def evaluate(self, event: dict) -> list:
        fired = []
        for rule in self._rules:
            if rule.matches(event):
                alert = {
                    "timestamp":    datetime.now(timezone.utc).isoformat(),
                    "rule_id":      rule.id,
                    "rule_name":    rule.name,
                    "severity":     rule.severity,
                    "description":  rule.description,
                    "tags":         rule.tags,
                    "session_id":   event.get("session_id", ""),
                    "ip":           event.get("ip", ""),
                    "event_type":   event.get("event_type", ""),
                    "command":      event.get("command", ""),
                    "acknowledged": False,
                }
                fired.append(alert)
                self._fired.append(alert)
                for cb in self._callbacks:
                    try: cb(alert)
                    except Exception: pass
        return fired

    def get_alerts(self, severity: str = None, acknowledged: bool = None) -> list:
        results = self._fired
        if severity:
            results = [a for a in results if a["severity"] == severity]
        if acknowledged is not None:
            results = [a for a in results if a["acknowledged"] == acknowledged]
        return results

    def acknowledge(self, rule_id: str, session_id: str) -> bool:
        for a in self._fired:
            if a["rule_id"] == rule_id and a["session_id"] == session_id:
                a["acknowledged"] = True
                return True
        return False

    def rule_count(self) -> int:
        return len(self._rules)

    def list_rules(self) -> list:
        return [r.to_dict() for r in self._rules]

    def enable_rule(self, rule_id: str):
        for r in self._rules:
            if r.id == rule_id: r.enabled = True

    def disable_rule(self, rule_id: str):
        for r in self._rules:
            if r.id == rule_id: r.enabled = False


alert_engine = AlertRuleEngine()
