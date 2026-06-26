# ============================================================
#  sessions/session_manager.py  —  Session Lifecycle
#  Adaptive Generative AI Honeypot  |  Module 8 (FIXED)
#  Now saves every session to disk for the dashboard.
# ============================================================

import uuid, os, json, threading
from datetime import datetime, timezone
from collections import defaultdict

from config import settings

LOG_DIR      = os.environ.get("LOG_DIR", os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs"))
SESSIONS_DIR = os.path.join(LOG_DIR, "sessions")
os.makedirs(SESSIONS_DIR, exist_ok=True)


def _active_persona_name() -> str:
    try:
        sf = os.path.join(LOG_DIR, "persona_state.json")
        if os.path.isfile(sf):
            return json.load(open(sf)).get("active", getattr(settings, "ACTIVE_PERSONA", "ubuntu_server"))
    except Exception:
        pass
    return getattr(settings, "ACTIVE_PERSONA", "ubuntu_server")


class Session:
    """Represents one attacker connection."""

    def __init__(self, protocol: str, ip: str, port: int):
        self.id           = str(uuid.uuid4())[:8].upper()
        self.protocol     = protocol
        self.ip           = ip
        self.port         = port
        self.start_time   = datetime.now(timezone.utc)
        self.username     = None
        self.password     = None
        self.commands     = []
        self.auth_attempts= []
        self.current_dir  = "/home/user"
        self.threat_score = 0
        self.flagged      = False
        self.lure_triggers= []
        self.persona_name = _active_persona_name()

    def record_auth(self, username: str, password: str):
        self.username = username
        self.password = password
        self.auth_attempts.append({
            "username": username, "password": password,
            "timestamp": datetime.now(timezone.utc).isoformat()
        })

    def record_command(self, cmd: str, response: str,
                       threat_score=0, classification="unknown", lure_triggered=False):
        self.commands.append({
            "timestamp":      datetime.now(timezone.utc).isoformat(),
            "command":        cmd,
            "response":       (response or "")[:300],
            "threat_score":   threat_score,
            "classification": classification,
            "lure_triggered": lure_triggered,
        })
        # session threat score = highest command score reached
        self.threat_score = max(self.threat_score, threat_score)
        if lure_triggered and cmd not in self.lure_triggers:
            self.lure_triggers.append(cmd)
        if self.threat_score >= 50:
            self.flagged = True

    def duration(self) -> float:
        return (datetime.now(timezone.utc) - self.start_time).total_seconds()

    def _skill_level(self) -> str:
        n = len(self.commands)
        if n >= 20: return "advanced"
        if n >= 10: return "intermediate"
        return "beginner"

    def to_dict(self) -> dict:
        return {
            "id":            self.id,
            "protocol":      self.protocol,
            "ip":            self.ip,
            "port":          self.port,
            "persona_name":  self.persona_name,
            "username":      self.username,
            "password":      self.password,
            "start_time":    self.start_time.isoformat(),
            "duration_sec":  round(self.duration(), 2),
            "commands":      self.commands,
            "auth_attempts": self.auth_attempts,
            "threat_score":  self.threat_score,
            "flagged":       self.flagged,
            "lure_triggers": self.lure_triggers,
            "skill_level":   self._skill_level(),
            "tool_guess":    None,
        }

    def save(self):
        try:
            path = os.path.join(SESSIONS_DIR, f"{self.id}.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.to_dict(), f, indent=2)
        except Exception as e:
            print(f"  [SessionManager] save error: {e}")

    def summary(self) -> dict:
        return {
            "session_id":    self.id,
            "protocol":      self.protocol,
            "ip":            self.ip,
            "port":          self.port,
            "username":      self.username,
            "start_time":    self.start_time.isoformat(),
            "duration_sec":  round(self.duration(), 2),
            "command_count": len(self.commands),
        }


class SessionManager:
    """Thread-safe store for all active sessions."""

    def __init__(self):
        self._sessions: dict = {}
        self._ip_counts: dict = defaultdict(int)
        self._lock = threading.Lock()

    def is_rate_limited(self, ip: str) -> bool:
        with self._lock:
            return self._ip_counts[ip] >= settings.MAX_CONNECTIONS_PER_IP

    def create(self, protocol: str, ip: str, port: int) -> Session:
        session = Session(protocol, ip, port)
        with self._lock:
            self._sessions[session.id] = session
            self._ip_counts[ip] += 1
        # Save immediately so an in-progress session is visible on the dashboard
        session.save()
        return session

    def get(self, session_id: str):
        return self._sessions.get(session_id)

    def close(self, session_id: str):
        with self._lock:
            session = self._sessions.pop(session_id, None)
            if session:
                self._ip_counts[session.ip] = max(0, self._ip_counts[session.ip] - 1)
        if session:
            session.save()   # final save with full command history
            print(f"  [SESSION] Saved {session_id}  score={session.threat_score}  flagged={session.flagged}  cmds={len(session.commands)}")

    def active_count(self) -> int:
        return len(self._sessions)

    def all_summaries(self) -> list:
        with self._lock:
            return [s.summary() for s in self._sessions.values()]


session_manager = SessionManager()
