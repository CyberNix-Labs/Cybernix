# ============================================================
#  engine/context_manager.py
#  Per-session conversation context for the LLM
#  Adaptive Generative AI Honeypot  |  Module 2
# ============================================================

import threading

# Max messages to keep in context window per session
# (older messages are trimmed to save tokens)
MAX_HISTORY = 30


class SessionContext:
    """
    Stores the conversation history for one attacker session.
    The LLM needs the full history to give consistent responses
    (e.g. remember current directory, what files were listed, etc.)
    """

    def __init__(self, session_id: str, persona: dict):
        self.session_id   = session_id
        self.persona      = persona
        self.history      = []   # list of {"role": "user"/"assistant", "content": "..."}
        self.current_dir  = "/home/user" if persona["os_type"] == "linux" else "C:\\Users\\Administrator"
        self.username     = persona.get("user", "user")

    def add_command(self, command: str):
        """Record attacker command as a user message."""
        self.history.append({"role": "user", "content": command})
        self._trim()

    def add_response(self, response: str):
        """Record LLM response as assistant message."""
        self.history.append({"role": "assistant", "content": response})

    def get_history(self) -> list:
        """Return full conversation history for LLM API call."""
        return list(self.history)

    def _trim(self):
        """Keep only the most recent MAX_HISTORY messages."""
        if len(self.history) > MAX_HISTORY:
            self.history = self.history[-MAX_HISTORY:]

    def command_count(self) -> int:
        return sum(1 for m in self.history if m["role"] == "user")


class ContextManager:
    """Thread-safe store of all active session contexts."""

    def __init__(self):
        self._contexts: dict[str, SessionContext] = {}
        self._lock = threading.Lock()

    def create(self, session_id: str, persona: dict) -> SessionContext:
        ctx = SessionContext(session_id, persona)
        with self._lock:
            self._contexts[session_id] = ctx
        return ctx

    def get(self, session_id: str) -> SessionContext | None:
        return self._contexts.get(session_id)

    def remove(self, session_id: str):
        with self._lock:
            self._contexts.pop(session_id, None)


# Global singleton
context_manager = ContextManager()
