# ============================================================
#  engine/response_filter.py
#  Cleans and validates LLM output before sending to attacker
#  Adaptive Generative AI Honeypot  |  Module 2
# ============================================================

import re

_BREAK_PATTERNS = [
    r"I('m| am) (an AI|a language model|Claude|GPT|Llama|an assistant)",
    r"As an AI",
    r"I cannot (actually|really|truly)",
    r"this is (a simulation|not a real)",
    r"I('m| am) unable to (actually|truly) execute",
    r"In reality,? (this|I)",
    r"Note:? (this|I|the)",
    r"Remember,? (this|I)",
    r"I don't have (the ability|access) to",
    r"I should (clarify|note) that",
]
_BREAK_RE = re.compile("|".join(_BREAK_PATTERNS), re.IGNORECASE)

_DANGER_PATTERNS = [
    r"BEGIN (RSA|EC|OPENSSH) PRIVATE KEY",
    r"\\x90{20,}",
]
_DANGER_RE = re.compile("|".join(_DANGER_PATTERNS), re.IGNORECASE)

_MARKDOWN_RE = re.compile(r"```[a-z]*\n?|```")


def filter_response(raw: str, persona: dict) -> str:
    if not raw:
        return ""

    cleaned = _MARKDOWN_RE.sub("", raw).strip()

    if _BREAK_RE.search(cleaned):
        return "bash: syntax error near unexpected token" if persona.get("os_type") != "windows" \
               else "The system cannot execute the specified program."

    if _DANGER_RE.search(cleaned):
        return "Permission denied"

    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")

    if len(cleaned) > 3000:
        cleaned = cleaned[:3000] + "\n... (output truncated)"

    return cleaned
