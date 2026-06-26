# ============================================================
#  config/settings.py  —  Central Configuration
#  Adaptive Generative AI Honeypot  |  Module 2
#  Backend: Groq API  (Llama 3.3 70B — FREE)
# ============================================================

import os

# ── Network Listeners ──────────────────────────────────────
SSH_HOST    = "0.0.0.0"
SSH_PORT    = 2222
TELNET_HOST = "0.0.0.0"
TELNET_PORT = 2323
HTTP_HOST   = "0.0.0.0"
HTTP_PORT   = 8080

# ── Connection Limits ──────────────────────────────────────
MAX_CONNECTIONS        = 50
CONNECTION_TIMEOUT     = 120
MAX_CONNECTIONS_PER_IP = 5

# ── Fake Server Identity ───────────────────────────────────
SSH_BANNER    = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.11"
HTTP_SERVER   = "Apache/2.4.41 (Ubuntu)"
TELNET_BANNER = "\r\nUbuntu 20.04.6 LTS\r\n"

# ── Shell Prompt (overridden dynamically by persona engine) ─
SHELL_PROMPT   = "user@ubuntu-server:~$ "
SHELL_HOSTNAME = "ubuntu-server"
SHELL_USER     = "user"

# ── Logging ────────────────────────────────────────────────
LOG_DIR       = os.path.join(os.path.dirname(__file__), "..", "logs")
LOG_FILE      = os.path.join(LOG_DIR, "honeypot.log")
LOG_JSON_FILE = os.path.join(LOG_DIR, "events.json")
LOG_LEVEL     = "INFO"

# ── RSA Key ────────────────────────────────────────────────
SSH_KEY_BITS = 2048
SSH_KEY_FILE = os.path.join(os.path.dirname(__file__), "..", "honeypot_rsa.key")

# ══════════════════════════════════════════════════════════
#  LLM Backend  ←  EDIT THIS SECTION
#
#  "groq"     → Groq Cloud  (Llama 3.3 70B — 100% FREE) ✓
#  "openai"   → OpenAI API
#  "ollama"   → Local Ollama
#  "fallback" → Static responses (no internet needed)
# ══════════════════════════════════════════════════════════
LLM_BACKEND = "groq"

# ── Active Persona ─────────────────────────────────────────
# "ubuntu_server" | "windows_server" | "iot_device"
ACTIVE_PERSONA = "ubuntu_server"

# ══════════════════════════════════════════════════════════
#  GROQ API SETTINGS  (primary backend)
#
#  1. Sign up FREE at: https://console.groq.com
#  2. Go to: API Keys → Create API Key
#  3. Paste your key below
#  Free limits: 14,400 req/day, 500,000 tokens/day — plenty for FYP
# ══════════════════════════════════════════════════════════
GROQ_API_KEY  = "gsk_YOUR_KEY_HERE"         # ← paste your Groq key
GROQ_MODEL    = "llama-3.3-70b-versatile"   # Llama 3.3 70B — free
GROQ_BASE_URL = "https://api.groq.com/openai/v1"

# ── OpenAI (only if LLM_BACKEND = "openai") ───────────────
OPENAI_API_KEY = "sk-YOUR-KEY-HERE"
OPENAI_MODEL   = "gpt-4o-mini"

# ── Ollama (only if LLM_BACKEND = "ollama") ───────────────
OLLAMA_URL   = "http://localhost:11434"
OLLAMA_MODEL = "llama3"


# ══════════════════════════════════════════════════════════
#  MODULE 5 — Logging & Event Pipeline  NEW
# ══════════════════════════════════════════════════════════
ALERT_RULES_FILE = "logging/rules/alert_rules.yaml"

SYSLOG_ENABLED = False
SYSLOG_HOST    = "127.0.0.1"
SYSLOG_PORT    = 514
SYSLOG_PROTO   = "udp"

ELASTIC_ENABLED  = False
ELASTIC_HOST     = "http://localhost:9200"
ELASTIC_API_KEY  = ""
ELASTIC_INDEX    = "honeypot-events"

SPLUNK_ENABLED   = False
SPLUNK_HOST      = "http://localhost:8088"
SPLUNK_HEC_TOKEN = ""
SPLUNK_INDEX     = "honeypot"

WAZUH_ENABLED    = False
WAZUH_HOST       = "https://localhost:55000"
WAZUH_USER       = "wazuh"
WAZUH_PASSWORD   = "wazuh"

IOC_EXTRACTION_ENABLED         = True
COMMAND_CLASSIFICATION_ENABLED = True
