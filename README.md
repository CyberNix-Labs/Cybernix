# Module 2 — LLM Persona Engine
## Powered by Groq Cloud + Llama 3.3 70B (100% FREE)
### Adaptive Generative AI Honeypot | BSCS Final Year Project

---

## Step 1 — Get Your FREE Groq API Key

1. Go to **https://console.groq.com**
2. Click **Sign Up** (free, no credit card)
3. Go to **API Keys** → **Create API Key**
4. Copy the key (starts with `gsk_...`)

---

## Step 2 — Paste Your Key

Open `config/settings.py` and replace:
```python
GROQ_API_KEY = "gsk_YOUR_KEY_HERE"
```
With your real key:
```python
GROQ_API_KEY = "gsk_abc123yourrealkeyhere"
```

---

## Step 3 — Install & Run

```cmd
pip install paramiko
python main.py
```

You will see:
```
[ENGINE] Backend    : GROQ
[ENGINE] Persona    : Ubuntu 20.04 LTS Web Server
[ENGINE] Model      : llama-3.3-70b-versatile
[ENGINE] API Key    : gsk_abc1...here
[ENGINE] Free tier  : 14,400 req/day | 500k tokens/day
```

---

## Step 4 — Test It

```cmd
ssh-keygen -R [localhost]:2222
ssh user@localhost -p 2222
```
Password: anything (type `hello` or `1234`)

Try these commands — the AI generates real responses:
```bash
whoami
ls -la
cat /etc/passwd
cat /home/user/Documents/credentials_backup.txt
find / -perm -4000 2>/dev/null
ps aux
sudo su
uname -a
exit
```

---

## Switch Personas

Edit `config/settings.py`:
```python
ACTIVE_PERSONA = "ubuntu_server"    # Ubuntu Linux (default)
ACTIVE_PERSONA = "windows_server"   # Windows Server 2019
ACTIVE_PERSONA = "iot_device"       # IoT Router (BusyBox)
```
Restart `python main.py` after changing.

---

## Run Tests

```cmd
python tests/test_module2.py
```

Tests 1-7 run without API key (fallback mode).
Test 8 runs the live Groq API when your key is set.

---

## Free Tier Limits (More Than Enough for FYP)

| Limit | Amount |
|---|---|
| Requests per day | 14,400 |
| Tokens per day | 500,000 |
| Requests per minute | 30 |
| Context window | 128,000 tokens |

At ~200 tokens per honeypot command, you can handle **2,500 attacker commands per day** for free.

---

## Project Structure

```
module2/
├── main.py
├── config/settings.py          ← GROQ_API_KEY goes here
├── engine/
│   ├── persona_engine.py       ← Groq API call + fallback logic
│   ├── context_manager.py      ← Per-session LLM conversation history
│   ├── prompt_builder.py       ← System prompt + safety rules
│   ├── response_filter.py      ← Clean LLM output
│   └── prompt_utils.py         ← Dynamic shell prompt per persona
├── personas/
│   ├── persona_loader.py
│   └── profiles/
│       ├── ubuntu_server.py
│       ├── windows_server.py
│       └── iot_device.py
├── listener/
│   ├── ssh_listener.py
│   ├── telnet_listener.py
│   └── http_listener.py
├── sessions/session_manager.py
├── honeypot_logging/event_logger.py
├── view_logs.py
└── tests/test_module2.py
```

---

## Module 5 — Logging & Event Pipeline

### New Files
| File | Purpose |
|------|---------|
| `honeypot_logging/event_logger.py` | Structured JSON logging engine (schema v1.0) |
| `honeypot_logging/alert_rules.py` | 20-rule alert engine, YAML-configurable |
| `honeypot_logging/ioc_extractor.py` | Auto-extracts IPs, URLs, CVEs, MITRE ATT&CK |
| `honeypot_logging/event_pipeline.py` | Central event bus wiring all modules |
| `honeypot_logging/rules/alert_rules.yaml` | Configurable alert rule definitions |
| `siem/siem_forwarder.py` | SIEM adapters: Elastic, Splunk, Wazuh, Syslog, Webhook |
| `tests/test_module5.py` | 52-test suite (all passing) |

### Module 5 Features
- **Structured JSON logging** — every event has `schema_version: "1.0"` + timestamp
- **Command classification** — 9 classes: recon / exploit / lateral / persistence / exfil / cred / exec / discovery / impact
- **IOC extraction** — public IPs, URLs, domains, CVEs, MD5/SHA256, Base64 blobs, MITRE ATT&CK
- **Alert rule engine** — 20 YAML-configurable rules (R001–R020), disable/acknowledge per rule
- **SIEM forwarders** — Elasticsearch, Splunk HEC, Wazuh, Syslog (UDP/TCP), Webhook (async)
- **Real-time streaming** — stream hooks fire on every event (used by SIEM pipeline)
- **Exfil detection** — pg_dump, curl -T, wget --post, tar|curl, etc.
- **Credential harvest detection** — reads of /etc/shadow, .pgpass, id_rsa, wp-config, .env

### Enable SIEM in config/settings.py
```python
SYSLOG_ENABLED = True         # → any syslog receiver (Graylog, rsyslog)
ELASTIC_ENABLED = True        # → Elasticsearch / Elastic SIEM
SPLUNK_ENABLED = True         # → Splunk via HEC token
ALERT_WEBHOOK_URL = "https://hooks.slack.com/..."  # → Slack/Discord
```

### Log Files
```
logs/honeypot.log    — Human-readable console mirror
logs/events.json     — Structured JSON events (one per line)
logs/alerts.json     — Fired alert records
logs/sessions/       — Per-session JSON (from Module 4)
```
