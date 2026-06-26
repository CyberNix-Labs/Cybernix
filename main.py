#!/usr/bin/env python3
# ============================================================
#  main.py  —  Honeypot Entry Point
#  Adaptive Generative AI Honeypot  |  Module 6  v4.0
#  Docker Deployment & Orchestration
# ============================================================

import threading, time, os, sys, argparse
sys.path.insert(0, os.path.dirname(__file__))

from config import settings

PERSONAS = {
    "1": ("ubuntu_server",   "Ubuntu 20.04 LTS Web Server"),
    "2": ("windows_server",  "Windows Server 2019"),
    "3": ("iot_device",      "IoT Router - BusyBox Linux"),
    "4": ("cisco_router",    "Cisco IOS Router 15.x"),
    "5": ("wordpress_site",  "WordPress 6.x LAMP Stack"),
    "6": ("database_server", "Ubuntu 22.04 Database Server"),
    "7": ("web_dev_machine", "Web Developer Workstation"),
}

BANNER = r"""
  ╔══════════════════════════════════════════════════════════════╗
  ║   Adaptive Generative AI Honeypot  —  Module 6  v4.0        ║
  ║   Docker Deployment & Orchestration                          ║
  ║   SIEM: Elasticsearch + Kibana  |  Nginx Reverse Proxy       ║
  ╚══════════════════════════════════════════════════════════════╝
"""

MENU = """
  ┌──────────────────────────────────────────────────────────────┐
  │                   SELECT HONEYPOT PERSONA                    │
  ├────┬─────────────────────────────────────────────────────────┤
  │ 1  │  Ubuntu 20.04 LTS Web Server  (Apache + MySQL)         │
  │ 2  │  Windows Server 2019          (IIS + RDP + SMB)        │
  │ 3  │  IoT Router - BusyBox Linux   (Telnet + HTTP)          │
  │ 4  │  Cisco IOS Router 15.x        (SSH + SNMP)             │
  │ 5  │  WordPress 6.x LAMP Stack     (Apache + PHP + MySQL)   │
  │ 6  │  Database Server              (PostgreSQL + Redis)      │
  │ 7  │  Web Dev Workstation          (Node + Docker + AWS)     │
  ├────┴─────────────────────────────────────────────────────────┤
  │  Enter number [1-7] or press ENTER for default (ubuntu)     │
  └──────────────────────────────────────────────────────────────┘
"""


def _load_env_settings():
    env_map = {
        "LLM_BACKEND":      ("LLM_BACKEND",     str),
        "GROQ_API_KEY":     ("GROQ_API_KEY",     str),
        "OPENAI_API_KEY":   ("OPENAI_API_KEY",   str),
        "ACTIVE_PERSONA":   ("ACTIVE_PERSONA",   str),
        "ELASTIC_ENABLED":  ("ELASTIC_ENABLED",  lambda v: v.lower()=="true"),
        "ELASTIC_HOST":     ("ELASTIC_HOST",     str),
        "ELASTIC_API_KEY":  ("ELASTIC_API_KEY",  str),
        "SPLUNK_ENABLED":   ("SPLUNK_ENABLED",   lambda v: v.lower()=="true"),
        "SPLUNK_HOST":      ("SPLUNK_HOST",      str),
        "SPLUNK_HEC_TOKEN": ("SPLUNK_HEC_TOKEN", str),
        "SYSLOG_ENABLED":   ("SYSLOG_ENABLED",   lambda v: v.lower()=="true"),
        "SYSLOG_HOST":      ("SYSLOG_HOST",      str),
        "SYSLOG_PORT":      ("SYSLOG_PORT",      int),
        "ALERT_WEBHOOK_URL":("ALERT_WEBHOOK_URL",str),
        "SSH_PORT":         ("SSH_PORT",         int),
        "TELNET_PORT":      ("TELNET_PORT",      int),
        "HTTP_PORT":        ("HTTP_PORT",        int),
    }
    for env_key, (attr, cast) in env_map.items():
        val = os.environ.get(env_key)
        if val is not None:
            try: setattr(settings, attr, cast(val))
            except Exception: pass


def select_persona_interactive() -> str:
    print(MENU)
    while True:
        try:
            choice = input("  Your choice > ").strip() or "1"
        except (EOFError, KeyboardInterrupt):
            print(); sys.exit(0)
        if choice in PERSONAS:
            name, desc = PERSONAS[choice]
            print(f"\n  ✓ Selected: {desc}\n")
            return name
        print("  ✗ Invalid. Enter 1-7.")


def select_persona_auto() -> str:
    persona = getattr(settings, "ACTIVE_PERSONA", "ubuntu_server")
    valid   = [n for n, _ in PERSONAS.values()]
    if persona not in valid:
        persona = "ubuntu_server"
    desc = next((d for n, d in PERSONAS.values() if n == persona), "")
    print(f"  [AUTO] Persona: {persona}  —  {desc}")
    return persona


def _status_loop(session_mgr):
    while True:
        time.sleep(30)
        try:
            from honeypot_logging.event_pipeline import pipeline
            stats = pipeline.pipeline_stats()
            print(f"  [STATUS] Active: {session_mgr.active_count()}  Alerts: {stats['active_alerts']}  Rules: {stats['alert_rules']}  SIEM: {stats['siem_forwarders']}")
        except Exception:
            print(f"  [STATUS] Active: {session_mgr.active_count()}")


def _setup_siem():
    from siem.siem_forwarder import siem_manager, SyslogForwarder, ElasticsearchForwarder, SplunkHECForwarder, WebhookForwarder
    if getattr(settings, "SYSLOG_ENABLED", False):
        siem_manager.add(SyslogForwarder(host=getattr(settings,"SYSLOG_HOST","127.0.0.1"), port=getattr(settings,"SYSLOG_PORT",514), protocol=getattr(settings,"SYSLOG_PROTO","udp")))
    if getattr(settings, "ELASTIC_ENABLED", False):
        siem_manager.add(ElasticsearchForwarder(host=getattr(settings,"ELASTIC_HOST","http://localhost:9200"), api_key=getattr(settings,"ELASTIC_API_KEY","")))
    if getattr(settings, "SPLUNK_ENABLED", False):
        siem_manager.add(SplunkHECForwarder(host=getattr(settings,"SPLUNK_HOST","http://localhost:8088"), token=getattr(settings,"SPLUNK_HEC_TOKEN","")))
    webhook_url = getattr(settings, "ALERT_WEBHOOK_URL", "")
    if webhook_url:
        siem_manager.add(WebhookForwarder(url=webhook_url))
    if siem_manager.forwarder_count() == 0:
        print("  [SIEM] No external forwarders (offline mode)")
    else:
        print(f"  [SIEM] {siem_manager.forwarder_count()} forwarder(s) active")


def _wait_for_elastic(host: str, retries: int = 10, delay: int = 5):
    import urllib.request
    for i in range(retries):
        try:
            with urllib.request.urlopen(f"{host}/_cluster/health", timeout=3):
                print(f"  [Elastic] Connected to {host}"); return True
        except Exception:
            if i < retries - 1:
                print(f"  [Elastic] Waiting... ({i+1}/{retries})"); time.sleep(delay)
    print(f"  [Elastic] Could not connect to {host}"); return False


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--auto",    action="store_true")
    parser.add_argument("--persona", type=str, default=None)
    args = parser.parse_args()

    print(BANNER)
    _load_env_settings()

    for d in ["logs","logs/sessions","logs/exports","logs/iocs"]:
        os.makedirs(os.path.join(os.path.dirname(__file__), d), exist_ok=True)

    if args.persona:
        settings.ACTIVE_PERSONA = args.persona
        selected_persona = args.persona
    elif args.auto:
        selected_persona = select_persona_auto()
    else:
        selected_persona = select_persona_interactive()

    settings.ACTIVE_PERSONA = selected_persona
    print("  Initialising systems...")

    if getattr(settings, "ELASTIC_ENABLED", False):
        _wait_for_elastic(getattr(settings, "ELASTIC_HOST", "http://localhost:9200"))

    from honeypot_logging.event_pipeline import pipeline
    from honeypot_logging.alert_rules    import alert_engine
    _setup_siem()
    print(f"  [Rules] {alert_engine.rule_count()} alert rules loaded")

    from sessions.session_manager import session_manager
    from listener.ssh_listener    import start_ssh_listener
    from listener.telnet_listener import start_telnet_listener
    from listener.http_listener   import start_http_listener

    for name, fn in [("SSH",start_ssh_listener),("TELNET",start_telnet_listener),("HTTP",start_http_listener)]:
        t = threading.Thread(target=fn, name=f"listener-{name}", daemon=True)
        t.start(); time.sleep(0.1)

    threading.Thread(target=_status_loop, args=(session_manager,), daemon=True).start()

    ssh_port    = getattr(settings, "SSH_PORT",    2222)
    telnet_port = getattr(settings, "TELNET_PORT", 2323)
    http_port   = getattr(settings, "HTTP_PORT",   8080)

    print()
    print("  ✓ Module 6 running. Press Ctrl+C to stop.")
    print()
    print("  ┌────────────────────────────────────────────────────────┐")
    print(f"  │  SSH    →  ssh user@localhost -p {ssh_port}             │")
    print(f"  │  Telnet →  telnet localhost {telnet_port}                │")
    print(f"  │  HTTP   →  http://localhost:{http_port}                  │")
    print(f"  │  Kibana →  http://localhost:5601                       │")
    print(f"  │  Nginx  →  http://localhost:80                         │")
    print(f"  │  Persona→  {selected_persona:<43} │")
    print("  └────────────────────────────────────────────────────────┘")
    print()
    print("  DOCKER COMMANDS:")
    print("  docker-compose up -d              start all services")
    print("  docker-compose logs -f honeypot   live honeypot logs")
    print("  docker-compose ps                 container status")
    print("  docker-compose down               stop everything")
    print("  docker-compose up --scale honeypot=3   run 3 instances")
    print()

    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        print("\n\n  [!] Shutting down. Goodbye.\n")


if __name__ == "__main__":
    main()
