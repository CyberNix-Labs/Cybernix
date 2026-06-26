# ============================================================
#  engine/prompt_utils.py
#  Dynamic shell prompt and MOTD per active persona
#  Adaptive Generative AI Honeypot  |  Module 2
#  FIXED: reads the active persona dynamically from state file
# ============================================================

from personas.persona_loader import get_persona
from engine.persona_engine   import _get_active_persona_id


def _current_persona() -> dict:
    """Always return the currently active persona (reads state file)."""
    return get_persona(_get_active_persona_id())


def get_shell_prompt(current_dir: str = None) -> str:
    persona  = _current_persona()
    user     = persona.get("user", "user")
    hostname = persona.get("hostname", "server")
    os_type  = persona.get("os_type", "linux")

    if os_type == "windows":
        cwd = current_dir or f"C:\\Users\\{user}"
        return f"{cwd}> "
    else:
        cwd      = current_dir or f"/home/{user}"
        home     = f"/home/{user}"
        disp     = "~" if cwd == home else cwd
        return f"{user}@{hostname}:{disp}$ "


def get_motd() -> str:
    persona  = _current_persona()
    os_type  = persona.get("os_type", "linux")
    name     = persona.get("name", "")

    if os_type == "windows":
        return (
            "\r\nMicrosoft Windows [Version 10.0.17763.5696]\r\n"
            "(c) 2019 Microsoft Corporation. All rights reserved.\r\n\r\n"
        )
    elif name == "iot_device":
        return (
            "\r\nBusyBox v1.30.1 (2020-01-01) built-in shell (ash)\r\n"
            "Enter 'help' for a list of built-in commands.\r\n\r\n"
        )
    elif name == "cisco_router":
        return "\r\nCisco IOS Software, Version 15.7(3)M\r\nPress RETURN to get started.\r\n\r\n"
    elif name == "database_server":
        return (
            "\r\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n"
            "\r\n * PostgreSQL 14  * Redis 7.0\r\n"
            "\r\nLast login: Mon Apr 14 09:21:44 2026 from 192.168.1.22\r\n\r\n"
        )
    elif name == "web_dev_machine":
        return (
            "\r\nUbuntu 22.04.3 LTS - Web Dev Workstation\r\n"
            " * Node.js 18  * Docker  * AWS CLI\r\n"
            "\r\nLast login: Mon Apr 14 09:21:44 2026 from 192.168.1.22\r\n\r\n"
        )
    else:
        return (
            "\r\nWelcome to Ubuntu 20.04.6 LTS (GNU/Linux 5.4.0-182-generic x86_64)\r\n"
            "\r\n * Documentation:  https://help.ubuntu.com\r\n"
            " * Management:     https://landscape.canonical.com\r\n"
            "\r\nLast login: Mon Apr 14 09:21:44 2026 from 192.168.1.22\r\n\r\n"
        )
