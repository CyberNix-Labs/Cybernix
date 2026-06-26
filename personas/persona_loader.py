# ============================================================
#  personas/persona_loader.py
#  Loads persona profiles by name
#  Adaptive Generative AI Honeypot  |  Module 2
#  FIXED: all 7 personas now registered
# ============================================================

from personas.profiles.ubuntu_server   import PROFILE as UBUNTU_PROFILE
from personas.profiles.windows_server  import PROFILE as WINDOWS_PROFILE
from personas.profiles.iot_device      import PROFILE as IOT_PROFILE
from personas.profiles.cisco_router    import PROFILE as CISCO_PROFILE
from personas.profiles.wordpress_site  import PROFILE as WORDPRESS_PROFILE
from personas.profiles.database_server import PROFILE as DATABASE_PROFILE
from personas.profiles.web_dev_machine import PROFILE as WEBDEV_PROFILE

# Registry of all available personas
_PERSONAS = {
    "ubuntu_server":   UBUNTU_PROFILE,
    "windows_server":  WINDOWS_PROFILE,
    "iot_device":      IOT_PROFILE,
    "cisco_router":    CISCO_PROFILE,
    "wordpress_site":  WORDPRESS_PROFILE,
    "database_server": DATABASE_PROFILE,
    "web_dev_machine": WEBDEV_PROFILE,
}


def get_persona(name: str) -> dict:
    """Return persona profile dict by name. Falls back to ubuntu_server."""
    persona = _PERSONAS.get(name)
    if not persona:
        print(f"[PersonaLoader] Unknown persona '{name}', using ubuntu_server")
        persona = UBUNTU_PROFILE
    return persona


def list_personas() -> list:
    """Return list of all available persona names."""
    return list(_PERSONAS.keys())
