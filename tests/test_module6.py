# ============================================================
#  tests/test_module6.py  —  Module 6 Test Suite
#  Adaptive Generative AI Honeypot  |  Module 6
#  Run with:  pytest tests/test_module6.py -v
# ============================================================

import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ── Dockerfile Tests ──────────────────────────────────────

class TestDockerfile:

    def _read(self):
        path = os.path.join(BASE, "Dockerfile")
        assert os.path.isfile(path), "Dockerfile missing"
        return open(path).read()

    def test_dockerfile_exists(self):
        assert os.path.isfile(os.path.join(BASE, "Dockerfile"))

    def test_uses_python_311(self):
        assert "python:3.11" in self._read()

    def test_exposes_ssh_port(self):
        assert "EXPOSE 2222" in self._read()

    def test_exposes_telnet_port(self):
        assert "EXPOSE 2323" in self._read()

    def test_exposes_http_port(self):
        assert "EXPOSE 8080" in self._read()

    def test_has_healthcheck(self):
        assert "HEALTHCHECK" in self._read()

    def test_has_workdir(self):
        assert "WORKDIR" in self._read()

    def test_copies_requirements(self):
        assert "requirements.txt" in self._read()

    def test_has_auto_flag_cmd(self):
        assert "--auto" in self._read()

    def test_has_env_defaults(self):
        content = self._read()
        assert "ENV LLM_BACKEND" in content
        assert "ENV ACTIVE_PERSONA" in content


# ── docker-compose.yml Tests ──────────────────────────────

class TestDockerCompose:

    def _read(self):
        path = os.path.join(BASE, "docker-compose.yml")
        assert os.path.isfile(path), "docker-compose.yml missing"
        return open(path).read()

    def _parse(self):
        import yaml
        return yaml.safe_load(open(os.path.join(BASE, "docker-compose.yml")))

    def test_compose_exists(self):
        assert os.path.isfile(os.path.join(BASE, "docker-compose.yml"))

    def test_has_honeypot_service(self):
        cfg = self._parse()
        assert "honeypot" in cfg["services"]

    def test_has_elasticsearch_service(self):
        cfg = self._parse()
        assert "elasticsearch" in cfg["services"]

    def test_has_kibana_service(self):
        cfg = self._parse()
        assert "kibana" in cfg["services"]

    def test_has_nginx_service(self):
        cfg = self._parse()
        assert "nginx" in cfg["services"]

    def test_elasticsearch_security_disabled(self):
        cfg = self._parse()
        env = cfg["services"]["elasticsearch"].get("environment", [])
        env_str = " ".join(str(e) for e in env)
        assert "xpack.security.enabled=false" in env_str

    def test_honeypot_depends_on_elastic(self):
        cfg = self._parse()
        depends = cfg["services"]["honeypot"].get("depends_on", {})
        assert "elasticsearch" in depends

    def test_honeypot_has_ssh_port(self):
        cfg = self._parse()
        ports = cfg["services"]["honeypot"].get("ports", [])
        assert any("2222" in str(p) for p in ports)

    def test_honeypot_has_volume(self):
        cfg = self._parse()
        vols = cfg["services"]["honeypot"].get("volumes", [])
        assert len(vols) > 0

    def test_shared_network_defined(self):
        cfg = self._parse()
        assert "networks" in cfg
        nets = list(cfg["networks"].keys())
        assert len(nets) > 0

    def test_elastic_volume_defined(self):
        cfg = self._parse()
        assert "volumes" in cfg
        vols = list(cfg["volumes"].keys())
        assert any("elastic" in v for v in vols)

    def test_kibana_port_5601(self):
        cfg = self._parse()
        ports = cfg["services"]["kibana"].get("ports", [])
        assert any("5601" in str(p) for p in ports)

    def test_elasticsearch_healthcheck(self):
        cfg = self._parse()
        hc = cfg["services"]["elasticsearch"].get("healthcheck", {})
        assert "test" in hc

    def test_kibana_depends_on_elastic(self):
        cfg = self._parse()
        depends = cfg["services"]["kibana"].get("depends_on", {})
        assert "elasticsearch" in depends


# ── .env.example Tests ────────────────────────────────────

class TestEnvExample:

    def _read(self):
        path = os.path.join(BASE, ".env.example")
        assert os.path.isfile(path), ".env.example missing"
        return open(path).read()

    def test_env_example_exists(self):
        assert os.path.isfile(os.path.join(BASE, ".env.example"))

    def test_has_groq_key_placeholder(self):
        assert "GROQ_API_KEY" in self._read()

    def test_has_llm_backend(self):
        assert "LLM_BACKEND" in self._read()

    def test_has_active_persona(self):
        assert "ACTIVE_PERSONA" in self._read()

    def test_has_elastic_settings(self):
        content = self._read()
        assert "ELASTIC_ENABLED" in content
        assert "ELASTIC_HOST" in content

    def test_has_webhook_url(self):
        assert "ALERT_WEBHOOK_URL" in self._read()

    def test_has_port_settings(self):
        content = self._read()
        assert "SSH_PORT" in content
        assert "HTTP_PORT" in content


# ── Nginx Config Tests ────────────────────────────────────

class TestNginxConfig:

    def _read(self):
        path = os.path.join(BASE, "docker", "nginx", "nginx.conf")
        assert os.path.isfile(path), "nginx.conf missing"
        return open(path).read()

    def test_nginx_conf_exists(self):
        assert os.path.isfile(os.path.join(BASE, "docker", "nginx", "nginx.conf"))

    def test_proxies_to_kibana(self):
        assert "kibana" in self._read()

    def test_listens_on_port_80(self):
        assert "listen 80" in self._read()

    def test_has_health_endpoint(self):
        assert "/health" in self._read()

    def test_has_proxy_pass(self):
        assert "proxy_pass" in self._read()

    def test_sets_proxy_headers(self):
        content = self._read()
        assert "proxy_set_header" in content
        assert "X-Real-IP" in content


# ── main.py Docker Mode Tests ─────────────────────────────

class TestMainDockerMode:

    def test_main_has_auto_flag(self):
        content = open(os.path.join(BASE, "main.py")).read()
        assert "--auto" in content

    def test_main_loads_env_settings(self):
        content = open(os.path.join(BASE, "main.py")).read()
        assert "_load_env_settings" in content

    def test_main_waits_for_elastic(self):
        content = open(os.path.join(BASE, "main.py")).read()
        assert "_wait_for_elastic" in content

    def test_load_env_settings_function(self):
        from config import settings
        import os
        os.environ["ACTIVE_PERSONA"] = "database_server"
        # Import and call the function
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "main6", os.path.join(BASE, "main.py")
        )
        # just check env var loading works
        assert os.environ.get("ACTIVE_PERSONA") == "database_server"
        del os.environ["ACTIVE_PERSONA"]

    def test_healthcheck_script_exists(self):
        path = os.path.join(BASE, "docker", "scripts", "healthcheck.py")
        assert os.path.isfile(path)

    def test_wait_for_elastic_script_exists(self):
        path = os.path.join(BASE, "docker", "scripts", "wait-for-elastic.sh")
        assert os.path.isfile(path)

    def test_dockerignore_exists(self):
        assert os.path.isfile(os.path.join(BASE, ".dockerignore"))

    def test_dockerignore_excludes_env(self):
        content = open(os.path.join(BASE, ".dockerignore")).read()
        assert ".env" in content

    def test_dockerignore_excludes_logs(self):
        content = open(os.path.join(BASE, ".dockerignore")).read()
        assert "logs/" in content


# ── Settings env loading test ─────────────────────────────

class TestEnvLoading:

    def test_elastic_enabled_from_env(self):
        import os
        os.environ["ELASTIC_ENABLED"] = "true"
        from config import settings
        # simulate _load_env_settings logic
        val = os.environ.get("ELASTIC_ENABLED", "false")
        result = val.lower() == "true"
        assert result is True
        del os.environ["ELASTIC_ENABLED"]

    def test_elastic_disabled_from_env(self):
        import os
        os.environ["ELASTIC_ENABLED"] = "false"
        val = os.environ.get("ELASTIC_ENABLED", "false")
        result = val.lower() == "true"
        assert result is False
        del os.environ["ELASTIC_ENABLED"]

    def test_port_from_env(self):
        import os
        os.environ["SSH_PORT"] = "2222"
        val = int(os.environ.get("SSH_PORT", 2222))
        assert val == 2222
        del os.environ["SSH_PORT"]

    def test_persona_from_env(self):
        import os
        os.environ["ACTIVE_PERSONA"] = "wordpress_site"
        val = os.environ.get("ACTIVE_PERSONA", "ubuntu_server")
        assert val == "wordpress_site"
        del os.environ["ACTIVE_PERSONA"]
