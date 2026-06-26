#!/usr/bin/env python3
# ============================================================
#  tests/test_module2.py  —  Module 2 Test Suite
#  Run: python tests/test_module2.py
# ============================================================

import sys, os, threading, time, socket, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

PASS  = "\033[92m✓ PASS\033[0m"
FAIL  = "\033[91m✗ FAIL\033[0m"
SKIP  = "\033[93m⚠ SKIP\033[0m"
HEAD  = "\033[1m\033[94m"
BOLD  = "\033[1m"
RESET = "\033[0m"
results = []

def test(name, condition, detail=""):
    results.append(condition)
    print(f"  {PASS if condition else FAIL}  {name}" + (f"  ({detail})" if detail else ""))

def skip(name, reason=""):
    print(f"  {SKIP}  {name}" + (f"  — {reason})" if reason else ""))


# ── 1. Settings ───────────────────────────────────────────────
print(f"\n{HEAD}[1] Settings / Config{RESET}")
from config import settings

test("LLM_BACKEND defined",       hasattr(settings, "LLM_BACKEND"))
test("LLM_BACKEND valid",         settings.LLM_BACKEND in ("groq","openai","ollama","fallback"))
test("ACTIVE_PERSONA defined",    hasattr(settings, "ACTIVE_PERSONA"))
test("ACTIVE_PERSONA valid",      settings.ACTIVE_PERSONA in ("ubuntu_server","windows_server","iot_device"))
test("GROQ_API_KEY present",      hasattr(settings, "GROQ_API_KEY"))
test("GROQ_MODEL = llama-3.3",    getattr(settings,"GROQ_MODEL","").startswith("llama-3.3"))
test("GROQ_BASE_URL correct",     "groq.com" in getattr(settings,"GROQ_BASE_URL",""))


# ── 2. Personas ───────────────────────────────────────────────
print(f"\n{HEAD}[2] Persona Profiles{RESET}")
from personas.persona_loader import get_persona, list_personas

ps = list_personas()
test("3+ personas available",     len(ps) >= 3)
test("ubuntu_server exists",      "ubuntu_server" in ps)
test("windows_server exists",     "windows_server" in ps)
test("iot_device exists",         "iot_device" in ps)

for name in ps:
    p = get_persona(name)
    test(f"{name}: system_prompt", len(p.get("system_prompt","")) > 50)
    test(f"{name}: os_type",       "os_type" in p)
    test(f"{name}: hostname",      "hostname" in p)
    test(f"{name}: user",          "user" in p)


# ── 3. Context Manager ────────────────────────────────────────
print(f"\n{HEAD}[3] Session Context Manager{RESET}")
from engine.context_manager import ContextManager

cm  = ContextManager()
p   = get_persona("ubuntu_server")
ctx = cm.create("T001", p)

test("Context created",            ctx is not None)
test("session_id stored",          ctx.session_id == "T001")
test("default dir = /home/user",   ctx.current_dir == "/home/user")
test("username = user",            ctx.username == "user")

ctx.add_command("ls -la")
ctx.add_response("total 32")
test("history has 2 entries",      len(ctx.get_history()) == 2)
test("first entry role=user",      ctx.get_history()[0]["role"] == "user")
test("second entry role=assistant",ctx.get_history()[1]["role"] == "assistant")
test("command_count = 1",          ctx.command_count() == 1)

for i in range(40):
    ctx.add_command(f"c{i}")
    ctx.add_response(f"r{i}")
test("history trimmed ≤32",        len(ctx.get_history()) <= 32)

cm.remove("T001")
test("context removed",            cm.get("T001") is None)

p_w = get_persona("windows_server")
ctx_w = cm.create("T002", p_w)
test("Windows dir starts C:\\\\",  ctx_w.current_dir.startswith("C:\\"))


# ── 4. Prompt Builder ─────────────────────────────────────────
print(f"\n{HEAD}[4] Prompt Builder{RESET}")
from engine.prompt_builder import build_system_prompt, build_safety_suffix

p2  = get_persona("ubuntu_server")
ctx2 = cm.create("T003", p2)
prompt = build_system_prompt(p2, ctx2)

test("Prompt non-empty",           len(prompt) > 100)
test("Prompt has current_dir",     ctx2.current_dir in prompt)
test("Prompt has username",        ctx2.username in prompt)
test("Prompt has OS context",      "ubuntu" in prompt.lower() or "linux" in prompt.lower())

suffix = build_safety_suffix()
test("Safety suffix non-empty",    len(suffix) > 30)
test("Suffix blocks shellcode",    "shellcode" in suffix.lower() or "exploit" in suffix.lower())


# ── 5. Response Filter ────────────────────────────────────────
print(f"\n{HEAD}[5] Response Filter{RESET}")
from engine.response_filter import filter_response

p3 = get_persona("ubuntu_server")

test("Clean response passes",      "total 32" in filter_response("total 32\ndrwxr-xr-x", p3))
test("Markdown stripped",          "```" not in filter_response("```bash\nls\n```", p3))
test("AI break replaced",          "I am an AI" not in filter_response("I am an AI and cannot execute", p3))
test("As an AI break replaced",    "As an AI" not in filter_response("As an AI language model...", p3))
test("Private key blocked",        "BEGIN RSA" not in filter_response("-----BEGIN RSA PRIVATE KEY-----\nMII", p3))
test("Empty returns empty",        filter_response("", p3) == "")
test("Long output trimmed",        len(filter_response("x"*5000, p3)) <= 3100)


# ── 6. Prompt Utils ───────────────────────────────────────────
print(f"\n{HEAD}[6] Prompt Utils{RESET}")
from engine.prompt_utils import get_shell_prompt, get_motd

orig = settings.ACTIVE_PERSONA

settings.ACTIVE_PERSONA = "ubuntu_server"
test("Linux prompt has $",         "$" in get_shell_prompt("/home/user"))
test("Linux prompt shows ~",       "~" in get_shell_prompt("/home/user"))
test("Linux prompt shows /etc",    "/etc" in get_shell_prompt("/etc"))

settings.ACTIVE_PERSONA = "windows_server"
test("Windows prompt has >",       ">" in get_shell_prompt("C:\\Users\\Administrator"))

settings.ACTIVE_PERSONA = "ubuntu_server"
test("MOTD non-empty",             len(get_motd()) > 20)
test("MOTD has Ubuntu",            "Ubuntu" in get_motd())

settings.ACTIVE_PERSONA = orig


# ── 7. Engine Fallback Mode ───────────────────────────────────
print(f"\n{HEAD}[7] Persona Engine — Fallback Mode{RESET}")

orig_backend = settings.LLM_BACKEND
settings.LLM_BACKEND = "fallback"

from engine.persona_engine import PersonaEngine

eng = PersonaEngine()
test("Engine created",             eng is not None)
test("Backend = fallback",         eng.backend == "fallback")

eng.create_session_context("S001")
test("whoami works",               len(eng.get_response("whoami","S001")) > 0)
test("pwd returns path",           "/" in eng.get_response("pwd","S001"))
test("unknown → not found",        "not found" in eng.get_response("xyzfakecmd","S001").lower())
test("exit → __EXIT__",            eng.get_response("exit","S001") == "__EXIT__")

eng.create_session_context("S002")
eng.get_response("cd /tmp","S002")
ctx_cd = eng.get_session_context("S002")
test("cd updates current_dir",     ctx_cd.current_dir == "/tmp")

eng.close_session_context("S001")
test("context cleaned up",         eng.get_session_context("S001") is None)

settings.LLM_BACKEND = orig_backend


# ── 8. Groq API Connectivity ──────────────────────────────────
print(f"\n{HEAD}[8] Groq API — Live Test{RESET}")

api_key = getattr(settings, "GROQ_API_KEY", "")
if settings.LLM_BACKEND == "groq" and api_key and api_key != "gsk_YOUR_KEY_HERE":
    import urllib.request
    import urllib.error

    url     = settings.GROQ_BASE_URL.rstrip("/") + "/chat/completions"
    model   = settings.GROQ_MODEL
    payload = json.dumps({
        "model":      model,
        "messages":   [{"role": "user", "content": "Reply with exactly: pong"}],
        "max_tokens": 10,
        "temperature": 0.0,
    }).encode()

    req = urllib.request.Request(url, data=payload, headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
    }, method="POST")

    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data  = json.loads(resp.read())
            reply = data["choices"][0]["message"]["content"]
        test("Groq API reachable",      True)
        test("Groq returns text",       len(reply) > 0, f"reply: {reply[:40]}")
        test("Model is llama-3.3",      "llama" in data.get("model","").lower(), data.get("model",""))
    except urllib.error.HTTPError as e:
        body = e.read().decode()[:100]
        test("Groq API reachable",      False, f"HTTP {e.code}: {body}")
        test("Groq returns text",       False)
        test("Model is llama-3.3",      False)
    except Exception as e:
        test("Groq API reachable",      False, str(e)[:60])
        test("Groq returns text",       False)
        test("Model is llama-3.3",      False)

    # Full engine test with Groq
    settings.LLM_BACKEND = "groq"
    eng2 = PersonaEngine()
    eng2.create_session_context("LIVE01")
    resp = eng2.get_response("whoami", "LIVE01")
    test("Engine Groq: whoami works", len(resp) > 0 and "AI" not in resp)
    resp2 = eng2.get_response("uname -a", "LIVE01")
    test("Engine Groq: uname works",  len(resp2) > 5)
    resp3 = eng2.get_response("cat /etc/passwd", "LIVE01")
    test("Engine Groq: cat /etc/passwd", "root" in resp3.lower() or len(resp3) > 5)
    eng2.close_session_context("LIVE01")
else:
    skip("Groq live test", "set LLM_BACKEND=groq and real GROQ_API_KEY to enable")
    skip("Engine Groq whoami")
    skip("Engine Groq uname")
    skip("Engine Groq cat /etc/passwd")


# ── 9. HTTP Listener ──────────────────────────────────────────
print(f"\n{HEAD}[9] HTTP Listener{RESET}")
from listener.http_listener import start_http_listener

threading.Thread(target=start_http_listener, daemon=True).start()
time.sleep(0.8)

try:
    s = socket.socket()
    s.settimeout(3)
    s.connect(("127.0.0.1", settings.HTTP_PORT))
    s.sendall(b"GET /wp-login.php HTTP/1.0\r\nHost: localhost\r\n\r\n")
    resp = s.recv(4096)
    s.close()
    test("HTTP listener running",      b"HTTP/1.1 200" in resp)
    test("HTTP WordPress page served", b"loginform" in resp or b"WordPress" in resp)
except Exception as e:
    test("HTTP listener running",      False, str(e))
    test("HTTP WordPress page",        False)


# ── Summary ───────────────────────────────────────────────────
print()
total  = len(results)
passed = sum(results)
pct    = int(passed / total * 100) if total else 0
bar    = "█" * int(pct/5) + "░" * (20 - int(pct/5))

print(f"  ─────────────────────────────────────────────────────")
print(f"  Results: {passed}/{total} passed  [{bar}] {pct}%")
if passed == total:
    print(f"\033[92m  All tests passed!\033[0m")
else:
    print(f"\033[91m  {total-passed} test(s) failed.\033[0m")
print()
