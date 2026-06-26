#!/usr/bin/env python3
# ============================================================
#  test_groq_key.py  —  Quick API key validator
#  Run: python test_groq_key.py
# ============================================================

import sys, os, json, http.client, ssl
sys.path.insert(0, os.path.dirname(__file__))

from config import settings

RESET  = "\033[0m"
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
BOLD   = "\033[1m"

print(f"\n{BOLD}Groq API Key Tester{RESET}")
print("=" * 40)

api_key = getattr(settings, "GROQ_API_KEY", "")
model   = getattr(settings, "GROQ_MODEL", "llama-3.3-70b-versatile")

# ── 1. Check key format ───────────────────────────────────────
print(f"\n[1] Checking key format...")
if not api_key or api_key == "gsk_YOUR_KEY_HERE":
    print(f"  {RED}✗ GROQ_API_KEY is not set in config/settings.py{RESET}")
    print(f"  → Go to https://console.groq.com → API Keys → Create Key")
    sys.exit(1)

if not api_key.startswith("gsk_"):
    print(f"  {RED}✗ Key does not start with 'gsk_' — looks invalid{RESET}")
    print(f"  → Your key: {api_key[:10]}...")
    sys.exit(1)

masked = api_key[:8] + "..." + api_key[-4:]
print(f"  {GREEN}✓ Key format OK{RESET}  ({masked})")
print(f"  {GREEN}✓ Model: {model}{RESET}")

# ── 2. Test models endpoint ───────────────────────────────────
print(f"\n[2] Testing connection to api.groq.com...")
try:
    ctx  = ssl.create_default_context()
    conn = http.client.HTTPSConnection("api.groq.com", context=ctx, timeout=10)
    conn.request("GET", "/openai/v1/models", headers={
        "Authorization": f"Bearer {api_key}",
        "User-Agent": "python-httpx/0.27.0",
    })
    resp = conn.getresponse()
    body = resp.read().decode("utf-8")
    conn.close()

    if resp.status == 200:
        data   = json.loads(body)
        models = [m["id"] for m in data.get("data", [])]
        print(f"  {GREEN}✓ Connected successfully!{RESET}")
        print(f"  {GREEN}✓ API key is valid{RESET}")
        print(f"  Available models: {', '.join(models[:5])}{'...' if len(models)>5 else ''}")
        llama = [m for m in models if "llama-3.3" in m]
        if llama:
            print(f"  {GREEN}✓ {llama[0]} is available{RESET}")
        else:
            print(f"  {YELLOW}⚠ llama-3.3-70b-versatile not in list — check model name{RESET}")
    elif resp.status == 401:
        print(f"  {RED}✗ 401 Unauthorized — API key is invalid or expired{RESET}")
        print(f"  → Create a new key at https://console.groq.com/keys")
        sys.exit(1)
    elif resp.status == 403:
        print(f"  {RED}✗ 403 Forbidden (code 1010) — Cloudflare is blocking your IP{RESET}")
        print(f"  → See solutions below")
        sys.exit(1)
    else:
        print(f"  {RED}✗ HTTP {resp.status}: {body[:200]}{RESET}")
        sys.exit(1)

except Exception as e:
    print(f"  {RED}✗ Connection failed: {e}{RESET}")
    sys.exit(1)

# ── 3. Test actual chat completion ────────────────────────────
print(f"\n[3] Testing chat completion with {model}...")
try:
    payload = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content": "Reply with exactly one word: working"}],
        "max_tokens": 10,
        "temperature": 0.0,
    }).encode()

    ctx  = ssl.create_default_context()
    conn = http.client.HTTPSConnection("api.groq.com", context=ctx, timeout=15)
    conn.request("POST", "/openai/v1/chat/completions", body=payload, headers={
        "Content-Type":  "application/json",
        "Authorization": f"Bearer {api_key}",
        "User-Agent":    "python-httpx/0.27.0",
    })
    resp = conn.getresponse()
    body = resp.read().decode("utf-8")
    conn.close()

    if resp.status == 200:
        data  = json.loads(body)
        reply = data["choices"][0]["message"]["content"]
        print(f"  {GREEN}✓ Chat completion works!{RESET}")
        print(f"  Model replied: '{reply}'")
        tokens = data.get("usage", {})
        print(f"  Tokens used: {tokens.get('total_tokens', '?')}")
    else:
        print(f"  {RED}✗ HTTP {resp.status}: {body[:300]}{RESET}")
        sys.exit(1)

except Exception as e:
    print(f"  {RED}✗ Failed: {e}{RESET}")
    sys.exit(1)

print(f"\n{GREEN}{BOLD}✓ All tests passed! Your Groq API key is working correctly.{RESET}")
print(f"  Restart python main.py and AI responses will be active.\n")
