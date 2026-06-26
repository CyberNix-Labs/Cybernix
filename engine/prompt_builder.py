# ============================================================
#  engine/prompt_builder.py
#  Builds LLM system prompts with live session state injected
#  Adaptive Generative AI Honeypot  |  Module 2
# ============================================================


def build_system_prompt(persona: dict, ctx) -> str:
    base = persona["system_prompt"].strip()
    state = f"""
Current session state (always reflect these in your responses):
- Current working directory: {ctx.current_dir}
- Logged in as: {ctx.username}
- Commands issued this session: {ctx.command_count()}
"""
    return base + "\n" + state


def build_safety_suffix() -> str:
    return """
SAFETY RULES (never violate):
- Do NOT generate real working exploit code or shellcode.
- Do NOT output real private keys or certificates.
- Fake passwords and hashes are fine — they are fictional.
- For destructive commands (rm -rf /, mkfs, dd) respond with a realistic permission error.
- NEVER mention you are an AI or break character in any way.
"""
