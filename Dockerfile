# ============================================================
#  Dockerfile  —  Adaptive Generative AI Honeypot
#  Module 6: Docker Deployment & Orchestration
# ============================================================

FROM python:3.11-slim

# ── Metadata ───────────────────────────────────────────────
LABEL maintainer="FYP AI Honeypot"
LABEL description="Adaptive Generative AI Honeypot with Persona-Based Deception"
LABEL version="6.0"

# ── System dependencies ────────────────────────────────────
RUN apt-get update && apt-get install -y \
    curl \
    netcat-openbsd \
    && rm -rf /var/lib/apt/lists/*

# ── Working directory ──────────────────────────────────────
WORKDIR /app

# ── Install Python dependencies ────────────────────────────
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# ── Copy application code ──────────────────────────────────
COPY . .

# ── Create required directories ────────────────────────────
RUN mkdir -p logs/sessions logs/exports logs/iocs

# ── Expose honeypot ports ──────────────────────────────────
EXPOSE 2222
EXPOSE 2323
EXPOSE 8080

# ── Health check ───────────────────────────────────────────
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:8080 || exit 1

# ── Environment defaults (override via .env or docker-compose) ──
ENV LLM_BACKEND=groq
ENV ACTIVE_PERSONA=ubuntu_server
ENV SSH_PORT=2222
ENV TELNET_PORT=2323
ENV HTTP_PORT=8080
ENV ELASTIC_ENABLED=false
ENV SYSLOG_ENABLED=false
ENV SPLUNK_ENABLED=false
ENV LOG_LEVEL=INFO

# ── Entry point ────────────────────────────────────────────
CMD ["python", "main.py", "--auto"]
