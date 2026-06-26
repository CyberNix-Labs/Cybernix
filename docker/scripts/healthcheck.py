#!/usr/bin/env python3
# ============================================================
#  docker/scripts/healthcheck.py  —  Container Health Check
#  Adaptive Generative AI Honeypot  |  Module 6
#
#  Called by Docker HEALTHCHECK every 30 seconds.
#  Checks that HTTP listener is responding on port 8080.
#  Returns exit code 0 (healthy) or 1 (unhealthy).
# ============================================================

import sys
import socket
import os

HTTP_PORT = int(os.environ.get("HTTP_PORT", 8080))

try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(("localhost", HTTP_PORT))
    s.close()
    print(f"[HEALTH] OK — HTTP listener on port {HTTP_PORT}")
    sys.exit(0)
except Exception as e:
    print(f"[HEALTH] FAIL — {e}")
    sys.exit(1)
