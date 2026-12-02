#!/usr/bin/env bash
set -euo pipefail

echo "[AppShield OWASP] Running Python scanner tests..."
python3 -m unittest discover -s tests -v

echo "[AppShield OWASP] Auditing built-in lab headers & HTML..."
python3 -m engine.owasp_scanner
