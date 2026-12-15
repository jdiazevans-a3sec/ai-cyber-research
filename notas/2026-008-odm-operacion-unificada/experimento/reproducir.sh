#!/usr/bin/env bash
# Reproduce las cifras de la nota 2026-008. Solo biblioteca estándar de Python 3.
set -euo pipefail
cd "$(dirname "$0")"
python3 -I evaluar.py resultados.json
echo "resultados.json regenerado"
