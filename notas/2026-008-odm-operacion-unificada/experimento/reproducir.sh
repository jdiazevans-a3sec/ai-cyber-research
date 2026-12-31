#!/usr/bin/env bash
# Reproduce las cifras de la nota 2026-008. Solo biblioteca estándar de Python 3.
# v0.1: evaluar.py → resultados.json. v0.2 (marco revisado): evaluar_v2.py → resultados_v2.json.
set -euo pipefail
cd "$(dirname "$0")"
python3 -I evaluar.py resultados.json
python3 -I evaluar_v2.py resultados_v2.json
echo "resultados.json y resultados_v2.json regenerados"
