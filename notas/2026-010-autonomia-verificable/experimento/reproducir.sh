#!/usr/bin/env bash
# Reproduce las cifras de la nota 2026-010. Solo biblioteca estándar de Python 3.12+ (random.binomialvariate). Unos 40 s.
set -euo pipefail
cd "$(dirname "$0")"
python3 -I autonomia.py resultados.json 2000
echo "resultados.json regenerado"
