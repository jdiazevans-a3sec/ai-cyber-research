#!/usr/bin/env bash
# Reproduce las cifras de la nota 2026-009. Python 3.11+ con PyYAML (requisitos.txt). Unos 30 s sin contar la descarga.
set -euo pipefail
cd "$(dirname "$0")"
F="${1:-fuentes}"
[ -f "$F/enterprise-attack.json" ] || bash descargar.sh "$F"
python3 -I reglas.py "$F" reglas.json
python3 -I sectores.py "$F/enterprise-attack.json" sectores.json
python3 -I muestra_sectores.py "$F/enterprise-attack.json" muestra_sectores.csv
python3 -I cobertura.py "$F/enterprise-attack.json" sectores.json reglas.json resultados.json
echo "resultados.json regenerado"
