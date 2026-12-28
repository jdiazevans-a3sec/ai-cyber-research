#!/usr/bin/env bash
# Reproduce la nota 2026-014. Python 3.12+, solo biblioteca estándar, git y curl.
# Descarga unos 120 MB (commits fijados) y tarda menos de un minuto.
set -euo pipefail
cd "$(dirname "$0")"
bash descargar.sh datos
python3 -I compensatorios.py datos/csaf/csaf_files/OT/white datos/kev.json resultados.json > /dev/null
python3 -I fe_de_erratas_013.py datos/csaf/csaf_files/OT/white erratas_013.json > /dev/null
echo "listo"
