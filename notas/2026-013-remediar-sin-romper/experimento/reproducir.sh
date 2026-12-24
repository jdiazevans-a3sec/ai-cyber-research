#!/usr/bin/env bash
# Reproduce la nota 2026-013. Python 3.12+, solo biblioteca estándar y git.
# Descarga unos 150 MB (commits fijados) y tarda unos 2 minutos.
set -euo pipefail
cd "$(dirname "$0")"
bash descargar.sh datos
python3 -I regresiones_debian.py datos/debian/data regresiones.json > /dev/null
python3 -I avisos_ot.py datos/csaf/csaf_files/OT/white avisos_ot.json > /dev/null
python3 -I remediaciones_cac.py datos/cac remediaciones_cac.json > /dev/null
python3 -I anillos.py regresiones.json anillos.json > /dev/null
echo "listo"
