#!/usr/bin/env bash
# Reproduce la nota 2026-014. Python 3.12+ (solo biblioteca estándar), git, curl y zstd.
# Parte A (OT): unos 120 MB, menos de un minuto. Parte B (TI): unos 820 MB más y unos 5 minutos.
set -euo pipefail
cd "$(dirname "$0")"
bash descargar.sh datos
python3 -I compensatorios.py datos/csaf/csaf_files/OT/white datos/kev.json resultados.json > /dev/null
python3 -I fe_de_erratas_013.py datos/csaf/csaf_files/OT/white erratas_013.json > /dev/null
bash descargar_ti.sh datos
python3 -I ti.py datos/ms.jsonl datos/rh.jsonl datos/cisco.jsonl datos/kev.json resultados_ti.json muestra_revisada_b.csv > /dev/null
echo "listo"
