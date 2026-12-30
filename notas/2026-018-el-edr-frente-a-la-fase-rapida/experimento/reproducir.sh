#!/usr/bin/env bash
# Reproduce la nota 2026-018 desde cero: descarga las fuentes y repite las dos medidas (menos de un minuto).
# Uso: bash reproducir.sh [carpeta_de_datos]   (por defecto ./datos). Requiere python3 >= 3.11.
set -euo pipefail
X="$(cd "$(dirname "$0")" && pwd)"; D="${1:-$X/datos}"
bash "$X/descargar.sh" "$D"
python3 -I "$X/defend.py" "$D/pa" "$D/resultados_defend.json"
python3 -I "$X/evals.py" "$D/evals" "$D/resultados_evals.json"
python3 -I "$X/muestra.py" "$D/evals" "$D/muestra_bloqueos.csv"
cut -d, -f1-5 "$X/muestra_bloqueos_revisada.csv" | cmp - "$D/muestra_bloqueos.csv"
cmp "$D/resultados_defend.json" "$X/resultados_defend.json" && cmp "$D/resultados_evals.json" "$X/resultados_evals.json" \
  && echo "Resultados idénticos a los publicados."
