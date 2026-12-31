#!/usr/bin/env bash
# Reproduce la nota 2026-019 desde cero: descarga las fuentes y repite la medida (menos de un minuto).
# Uso: bash reproducir.sh [carpeta_de_datos]   (por defecto ./datos). Requiere python3 >= 3.11.
set -euo pipefail
X="$(cd "$(dirname "$0")" && pwd)"; D="${1:-$X/datos}"
bash "$X/descargar.sh" "$D"
python3 -I "$X/ndr.py" "$D/et/rules" "$D/resultados.json" "$D/zeek/scripts"
python3 -I "$X/muestra.py" "$D/et/rules" "$D/muestra_reglas.csv"
cut -d, -f1-4 "$X/muestra_reglas_revisada.csv" | cmp - "$D/muestra_reglas.csv"
cmp "$D/resultados.json" "$X/resultados.json" && echo "Resultados idénticos a los publicados."
