#!/usr/bin/env bash
# Reproduce la nota 2026-020 desde cero: descarga el historial y repite la medida (unos minutos, casi todo descarga).
# Uso: bash reproducir.sh [carpeta_de_datos]   (por defecto ./datos). Requiere python3 >= 3.11.
set -euo pipefail
X="$(cd "$(dirname "$0")" && pwd)"; D="${1:-$X/datos}"
bash "$X/descargar.sh" "$D"
python3 -I "$X/ciclo.py" "$D" "$D/resultados.json" "$D/muestra_afinados.csv"
cut -d, -f1-3 "$X/muestra_afinados_revisada.csv" | cmp - "$D/muestra_afinados.csv"
cmp "$D/resultados.json" "$X/resultados.json" && echo "Resultados idénticos a los publicados."
