#!/usr/bin/env bash
# Reproduce la nota 2026-017 desde cero: descarga las fuentes fijadas y repite la medida (un par de minutos).
# Uso: bash reproducir.sh [carpeta_de_datos]   (por defecto ./datos). Requiere python3 >= 3.11 y PyYAML.
set -euo pipefail
X="$(cd "$(dirname "$0")" && pwd)"; D="${1:-$X/datos}"
bash "$X/descargar.sh" "$D"
python3 -I "$X/velocidad.py" "$D" "$X/muestra_umbrales_revisada.csv" "$X/muestra_secuencias_revisada.csv" "$D/resultados.json" > /dev/null
cmp "$D/resultados.json" "$X/resultados.json" && echo "Resultados idénticos a los publicados."
