#!/usr/bin/env bash
# Reproduce la nota 2026-016 desde cero: descarga las fuentes fijadas y repite la medida (unos 5 minutos).
# Uso: bash reproducir.sh [carpeta_de_datos]   (por defecto ./datos). Requiere python3 >= 3.11 y PyYAML.
set -euo pipefail
X="$(cd "$(dirname "$0")" && pwd)"; D="${1:-$X/datos}"
bash "$X/descargar.sh" "$D"
python3 -I "$X/parte1.py" "$D/sigma" "$D/atomic" "$D/p1_filas.json"
python3 -I "$X/muestra.py" "$D" "$D/p1_filas.json" "$D/m1.csv" "$D/m2.csv"
diff <(cut -d, -f1-5 "$D/m1.csv") <(cut -d, -f1-5 "$X/muestra_perdidas_revisada.csv") \
  && diff <(cut -d, -f1-3 "$D/m2.csv") <(cut -d, -f1-3 "$X/muestra_umbrales_revisada.csv") \
  && echo "Las muestras revisadas a mano son las mismas."
python3 -I "$X/analisis.py" "$D" "$D/p1_filas.json" "$X/muestra_perdidas_revisada.csv" "$X/muestra_umbrales_revisada.csv" "$D/resultados.json"
cmp "$D/resultados.json" "$X/resultados.json" && echo "Resultados idénticos a los publicados."
