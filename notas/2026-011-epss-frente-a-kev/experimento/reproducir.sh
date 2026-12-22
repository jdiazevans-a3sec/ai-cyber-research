#!/usr/bin/env bash
# Reproduce las cifras de la nota 2026-011. Solo biblioteca estándar de Python 3.12+.
# Descarga ~1,1 GB de datos públicos (carpeta datos/, fuera del repositorio) y tarda unos 3 minutos.
set -euo pipefail
cd "$(dirname "$0")"
[ -f datos/kev.json ] || bash descargar.sh datos
python3 -I epss_kev.py datos/kev.json datos/semanal datos/vispera resultados.json
echo "resultados.json y resultados-altas.json regenerados"
