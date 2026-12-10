#!/usr/bin/env bash
# Reproduce la nota 2026-005: descarga los 100 paquetes de corpus.json (versiones y sha256 fijados),
# hace el inventario con las dos técnicas, mide, valida con la muestra etiquetada y genera el CBOM.
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
D="$AQUI/../../../datos-descargados/2026-005"
mkdir -p "$D/out"
python3 -I "$AQUI/descargar.py" "$AQUI/corpus.json" "$D/descargas" "$D/src"
python3 -I "$AQUI/inventario.py" "$D/src" "$AQUI/corpus.json" "$D/out"
python3 -I "$AQUI/medir.py" "$D/out/hallazgos.json" "$AQUI/corpus.json" "$AQUI/resultados.json"
python3 -I "$AQUI/validar.py" "$D/out/hallazgos.json" "$AQUI/etiquetas.csv" "$AQUI/validacion.json"
python3 -I "$AQUI/cbom.py" "$D/out/hallazgos.json" "$AQUI/corpus.json" "$AQUI/cbom.json" "$AQUI/prioridad.csv"
