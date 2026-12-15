#!/usr/bin/env bash
# Reproduce la nota 2026-007. Necesita Python 3.11+ y, para los vectores, fastembed==0.7.3 (descarga BAAI/bge-small-en-v1.5, ~130 MB).
# Los vectores tardan ~15 min en 4 núcleos de CPU.
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
D="$AQUI/../../../datos-descargados/2026-007"
mkdir -p "$D"
bash "$AQUI/descargar.sh" "$D/fuentes"
python3 -I "$AQUI/grafo.py" "$D/fuentes" "$D/grafo.json"
python3 -I "$AQUI/paginas.py" "$D/grafo.json" "$D/fragmentos.json"
python3 -m venv "$D/venv" && "$D/venv/bin/pip" install -q -r "$AQUI/requisitos.txt"
"$D/venv/bin/python" "$AQUI/embeber.py" "$D/fragmentos.json" "$D/emb.npy"
python3 -I "$AQUI/preguntas.py" "$D/grafo.json" "$AQUI/preguntas.json"
"$D/venv/bin/python" "$AQUI/evaluar.py" "$D/grafo.json" "$D/fragmentos.json" "$D/emb.npy" "$AQUI/preguntas.json" "$AQUI/evaluacion.json"
python3 -I "$AQUI/resumir.py" "$AQUI/evaluacion.json" "$AQUI/resultados.json"
