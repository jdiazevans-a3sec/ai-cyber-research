#!/usr/bin/env bash
# Reproduce la nota 2026-012. Python 3.12+. Crea dos entornos (los clientes piden versiones
# incompatibles del SDK de MCP), descarga Loghub y tarda unos 8 minutos: varios clientes
# esperan los 45 s del caso tiempo_agotado. Los tiempos medidos varían unas décimas entre
# ejecuciones; las lecturas, los recuentos y la simulación salen idénticos.
set -euo pipefail
cd "$(dirname "$0")"
[ -d .venv-a ] || { python3 -m venv .venv-a && .venv-a/bin/pip install -q -r requisitos-a.txt; }
[ -d .venv-b ] || { python3 -m venv .venv-b && .venv-b/bin/pip install -q -r requisitos-b.txt; }
A=.venv-a/bin/python
.venv-a/bin/python sondear.py sdk langchain openai_agents llamaindex smolagents > sondeo-a.json
SERVIDOR_PY="$PWD/$A" .venv-b/bin/python sondear.py pydantic_ai > sondeo-b.json
CONTRATO=1 .venv-a/bin/python sondear.py sdk langchain openai_agents llamaindex smolagents > sondeo-contrato-a.json
CONTRATO=1 SERVIDOR_PY="$PWD/$A" .venv-b/bin/python sondear.py pydantic_ai > sondeo-contrato-b.json
python3 -I lectura.py sondeo-a.json sondeo-b.json -- sondeo-contrato-a.json sondeo-contrato-b.json > lectura.json
[ -d datos ] || bash descargar.sh datos
python3 -I registros.py datos registros.json
python3 -I simular.py simulacion.json
echo "listo"
