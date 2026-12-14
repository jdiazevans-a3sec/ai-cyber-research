#!/usr/bin/env bash
# Reproduce la nota 2026-006. Ningún paso instala ni ejecuta un servidor MCP: solo se leen manifiestos públicos y código publicado.
# OJO: el registro es un servicio vivo; una descarga nueva es otra instantánea (la de la nota es del 2026-12-14).
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
D="$AQUI/../../../datos-descargados/2026-006"
mkdir -p "$D"
python3 -I "$AQUI/descargar_smithery.py" "$D/registro"                 # corpus A: manifiestos del registro público
python3 -I "$AQUI/analizar.py" "$D/registro" "$AQUI/rasgos.json"
python3 -I "$AQUI/validar.py" "$AQUI/etiquetas_ajuste.csv" "$AQUI/rasgos.json" "$AQUI/validacion_ajuste.json"
python3 -I "$AQUI/validar.py" "$AQUI/etiquetas_prueba.csv" "$AQUI/rasgos.json" "$AQUI/validacion_prueba.json"
python3 -I "$AQUI/bajar_paquetes.py" "$AQUI/paquetes.json" "$D/paquetes"  # corpus B: código publicado, verificado por hash, sin instalar
python3 -I "$AQUI/anotaciones_estaticas.py" "$AQUI/paquetes.json" "$D/paquetes" "$AQUI/anotaciones_paquetes.json"
python3 -I "$AQUI/resumir.py" "$AQUI/rasgos.json" "$AQUI/anotaciones_paquetes.json" "$AQUI/validacion_prueba.json" "$AQUI/resultados.json" "$AQUI/etiquetas_ajuste.csv" "$AQUI/etiquetas_prueba.csv"
