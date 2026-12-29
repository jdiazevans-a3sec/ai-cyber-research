#!/usr/bin/env bash
# Descarga las fuentes públicas de la nota 2026-016 en versiones fijadas (solo las carpetas que se leen).
#  - SigmaHQ/sigma (commit 7e5653f): reglas Sigma.
#  - redcanaryco/atomic-red-team (commit a0e3f9b): definiciones de las pruebas (atomics/T*/T*.yaml). No se ejecuta nada.
#  - splunk/security_content (commit f6a6e42): detecciones ESCU.
#  - elastic/detection-rules (commit ac02ecf): reglas de Elastic.
#  - mitre-atlas/atlas-data (commit 779ecb9): matriz ATLAS.
# Unos 80 MB. Requiere git >= 2.36.
set -euo pipefail
D="$1"; mkdir -p "$D"; cd "$D"

fijado() {  # dir url commit patrón...
  local d="$1" u="$2" c="$3"; shift 3
  [ -d "$d/.git" ] || { git init -q "$d"; git -C "$d" remote add origin "$u"; }
  git -C "$d" sparse-checkout set --no-cone "$@"
  git -C "$d" fetch -q --depth 1 --filter=blob:none origin "$c"
  git -C "$d" -c advice.detachedHead=false checkout -q "$c"
  test "$(git -C "$d" rev-parse HEAD)" = "$c"
}

fijado sigma   https://github.com/SigmaHQ/sigma                7e5653f48a85fd2e12f79f2ead7451776e49dce0 '/rules*/'
fijado atomic  https://github.com/redcanaryco/atomic-red-team  a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6 '/atomics/T*/T*.yaml'
fijado escu    https://github.com/splunk/security_content      f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba '/detections/'
fijado elastic https://github.com/elastic/detection-rules      ac02ecf0d4129ee9aacb4d547982ae06c8d5435a '/rules/'
fijado atlas   https://github.com/mitre-atlas/atlas-data       779ecb9dfec0bf7f1642e64d6e68196a326c69c8 '/dist/ATLAS.yaml'
echo "fuentes listas en $D"
