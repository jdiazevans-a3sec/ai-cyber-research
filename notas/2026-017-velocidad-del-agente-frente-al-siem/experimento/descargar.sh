#!/usr/bin/env bash
# Descarga las fuentes públicas de la nota 2026-017 en versiones fijadas (las mismas que la 2026-016).
#  - splunk/security_content (commit f6a6e42): detecciones ESCU y su programación por defecto.
#  - elastic/detection-rules (commit ac02ecf): reglas de Elastic.
# Unos 40 MB. Requiere git >= 2.36.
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

fijado escu    https://github.com/splunk/security_content  f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba '/detections/' '/schedules/'
fijado elastic https://github.com/elastic/detection-rules  ac02ecf0d4129ee9aacb4d547982ae06c8d5435a '/rules/'
echo "fuentes listas en $D"
