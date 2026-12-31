#!/usr/bin/env bash
# Descarga el historial de git de las fuentes públicas de la nota 2026-020, sin el contenido de los ficheros
# (solo commits y árboles; unos 80 MB). Requiere git >= 2.36.
#  - SigmaHQ/sigma (commit 7421f5e), splunk/security_content (f6a6e42), elastic/detection-rules (ac02ecf).
set -euo pipefail
D="$1"; mkdir -p "$D"; cd "$D"
while read -r repo c; do
  n=$(basename "$repo")
  [ -d "$n/.git" ] || git clone -q --filter=blob:none --no-checkout "https://github.com/$repo" "$n"
  git -C "$n" cat-file -e "$c^{commit}" 2>/dev/null || git -C "$n" fetch -q --filter=blob:none origin "$c"
done <<'L'
SigmaHQ/sigma 7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8
splunk/security_content f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba
elastic/detection-rules ac02ecf0d4129ee9aacb4d547982ae06c8d5435a
L
echo "fuentes listas en $D"
