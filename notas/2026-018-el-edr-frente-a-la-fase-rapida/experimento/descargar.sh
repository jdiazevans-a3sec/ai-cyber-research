#!/usr/bin/env bash
# Descarga las fuentes públicas de la nota 2026-018.
#  - elastic/protections-artifacts (commit d9ef7f6): reglas de comportamiento de Elastic Defend.
#  - Resultados públicos de las evaluaciones ATT&CK de MITRE (evals.mitre.org/api/results) de Turla (2023),
#    Enterprise 2024 y Enterprise 2025, para los productos de evals_lista.txt. La API no versiona los
#    datos: se comprueban contra las huellas sha256 de huellas_evals.txt, tomadas el 2026-12-30.
# Unos 20 MB. Requiere git >= 2.36, curl y sha256sum (o shasum).
set -euo pipefail
X="$(cd "$(dirname "$0")" && pwd)"; D="$1"; mkdir -p "$D/evals"; cd "$D"
C=d9ef7f6763e0ce52015f7b8ec398fd4e31697000
[ -d pa/.git ] || { git init -q pa; git -C pa remote add origin https://github.com/elastic/protections-artifacts; }
git -C pa sparse-checkout set --no-cone '/behavior/'
git -C pa fetch -q --depth 1 --filter=blob:none origin "$C"
git -C pa -c advice.detachedHead=false checkout -q "$C"
test "$(git -C pa rev-parse HEAD)" = "$C"
while read -r p a; do
  f="evals/$p-$a.json"
  [ -s "$f" ] || curl -sfL -m 120 "https://evals.mitre.org/api/results/?participant=$p&adversary=$a" -o "$f"
done < "$X/evals_lista.txt"
S=$(command -v sha256sum || echo "shasum -a 256")
(cd evals && $S -c --quiet "$X/huellas_evals.txt") \
  || echo "AVISO: MITRE ha cambiado algún resultado desde el 2026-12-30; las cifras pueden diferir."
echo "fuentes listas en $D"
