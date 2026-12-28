#!/usr/bin/env bash
# Descarga las dos fuentes públicas de la nota 2026-014 en versiones fijadas.
#  - Avisos ICS de CISA en CSAF, TLP:WHITE (cisagov/CSAF, commit e3f8515; el mismo que la nota 2026-013).
#  - Catálogo KEV de CISA 2026.12.18 (espejo cisagov/kev-data, commit b1ef003; el mismo que la nota 2026-011).
set -euo pipefail
D="$1"; mkdir -p "$D"
if [ ! -d "$D/csaf/.git" ]; then
  git init -q "$D/csaf"
  git -C "$D/csaf" remote add origin https://github.com/cisagov/CSAF.git
  git -C "$D/csaf" sparse-checkout set --no-cone '/csaf_files/OT/white/*/*.json'
  git -C "$D/csaf" fetch -q --depth 1 --filter=blob:none origin e3f8515adfc82c60adce58569b7b040abf3411a7
  git -C "$D/csaf" checkout -q FETCH_HEAD
fi
curl -sSfL -o "$D/kev.json" https://raw.githubusercontent.com/cisagov/kev-data/b1ef00331a9d0310564b42d15796615e02b73a28/known_exploited_vulnerabilities.json
echo "995789d1d2691cf7b98643f2a1bf927ad3aeb4bc507d8ffbdd6b7907c1268bd1  $D/kev.json" | sha256sum -c --quiet
