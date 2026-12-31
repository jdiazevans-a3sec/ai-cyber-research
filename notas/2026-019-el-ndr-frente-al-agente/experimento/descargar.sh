#!/usr/bin/env bash
# Descarga las fuentes públicas de la nota 2026-019.
#  - ET Open para Suricata 7.0.3 (rules.emergingthreats.net), versión 11367 del 2026-12-30. ET Open no
#    versiona sus descargas: se comprueba la huella sha256 tomada el 2026-12-31 y se avisa si ha cambiado.
#  - Scripts de Zeek (zeek/zeek, commit 13366d6), solo la carpeta scripts/.
# Unos 10 MB. Requiere git >= 2.36, curl, tar y sha256sum (o shasum).
set -euo pipefail
D="$1"; mkdir -p "$D"; cd "$D"
H=8a34547eddb20d44a5c20c55edd02ac3cf6d0b06079d7fd3e6c268fcf1249175
[ -s et.tgz ] || curl -sfL -m 300 https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz -o et.tgz
S=$( (command -v sha256sum >/dev/null && sha256sum et.tgz || shasum -a 256 et.tgz) | cut -d' ' -f1)
[ "$S" = "$H" ] || echo "AVISO: ET Open ha cambiado desde el 2026-12-31 (huella $S); las cifras pueden diferir."
rm -rf et && mkdir et && tar xzf et.tgz -C et
C=13366d62d5eff903623ccc9bd00491f438098b85
[ -d zeek/.git ] || { git init -q zeek; git -C zeek remote add origin https://github.com/zeek/zeek; }
git -C zeek sparse-checkout set --no-cone '/scripts/'
git -C zeek fetch -q --depth 1 --filter=blob:none origin "$C"
git -C zeek -c advice.detachedHead=false checkout -q "$C"
test "$(git -C zeek rev-parse HEAD)" = "$C"
echo "fuentes listas en $D"
