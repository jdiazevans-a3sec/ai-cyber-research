#!/usr/bin/env bash
# Descarga las fuentes de TI de la parte B (unos 820 MB) y las resume a una línea por CVE o aviso.
#  - MSRC: documentos CVRF mensuales 2020-01 a 2026-12 (api.msrc.microsoft.com, descargados el 2026-12-28).
#  - Red Hat: archivo VEX CSAF del 2026-12-27 (security.access.redhat.com). Red Hat publica un
#    archivo nuevo cada día y puede retirar los viejos; huella sha256 abajo.
#  - Cisco: avisos CSAF de 2020 a 2026 (www.cisco.com/.well-known/csaf/).
# El MSRC y Cisco actualizan sus documentos: las huellas de huellas/ dicen si lo descargado es lo
# mismo que se usó en la nota. Necesita curl, zstd y Python 3.12.
set -euo pipefail
D="$1"; mkdir -p "$D/msrc" "$D/cisco"
for y in 2020 2021 2022 2023 2024 2025 2026; do
  for m in Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec; do
    [ -s "$D/msrc/$y-$m.json" ] || curl -sSfL -H 'Accept: application/json' -o "$D/msrc/$y-$m.json" "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/$y-$m"
  done
done
(cd "$D/msrc" && sha256sum -c --quiet "$OLDPWD/huellas/msrc_sha256.txt") || echo "aviso: algún documento del MSRC ha cambiado desde el 2026-12-28"
RH=csaf_vex_2026-12-27.tar.zst
[ -s "$D/$RH" ] || curl -sSfL -o "$D/$RH" "https://security.access.redhat.com/data/csaf/v2/vex/$RH"
echo "0b41df6b48f3468ea66b0c8592671d1b800f485b563c26d7c48c6af2c4eb2b23  $D/$RH" | sha256sum -c --quiet
cut -c67- huellas/cisco_sha256.txt | sed 's#_#/#' | while read -r f; do
  p="$D/cisco/${f/\//_}"
  [ -s "$p" ] || curl -sSfL -o "$p" "https://www.cisco.com/.well-known/csaf/$f"
done
(cd "$D/cisco" && sha256sum -c --quiet "$OLDPWD/huellas/cisco_sha256.txt") || echo "aviso: algún aviso de Cisco ha cambiado desde el 2026-12-28"
python3 -I resumir_msrc.py "$D/msrc" "$D/ms.jsonl"
zstd -dc "$D/$RH" | python3 -I resumir_redhat.py - "$D/rh.jsonl"
python3 -I resumir_cisco.py "$D/cisco" "$D/cisco.jsonl"
