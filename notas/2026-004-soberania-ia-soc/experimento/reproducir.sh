#!/usr/bin/env bash
# Descarga cinco conjuntos de OTRF Security-Datasets (licencia MIT) y ejecuta el experimento de la nota 2026-004.
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
D="$AQUI/../../../datos-descargados/2026-004"
mkdir -p "$D" && cd "$D"
B=https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows
for p in credential_access/host/empire_mimikatz_logonpasswords.zip lateral_movement/host/empire_psremoting_stager.zip execution/host/empire_launcher_vbs.zip persistence/host/empire_schtasks_creation_standard_user.zip lateral_movement/host/covenant_wmi_remote_event_subscription_ActiveScriptEventConsumers.zip; do
  f=$(basename "$p"); [ -s "$f" ] || curl -sSf -o "$f" "$B/$p"; unzip -o -q "$f" -d "${f%.zip}"
done
python3 -I "$AQUI/seudonimizar.py" $(find . -name '*.json' | sort)
