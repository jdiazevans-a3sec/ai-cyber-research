#!/usr/bin/env bash
# Descarga las cuatro fuentes públicas en las versiones exactas de la nota.
set -euo pipefail
D="$1"; mkdir -p "$D"; cd "$D"
traer() {  # repo commit carpeta
  rm -rf "$3"; git init -q "$3"; git -C "$3" fetch -q --depth 1 "https://github.com/$1" "$2"; git -C "$3" checkout -q FETCH_HEAD
}
traer SigmaHQ/sigma 552f3fee420ef232a8e5790c4fae591847e32347 sigma                   # r2026-07-01
traer splunk/security_content e8453b229a2da738a44989c81d0e7268d5f24b8d escu        # v6.12.0
traer elastic/detection-rules 3588ec2f0b6bf06a270f85045c054caf0953cd36 elastic     # main, 2026-12-16
curl -sSfL -o enterprise-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json
echo "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5  enterprise-attack.json" | sha256sum -c --quiet
