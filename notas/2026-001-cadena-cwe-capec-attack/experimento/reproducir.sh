#!/usr/bin/env bash
# Descarga los datos públicos y ejecuta el experimento de la nota 2026-001.
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
D="$AQUI/../../../datos-descargados/2026-001"
mkdir -p "$D/cve"
cd "$D"
curl -sSfL -o kev.csv https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.csv
curl -sSfL -o cwe.zip https://cwe.mitre.org/data/csv/1000.csv.zip && unzip -o -q cwe.zip -d cwe
curl -sSfL -o capec.zip https://capec.mitre.org/data/csv/1000.csv.zip && unzip -o -q capec.zip -d capec
curl -sSfL -o ctid.csv "https://raw.githubusercontent.com/center-for-threat-informed-defense/attack_to_cve/master/Att%26ckToCveMappings.csv"
sha256sum kev.csv cwe/1000.csv capec/1000.csv ctid.csv
tail -n +2 ctid.csv | cut -d, -f1 | tr -d '\r' | sed 's/^\xEF\xBB\xBF//' | sort -u > ctid_cves.txt
while read -r c; do
  y=$(echo "$c" | cut -d- -f2); n=$(echo "$c" | cut -d- -f3); b="$((10#$n / 1000))xxx"
  [ -s "cve/$c.json" ] || curl -sSf -o "cve/$c.json" "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/$y/$b/$c.json" || true
done < ctid_cves.txt
python3 -I "$AQUI/extraer_cwe.py" cve ctid_cwe.csv
python3 -I "$AQUI/cadena.py" kev.csv cwe/1000.csv capec/1000.csv ctid.csv ctid_cwe.csv
