#!/usr/bin/env bash
# Descarga las fuentes públicas de la nota 2026-011 en las versiones exactas usadas.
#  - Catálogo KEV de CISA 2026.12.18 (espejo cisagov/kev-data, commit b1ef003).
#  - Fotos diarias de EPSS (FIRST / Empirical Security): un martes por semana desde
#    2023-03-07 y la víspera de cada alta en KEV. Unos 1,1 GB.
set -euo pipefail
D="$1"; mkdir -p "$D/semanal" "$D/vispera"; cd "$D"
curl -sSfL -o kev.json https://raw.githubusercontent.com/cisagov/kev-data/b1ef00331a9d0310564b42d15796615e02b73a28/known_exploited_vulnerabilities.json
echo "995789d1d2691cf7b98643f2a1bf927ad3aeb4bc507d8ffbdd6b7907c1268bd1  kev.json" | sha256sum -c --quiet
python3 -I - > semanal.txt <<'P'
import datetime as d
x = d.date(2023, 3, 7)
while x <= d.date(2026, 12, 21):
    print(x.isoformat()); x += d.timedelta(days=7)
P
python3 -I - kev.json > vispera.txt <<'P'
import datetime as d, json, sys
k = json.load(open(sys.argv[1]))["vulnerabilities"]
for f in sorted({(d.date.fromisoformat(v["dateAdded"]) - d.timedelta(days=1)).isoformat()
                 for v in k if v["dateAdded"] > "2023-03-07"}):
    print(f)
P
traer() {  # lista carpeta
  xargs -P 6 -I{} curl -sSfL -o "$2/epss-{}.csv.gz" "https://epss.empiricalsecurity.com/epss_scores-{}.csv.gz" < "$1"
}
traer semanal.txt semanal
traer vispera.txt vispera
echo "fotos semanales: $(ls semanal | wc -l)  vísperas: $(ls vispera | wc -l)"
