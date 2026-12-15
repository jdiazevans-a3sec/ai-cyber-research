#!/usr/bin/env bash
# Descarga las cuatro fuentes públicas con versión fijada y comprueba su SHA-256.
# KEV no publica versiones fijas: si su huella cambia se avisa (los resultados pueden variar en las preguntas de tiempo y cadena).
set -euo pipefail
D="$1"; mkdir -p "$D"; cd "$D"
curl -sSfL -o enterprise-attack.json https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json
curl -sSfL -o cwe.zip https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip
curl -sSfL -o capec.xml https://capec.mitre.org/data/xml/capec_v3.9.xml
curl -sSfL -o kev.json https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
sha256sum -c --quiet <<'H' || echo "AVISO: alguna huella difiere de la instantánea de la nota (KEV 2026.12.11)."
539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5  enterprise-attack.json
bcda44c9abf61ff977f50c3c6649eea5a97a7b0626b0396c2c3ec4bfb973a3dc  cwe.zip
70279a2dff0cb0ad79e546adb07828335a704ad5210e047e09e986172fc9e34d  capec.xml
efe803f6ad8c0da7e5989c87c658b3ebc656f59d9b9bbc47e84506ddfc232c22  kev.json
H
