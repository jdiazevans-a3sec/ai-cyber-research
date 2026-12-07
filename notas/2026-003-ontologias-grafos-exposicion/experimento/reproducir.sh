#!/usr/bin/env bash
# Descarga los ficheros oficiales de cada estándar y verifica el mapeo de la nota 2026-003.
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
D="$AQUI/../../../datos-descargados/2026-003"
mkdir -p "$D" && cd "$D"
S=https://raw.githubusercontent.com/oasis-open/cti-stix2-json-schemas/master/schemas
for o in attack-pattern campaign indicator threat-actor vulnerability infrastructure identity course-of-action incident; do curl -sSf -o "stix-$o.json" "$S/sdos/$o.json"; done
for o in relationship sighting; do curl -sSf -o "stix-$o.json" "$S/sros/$o.json"; done
for o in software user-account; do curl -sSf -o "stix-$o.json" "$S/observables/$o.json"; done
curl -sSf -o stix21.html https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html
O=https://schema.ocsf.io/api/1.6.0
curl -sSf -o ocsf-objects.json "$O/objects"
curl -sSf -o ocsf-classes.json "$O/classes"
for o in vulnerability user network_endpoint finding metadata; do curl -sSf -o "ocsf-obj-$o.json" "$O/objects/$o"; done
for c in detection_finding vulnerability_finding incident_finding; do curl -sSf -o "ocsf-cls-$c.json" "$O/classes/$c"; done
curl -sSf -o d3fend.json https://d3fend.mitre.org/ontologies/d3fend.json
curl -sSf -o uco-observable.ttl https://raw.githubusercontent.com/ucoProject/UCO/master/ontology/uco/observable/observable.ttl
curl -sSf -o uco-core.ttl https://raw.githubusercontent.com/ucoProject/UCO/master/ontology/uco/core/core.ttl
curl -sSf -o cyclonedx-1.6.json https://raw.githubusercontent.com/CycloneDX/specification/master/schema/bom-1.6.schema.json
python3 -I "$AQUI/cobertura.py" "$AQUI/mapeo.csv" .
