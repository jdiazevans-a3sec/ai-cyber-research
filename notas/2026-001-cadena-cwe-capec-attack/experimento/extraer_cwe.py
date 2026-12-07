"""Extrae las CWE de registros CVE JSON 5 (CVE List) a un CSV cveID,cwes.

Uso: python -I extraer_cwe.py <carpeta_json> <salida.csv>
Lee problemTypes del contenedor CNA y de los ADP.
"""
import csv
import json
import pathlib
import re
import sys


def main(carpeta, salida):
    with open(salida, "w", newline="", encoding="utf-8") as out:
        w = csv.writer(out)
        w.writerow(["cveID", "cwes"])
        for p in sorted(pathlib.Path(carpeta).glob("*.json")):
            try:
                d = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            cont = d.get("containers", {})
            cwes = set()
            for bloque in [cont.get("cna", {})] + cont.get("adp", []):
                for pt in bloque.get("problemTypes", []):
                    for de in pt.get("descriptions", []):
                        m = de.get("cweId") or (re.search(r"CWE-\d+", de.get("description", "")) or [None])[0]
                        if m:
                            cwes.add(m)
            w.writerow([d["cveMetadata"]["cveId"], ",".join(sorted(cwes))])


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
