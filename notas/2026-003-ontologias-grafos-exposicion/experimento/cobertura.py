"""Verifica cada término del mapeo contra el fichero oficial del estándar y
calcula la cobertura de un esquema de referencia de grafo de exposición.

Uso: python -I cobertura.py <mapeo.csv> <carpeta_de_ficheros>
Ajuste: E (exacto) = 1, C (parcial) = 0,5, N (ninguno) = 0.
"""
import csv
import json
import pathlib
import sys
from collections import defaultdict

PESO = {"E": 1.0, "C": 0.5, "N": 0.0}


def main(mapeo, carpeta):
    carpeta = pathlib.Path(carpeta)
    filas = list(csv.DictReader(open(mapeo, encoding="utf-8")))
    cache, fallos = {}, []
    for f in filas:
        if f["ajuste"] == "N":
            continue
        p = carpeta / f["fichero"]
        if p not in cache:
            cache[p] = p.read_text(encoding="utf-8", errors="replace") if p.exists() else None
        txt = cache[p]
        if txt is None or f["evidencia"] not in txt:
            fallos.append(f"{f['estandar']} {f['termino']} ({f['fichero']})")
    est = sorted({f["estandar"] for f in filas})
    clases = ["entidad", "relacion", "propiedad"]
    tabla = defaultdict(dict)
    for e in est:
        for c in clases + ["total"]:
            sel = [f for f in filas if f["estandar"] == e and (c == "total" or f["clase"] == c)]
            tabla[e][c] = round(sum(PESO[f["ajuste"]] for f in sel) / len(sel), 2)
    # Unión: el mejor ajuste de cualquier estándar para cada concepto
    mejor = defaultdict(float)
    clase_de = {}
    for f in filas:
        mejor[f["concepto"]] = max(mejor[f["concepto"]], PESO[f["ajuste"]])
        clase_de[f["concepto"]] = f["clase"]
    union = {}
    for c in clases + ["total"]:
        sel = [k for k in mejor if c == "total" or clase_de[k] == c]
        union[c] = round(sum(mejor[k] for k in sel) / len(sel), 2)
    sin_exacto = sorted(k for k, v in mejor.items() if v < 1)
    res = {
        "terminos_verificados": sum(1 for f in filas if f["ajuste"] != "N") - len(fallos),
        "terminos_no_encontrados": fallos,
        "conceptos": {c: sum(1 for k in clase_de if clase_de[k] == c) for c in clases},
        "cobertura_por_estandar": tabla,
        "cobertura_union_de_estandares": union,
        "conceptos_sin_equivalente_exacto_en_ningun_estandar": sin_exacto,
    }
    print(json.dumps(res, indent=2, ensure_ascii=False))
    sys.exit(1 if fallos else 0)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
