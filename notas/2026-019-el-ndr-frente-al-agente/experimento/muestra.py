"""Muestra de 20 reglas activas de ET Open para revisar a mano la clasificación (semilla 19).

Uso: python3 -I muestra.py <carpeta_rules> <salida.csv>
"""
import csv
import random
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ndr  # noqa: E402


def main(carpeta, salida):
    filas = []
    for _, activa, cab, ops in ndr.leer(carpeta):
        if activa:
            r = ndr.clasificar(cab, ops)
            d = dict(ops)
            filas.append([d.get("sid", ""), r["proto"], r["anclaje"], "sí" if r["visible"] else "no"])
    random.seed(19)
    with open(salida, "w", newline="", encoding="utf-8") as o:
        w = csv.writer(o, lineterminator="\n")
        w.writerow(["sid", "protocolo", "anclaje", "visible_con_tls"])
        w.writerows(random.sample(filas, 20))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
