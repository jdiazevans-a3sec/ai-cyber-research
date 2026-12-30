"""Muestra de 20 bloqueos de Turla (2023) para revisar a mano (semilla 18).

Uso: python3 -I muestra.py <carpeta_evals> <salida.csv>
Para cada prueba bloqueada toma el primer paso bloqueado, en orden de paso, y saca 20 al azar.
"""
import csv
import glob
import json
import os
import random
import sys


def _orden(sub):
    return [int(p) if p.isdigit() else p for p in sub.split(".")]


def main(carpeta, salida):
    filas = []
    for f in sorted(glob.glob(os.path.join(carpeta, "*-turla.json"))):
        x = json.load(open(f, encoding="utf-8"))[0]["adversaries"][0]
        for t in (x.get("Protections") or {}).get("Protection_Tests", []):
            ss = sorted(t["Substeps"], key=lambda s: _orden(s["Substep"]))
            b = [s for s in ss if s["Protection_Type"] == "Blocked"]
            if b:
                filas.append([os.path.basename(f).split("-")[0], t["Test_Num"], b[0]["Substep"],
                              b[0]["Tactic"]["Tactic_Name"], b[0]["Technique"]["Technique_Id"]])
    random.seed(18)
    with open(salida, "w", newline="", encoding="utf-8") as o:
        w = csv.writer(o, lineterminator="\n")
        w.writerow(["producto", "prueba", "paso", "tactica", "tecnica"])
        w.writerows(random.sample(filas, 20))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
