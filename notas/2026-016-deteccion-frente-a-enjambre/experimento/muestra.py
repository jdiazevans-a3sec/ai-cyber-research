"""Muestras para la revisión a mano: 20 pérdidas de detección de la parte 1 (semilla 16) y dos tandas de
20 reglas de umbral (semillas 16 y 161, la segunda sin repetir la primera)."""
import csv, json, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analisis as AN
import atomicos as A
import parte1 as P
import umbrales as U


def main(dir_datos, filas_json, salida1, salida2):
    D = json.load(open(filas_json))
    R, F = D["reglas"], D["pruebas"]
    rs, _ = P.reglas(os.path.join(dir_datos, "sigma"))
    arnes = AN.reglas_de_arnes(rs)
    base = lambda t: t.split(".")[0]
    perdidas = []
    for f in F:
        tb = base(f["tecnica"])
        esp = {r for r in f["original"] if r not in arnes and any(base(x) == tb for x in R[r]["tecnicas"])}
        for m in A.MUTACIONES[1:-1]:
            for r in sorted(esp - set(f[m])):
                perdidas.append((f["guid"], f["tecnica"], f["plataforma"], m, r, R[r]["titulo"]))
    rnd = random.Random(16)
    with open(salida1, "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["guid", "tecnica", "plataforma", "variante", "regla_id", "regla"])
        for x in sorted(rnd.sample(perdidas, 20)):
            w.writerow(x)
    us = U.escu(os.path.join(dir_datos, "escu")) + U.elastic(os.path.join(dir_datos, "elastic"))
    t1 = random.Random(16).sample(us, 20)
    vistos = {r["id"] for r in t1}
    t2 = random.Random(161).sample([r for r in us if r["id"] not in vistos], 20)
    with open(salida2, "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["tanda", "fuente", "id", "nombre", "umbral", "clave", "clase"])
        for n, t in ((1, t1), (2, t2)):
            for r in sorted(t, key=lambda r: (r["fuente"], r["id"])):
                w.writerow([n, r["fuente"], r["id"], r["nombre"], r["umbral"], " ".join(r["clave"]), r["clase"]])
    print(len(perdidas), "pérdidas;", len(us), "reglas de umbral")


if __name__ == "__main__":
    main(*sys.argv[1:])
