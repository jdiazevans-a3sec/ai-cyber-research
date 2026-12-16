"""Muestra de 40 pares (grupo, sector) para comprobar a mano la extracción de sectores. Semilla 7, posterior al ajuste.

El juicio (columna «correcto») lo hizo el asistente de IA leyendo el contexto y el autor lo aceptó. Solo dos pares
se juzgaron incorrectos: el sector sale de una frase que no describe a la víctima.
"""
import csv, json, random, re, sys, importlib.util
spec = importlib.util.spec_from_file_location("s", __file__.replace("muestra_sectores.py", "sectores.py"))
s = importlib.util.module_from_spec(spec); spec.loader.exec_module(s)
INCORRECTOS = {("FIN5", "financiero"): "roba datos de tarjetas; sus víctimas son comercio y hostelería",
               ("HAFNIUM", "tecnologia"): "«software en la nube» es su vector de entrada, no el sector atacado"}
O = json.load(open(sys.argv[1]))["objects"]
G = [o for o in O if o["type"] == "intrusion-set" and not o.get("revoked") and not o.get("x_mitre_deprecated")]
pares = []
for g in G:
    d = s.depurar(s.limpiar(g.get("description", "")).lower())
    for k, p in s.SECT.items():
        m = re.search(p, d)
        if m: pares.append((g["name"], k, d[max(0, m.start() - 70):m.end() + 40].replace("\n", " ")))
random.seed(7)
w = csv.writer(open(sys.argv[2], "w", newline="", encoding="utf-8"))
w.writerow(["grupo", "sector", "contexto", "correcto", "motivo"])
ok = 0
for n, k, c in random.sample(pares, 40):
    mal = INCORRECTOS.get((n, k)); ok += not mal
    w.writerow([n, k, c, "no" if mal else "si", mal or ""])
print(f"{len(pares)} pares; muestra 40; correctos {ok}")
