"""Pruebas de validez del COI: sensibilidad, discriminación, juego, llegada escalonada y ruido."""
import json, os, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import simular as S

def spearman(a, b):
    def rangos(x):
        o = sorted(range(len(x)), key=lambda i: x[i]); r = [0] * len(x); i = 0
        while i < len(o):
            j = i
            while j + 1 < len(o) and x[o[j + 1]] == x[o[i]]: j += 1
            for k in range(i, j + 1): r[o[k]] = (i + j) / 2
            i = j + 1
        return r
    ra, rb = rangos(a), rangos(b)
    ma, mb = statistics.mean(ra), statistics.mean(rb)
    num = sum((x - ma) * (y - mb) for x, y in zip(ra, rb))
    den = (sum((x - ma) ** 2 for x in ra) * sum((y - mb) ** 2 for y in rb)) ** .5
    return num / den if den else float("nan")

CFG = {
    "sin_acuerdo": dict(acordado_desde=None, firmes_desde=None, medicion="todo", ruido=False, n=50),
    "acuerdo_s8": dict(acordado_desde=8, firmes_desde=10, medicion="todo", ruido=False, n=50),
    "acuerdo_s8_escalonada": dict(acordado_desde=8, firmes_desde=10, medicion="escalonada", ruido=False, n=50),
}
R = {"configuraciones": {k: {kk: vv for kk, vv in v.items()} for k, v in CFG.items()}}

# 1. Sensibilidad y discriminación
sens = {}
for nombre, cfg in CFG.items():
    sens[nombre] = {}
    for tipo in ("transforma", "estancado", "degrada"):
        f = S.serie(tipo, cfg)
        P = [r["postura"] for r in f]; I = [r["coi"] if r["coi"] is not None else 0 for r in f]
        sens[nombre][tipo] = {
            "postura_ini": round(P[0], 1), "postura_fin": round(P[-1], 1),
            "coi_ini": I[0], "coi_fin": I[-1], "coi_min": min(I), "coi_max": max(I),
            "spearman": None if tipo == "estancado" else round(spearman(P, I), 3),
            "semanas_coi_igual_25": sum(1 for x in I if x == 25.0),
            "spearman_desde_s10": None if tipo == "estancado" else round(spearman(P[10:], I[10:]), 3),
        }
R["sensibilidad"] = sens

# 1b. Variantes propuestas frente a la de referencia
var = {}
for nombre in ("sin_acuerdo", "acuerdo_s8_escalonada"):
    var[nombre] = {}
    for v in ("referencia", "ausente_cero", "continuo"):
        var[nombre][v] = {}
        for tipo in ("transforma", "estancado", "degrada"):
            f = S.serie(tipo, CFG[nombre], "todo", v)
            P = [r["postura"] for r in f]; I = [r["coi"] if r["coi"] is not None else 0 for r in f]
            var[nombre][v][tipo] = {"coi_ini": round(I[0], 2), "coi_fin": round(I[-1], 2),
                                    "spearman": None if tipo == "estancado" else round(spearman(P, I), 3)}
R["variantes"] = var

# 2. Juego: enviar solo el mejor ODM por componente
juego = {}
for nombre in ("sin_acuerdo", "acuerdo_s8"):
    cfg = CFG[nombre]; juego[nombre] = {}
    for tipo in ("transforma", "estancado", "degrada"):
        out = {}
        for var in ("referencia", "ausente_cero", "continuo"):
            a = S.serie(tipo, cfg, "todo", var); b = S.serie(tipo, cfg, "selectivo", var)
            d = [(y["coi"] or 0) - (x["coi"] or 0) for x, y in zip(a, b)]
            out[var] = {"ganancia_media": round(statistics.mean(d), 2), "ganancia_max": round(max(d), 2),
                        "cobertura_selectivo_media": round(statistics.mean(y["cobertura"] for y in b), 3)}
        juego[nombre][tipo] = out
R["juego"] = juego

# 3. Llegada escalonada: medir más ODM, ¿sube o baja el índice?
f = S.serie("estancado", CFG["acuerdo_s8_escalonada"])
saltos = []
for a, b in zip(f, f[1:]):
    nuevos = sorted(set(b["niveles"]) - set(a["niveles"]))
    if nuevos and a["coi"] is not None and b["coi"] != a["coi"]:
        saltos.append({"semana": b["t"], "nuevos": nuevos, "coi_antes": a["coi"], "coi_despues": b["coi"],
                       "postura": round(b["postura"], 1)})
R["llegada_escalonada_estancado"] = saltos

# 4. Ruido de muestreo con postura constante cerca de los umbrales (q = 0,9)
ruido = {}
for n in (10, 30, 200):
    cambios, desv, rango = [], [], []
    for sem in range(200):
        f = S.serie("fijo:0.9", dict(CFG["acuerdo_s8"], ruido=True, n=n), semilla=S.SEMILLA + sem)
        I = [r["coi"] for r in f[12:]]
        cambios.append(sum(1 for x, y in zip(I, I[1:]) if x != y)); desv.append(statistics.pstdev(I)); rango.append(max(I) - min(I))
    ruido[n] = {"cambios_semana_a_semana_mediana": statistics.median(cambios), "semanas": 39,
                "desviacion_coi_mediana": round(statistics.median(desv), 2), "rango_coi_mediana": round(statistics.median(rango), 2)}
R["ruido_q090"] = ruido

# 5. Clases de equivalencia: rango del valor principal que da el mismo nivel
eq = {}
for i in range(1, 14):
    niv = {}
    for k in range(0, 101):
        q = k / 100
        n_sin = S.nivel(i, q, {"defs": S.definiciones(False), "acordado": False}, None)
        n_con = S.nivel(i, q, {"defs": S.definiciones(True), "acordado": True}, None)
        niv.setdefault(("sin", n_sin), []).append(q); niv.setdefault(("con", n_con), []).append(q)
    eq[i] = {f"{a}_L{b}": [min(v), max(v)] for (a, b), v in sorted(niv.items())}
R["equivalencia_por_q"] = eq

json.dump(R, open(sys.argv[1] if len(sys.argv) > 1 else "resultados.json", "w"), indent=1, ensure_ascii=False)
