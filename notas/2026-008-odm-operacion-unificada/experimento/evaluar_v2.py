"""Versión 0.2 de la nota: las mismas pruebas sobre el marco revisado (14 ODM, COI v5),
más dos nuevas: el techo que imponen los umbrales provisionales y el efecto de «no aplica»
en una organización con pocos incidentes críticos."""
import json, math, os, random, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import coi_v5 as V
import simular as S
from evaluar import spearman, CFG

def metricas(i, q):
    c = lambda x: max(0.0, min(1.0, x))
    if i == 1:
        m = S.logi(720, 2, q); return m, {"p90_h": 3 * m, "mediana_h_tier01": m, "remediacion_autonoma": q > .95}
    if i == 2:
        v = S.logi(90, .5, q)
        return v, {"ventana_d_tier0": .7 * v, "ventana_d_resto": 2 * v, "exposicion_conocida_explotada": .3 * (1 - q),
                   "divergencia_exposiciones": .01 * (1 - q), "remediacion_autonoma": q > .95}
    if i == 14:
        return .3 * (1 - q), {"correccion_propuesta": q > .97}
    if i == 15:
        return c(.8 + .2 * q), {"correccion_propuesta": q > .97}
    return S.metricas(i, q)

FRACCION = {3, 5, 8, 9, 12, 13, 14, 15}

def objetivo(i):
    d = V.DEFS[i]
    return next(u for clave, op, u in d.l3 if clave == d.principal)

def valor(i, q, cfg, rng):
    v, aux = metricas(i, q)
    if cfg.get("ruido"):
        v = (sum(rng.random() < v for _ in range(cfg["n"])) / cfg["n"]) if i in FRACCION else (
            v * math.exp(rng.gauss(0, .3)) if i in {1, 2, 11} else v)
    return v, aux

def puntos(i, q, cfg, acordado, rng, continuo):
    v, aux = valor(i, q, cfg, rng)
    n = V.nivel(i, v, 10, aux, objetivo(i) if acordado else None)
    if not continuo or n >= 3:
        return n
    u = objetivo(i)
    if V.DEFS[i].menor_es_mejor:
        p = 1.0 if v <= u else max(0.0, 1 - math.log(max(v, 1e-9) / u) / math.log(10))
    else:
        p = min(1.0, v / u)
    return ("c", min(49.99, 50 * p))

def postura(qs):
    comp = {}
    for i, q in qs.items():
        comp.setdefault(V.COMPONENTE[i], []).append(q)
    return 100 * sum(S.R.PESOS[c] * sum(v) / len(v) for c, v in comp.items())

def poisson(rng, lam):
    k, p, L = 0, 1.0, math.exp(-lam)
    while True:
        p *= rng.random()
        if p <= L:
            return k
        k += 1

def serie(tipo, cfg, estrategia="todo", semilla=S.SEMILLA, lam=None, regla="no_aplica", continuo=False):
    """regla: «no_aplica» (v6: sin incidentes críticos, 6 y 11 no aplican y el 14 queda sin
    medir), «no_aplica_14» (propuesta: el 14 tampoco aplica) o «ausente» (sin la regla)."""
    rng = random.Random(semilla); rinc = random.Random(semilla + 1)
    filas = []
    for t in range(S.SEMANAS):
        qs = {i: S.trayectoria(tipo, i, t) for i in V.ODM}
        acordado = cfg["acordado_desde"] is not None and t >= cfg["acordado_desde"]
        inc = poisson(rinc, lam) if lam is not None else 1
        sin_inc = {6, 11, 14} if inc == 0 else set()
        fuera = set()
        if inc == 0 and regla in ("no_aplica", "no_aplica_14"):
            fuera = set(V.NO_APLICA_SIN_INCIDENTES) | ({14} if regla == "no_aplica_14" else set())
        niveles = {}
        for i in V.ODM:
            if t < S.medible_desde(i, cfg["medicion"]) or i in sin_inc:
                continue
            n = puntos(i, qs[i], cfg, acordado, rng, continuo)
            if isinstance(n, tuple) or n >= 2:
                niveles[i] = n
        if estrategia == "selectivo":
            mejor = {}
            for i, n in niveles.items():
                c = V.COMPONENTE[i]; val = n[1] if isinstance(n, tuple) else V.PUNTOS[n]
                if c not in mejor or val > mejor[c][1]:
                    mejor[c] = (i, val)
            niveles = {i: niveles[i] for i, _ in mejor.values()}
        if continuo:
            comp = {}
            for o, c in V.COMPONENTE.items():
                if o in fuera:
                    continue
                n = niveles.get(o)
                comp.setdefault(c, []).append(0.0 if n is None else (n[1] if isinstance(n, tuple) else V.PUNTOS[n]))
            total = round(sum(S.R.PESOS[c] * sum(v) / len(v) for c, v in comp.items()) / sum(S.R.PESOS[c] for c in comp), 2)
        else:
            total = V.coi(niveles, fuera)
        filas.append({"t": t, "postura": postura(qs), "coi": total, "niveles": niveles, "fuera": fuera})
    if not continuo:
        for a, b in zip(filas, filas[1:]):
            b["delta"] = V.delta_comparable(b["niveles"], a["niveles"], b["fuera"], a["fuera"])
            b["delta_bruto"] = round(b["coi"] - a["coi"], 2)
            b["cambio_de_base"] = set(b["niveles"]) != set(a["niveles"]) or b["fuera"] != a["fuera"]
    return filas

def encadenado(f):
    """Índice de la serie hecho solo con variaciones comparables (R3)."""
    x = [f[0]["coi"]]
    for r in f[1:]:
        x.append(x[-1] + r["delta"])
    return x

R = {"marco": "odm-niveles/v6 + coi/v5 (reimplementación)", "odm": list(V.ODM)}

# 1. Sensibilidad: el marco de la v0.1 frente al revisado
sens = {}
for nombre in ("sin_acuerdo", "acuerdo_s8", "acuerdo_s8_escalonada"):
    sens[nombre] = {}
    for tipo in ("transforma", "estancado", "degrada"):
        f0 = S.serie(tipo, CFG[nombre]); f = serie(tipo, CFG[nombre])
        P0 = [r["postura"] for r in f0]; I0 = [r["coi"] or 0 for r in f0]
        P = [r["postura"] for r in f]; I = [r["coi"] for r in f]
        e = {"v01": {"coi_ini": I0[0], "coi_fin": I0[-1]},
             "v02": {"coi_ini": I[0], "coi_fin": I[-1], "coi_min": min(I), "coi_max": max(I)}}
        if tipo != "estancado":
            e["v01"]["spearman"] = round(spearman(P0, I0), 3)
            e["v02"]["spearman"] = round(spearman(P, I), 3)
            e["v02"]["spearman_desde_s10"] = round(spearman(P[10:], I[10:]), 3)
            if nombre.endswith("escalonada"):
                e["v02"]["spearman_encadenado"] = round(spearman(P, encadenado(f)), 3)
        if nombre.endswith("escalonada"):
            sube = [r for r in f[1:] if r["cambio_de_base"]]
            e["v02"]["semanas_cambio_de_base"] = len(sube)
            e["v02"]["suma_delta_bruto_en_cambios"] = round(sum(r["delta_bruto"] for r in sube), 2)
            e["v02"]["suma_delta_comparable_en_cambios"] = round(sum(r["delta"] for r in sube), 2)
        sens[nombre][tipo] = e
R["sensibilidad"] = sens

# 1b. R2 (pendiente): progreso continuo dentro de L2 sobre el marco revisado
cont = {}
for nombre in ("sin_acuerdo", "acuerdo_s8"):
    cont[nombre] = {}
    for tipo in ("transforma", "estancado", "degrada"):
        f = serie(tipo, CFG[nombre], continuo=True)
        P = [r["postura"] for r in f]; I = [r["coi"] for r in f]
        cont[nombre][tipo] = {"coi_ini": I[0], "coi_fin": I[-1],
                              "spearman": None if tipo == "estancado" else round(spearman(P, I), 3)}
R["continuo_r2"] = cont

# 2. Juego: enviar solo el mejor ODM de cada componente
juego = {}
for nombre in ("sin_acuerdo", "acuerdo_s8"):
    juego[nombre] = {}
    for tipo in ("transforma", "estancado", "degrada"):
        a = serie(tipo, CFG[nombre]); b = serie(tipo, CFG[nombre], "selectivo")
        d = [y["coi"] - x["coi"] for x, y in zip(a, b)]
        juego[nombre][tipo] = {"ganancia_media": round(statistics.mean(d), 2), "ganancia_max": round(max(d), 2)}
R["juego"] = juego

# 3. Techo: postura perfecta (q = 1) con objetivos acordados
techo = {}
for nombre, f in (("v01", S.serie("fijo:1.0", CFG["acuerdo_s8"])), ("v02", serie("fijo:1.0", CFG["acuerdo_s8"]))):
    techo[nombre] = {"coi_fin": f[-1]["coi"], "niveles_fin": {str(k): v for k, v in sorted(f[-1]["niveles"].items())}}
R["techo_q1"] = techo

# 4. «No aplica» con pocos incidentes críticos: postura constante (q = 0,9), objetivos acordados
noap = {}
for lam in (0.1, 0.3, 1.0, 3.0):
    fila = {}
    for regla in ("no_aplica", "no_aplica_14", "ausente"):
        sem0, cambios, desv, rango, medias = [], [], [], [], []
        for k in range(200):
            f = serie("fijo:0.9", CFG["acuerdo_s8"], semilla=S.SEMILLA + 1000 + k, lam=lam, regla=regla)[12:]
            I = [r["coi"] for r in f]
            sem0.append(sum(1 for r in f if 6 not in r["niveles"]) / len(f))
            cambios.append(sum(1 for r in f[1:] if r["cambio_de_base"]))
            desv.append(statistics.pstdev(I)); rango.append(max(I) - min(I)); medias.append(statistics.mean(I))
        fila[regla] = {"semanas_sin_incidentes": round(statistics.mean(sem0), 3),
                       "cambios_de_base_mediana": statistics.median(cambios),
                       "coi_media": round(statistics.mean(medias), 2),
                       "desviacion_coi_mediana": round(statistics.median(desv), 2),
                       "rango_coi_mediana": round(statistics.median(rango), 2)}
    noap[str(lam)] = fila
R["no_aplica_q090"] = noap

# 5. Ruido de muestreo cerca de los umbrales (R4, histéresis, sigue pendiente)
ruido = {}
for n in (10, 30, 200):
    cambios, desv, rango = [], [], []
    for k in range(200):
        f = serie("fijo:0.9", dict(CFG["acuerdo_s8"], ruido=True, n=n), semilla=S.SEMILLA + k)
        I = [r["coi"] for r in f[12:]]
        cambios.append(sum(1 for x, y in zip(I, I[1:]) if x != y)); desv.append(statistics.pstdev(I)); rango.append(max(I) - min(I))
    ruido[n] = {"cambios_semana_a_semana_mediana": statistics.median(cambios), "semanas": 39,
                "desviacion_coi_mediana": round(statistics.median(desv), 2), "rango_coi_mediana": round(statistics.median(rango), 2)}
R["ruido_q090"] = ruido

# 6. Peso efectivo de cada ODM en el índice
peso = {}
for o in V.ODM:
    c = V.COMPONENTE[o]; n = sum(1 for x in V.COMPONENTE.values() if x == c)
    peso[str(o)] = round(S.R.PESOS[c] / n, 4)
R["peso_por_odm"] = peso

def limpio(x):
    if isinstance(x, float) and x != x:
        return None
    if isinstance(x, dict):
        return {k: limpio(v) for k, v in x.items()}
    if isinstance(x, list):
        return [limpio(v) for v in x]
    return x

json.dump(limpio(R), open(sys.argv[1] if len(sys.argv) > 1 else "resultados_v2.json", "w"), indent=1, ensure_ascii=False)
