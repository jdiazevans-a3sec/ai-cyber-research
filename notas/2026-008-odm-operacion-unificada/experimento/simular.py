"""Simula SOC que evolucionan y calcula sus ODM y su COI con la implementación de referencia.

Cada ODM tiene una calidad latente q en [0,1] por semana; de q salen sus métricas
(valor principal y métricas auxiliares de cada peldaño). La postura real es la media
ponderada de q con los mismos pesos y componentes del COI. No usa datos de ninguna
organización: todo es sintético y con semilla fija.
"""
import json, math, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import coi_referencia as R

SEMANAS = 52
SEMILLA = 20261215

def logi(w, b, q):  # interpolación logarítmica entre peor (q=0) y mejor (q=1)
    return math.exp(math.log(w) * (1 - q) + math.log(b) * q)

def metricas(i, q):
    """Valor principal y métricas auxiliares del ODM i para calidad q (sin ruido)."""
    c = lambda x: max(0.0, min(1.0, x))
    if i == 1:
        m = logi(720, 2, q); return m, {"mediana_h": m, "p90_h": 3 * m, "remediacion_autonoma": q > .95}
    if i == 2:
        v = logi(90, .5, q); return v, {"ventana_d_resto": 2 * v, "exposicion_conocida_explotada": .3 * (1 - q),
                                         "divergencia_exposiciones": .01 * (1 - q), "remediacion_autonoma": q > .95}
    if i == 3:
        return c(q), {"cobertura_tier1": c(q - .05), "frescura_h": logi(168, 6, q), "reconexion_autonoma": q > .97}
    if i == 4:
        return .6 * (1 - q), {"huerfanas_tier0": 0.0 if q > .7 else .1, "vigencia_validada": q > .8, "propuesta_de_owner": q > .95}
    if i == 5:
        return c(q), {"reversion": .1 * (1 - q), "ampliacion_propuesta": q > .95}
    if i == 6:
        return .2 * (1 - q), {"fn_medidos": q > .5, "red_team": q > .8, "correccion_propuesta": q > .95}
    if i == 7:
        return (1.0 if q > .85 else .5 + .5 * q), {"reproducibilidad": .7 + .3 * q, "reproducibilidad_muestras": 60,
                                                    "reconstruccion_min": logi(600, 10, q), "integridad_criptografica": q > .95}
    if i == 8:
        return c(q), {"evidencia_automatica": c(q), "correccion_propuesta": q > .97}
    if i == 9:
        return c(q), {"deteccion_propuesta": q > .97}
    if i == 10:
        return logi(60, .5, q), {"validadas_por_emulacion": c(q - .1), "deteccion_propuesta": q > .97}
    if i == 11:
        return logi(72, .25, q), {"mttd_min": logi(600, 2, q), "rafagas_contenidas_min": logi(240, 2, q), "contencion_autonoma": q > .95}
    if i == 12:
        return c(q), {"correccion_propuesta": q > .97}
    if i == 13:
        return c(q), {"ampliacion_propuesta": q > .97}

FRACCION = {3, 5, 8, 9, 12, 13}  # métricas que son una proporción sobre n muestras

def con_ruido(i, v, n, rng):
    if i in FRACCION:
        return sum(rng.random() < v for _ in range(n)) / n
    if i in {1, 2, 10, 11}:
        return v * math.exp(rng.gauss(0, .3))
    return v

def definiciones(firmes):
    return R.firmes() if firmes else R.DEFS

def objetivo(i):
    """Objetivo acordado = umbral de L3 de la métrica principal."""
    d = R.DEFS[i]
    for clave, op, u in d.l3:
        if clave == d.principal:
            return u

def nivel(i, q, cfg, rng):
    v, aux = metricas(i, q)
    if cfg.get("ruido"):
        v = con_ruido(i, v, cfg["n"], rng)
    obj = objetivo(i) if cfg["acordado"] else None
    return R.nivel(i, v, 10, aux, obj, cfg["defs"])

def puntos_continuos(i, q, cfg, rng):
    """Variante propuesta: dentro de L2 los puntos avanzan de 0 a 50 según lo cerca que
    esté la métrica principal del umbral de L3 (escala lineal en fracciones, logarítmica
    en tiempos, con 10 veces el umbral como peor caso); de L3 en adelante, los del nivel."""
    v, aux = metricas(i, q)
    if cfg.get("ruido"):
        v = con_ruido(i, v, cfg["n"], rng)
    obj = objetivo(i) if cfg["acordado"] else None
    n = R.nivel(i, v, 10, aux, obj, cfg["defs"])
    if n >= 3:
        return R.PUNTOS[n]
    d = R.DEFS[i]; u = objetivo(i)
    if d.menor_es_mejor:
        p = 1.0 if v <= u else max(0.0, 1 - math.log(v / u) / math.log(10))
    else:
        p = min(1.0, v / u) if u else 0.0
    return min(49.99, 50 * p)

def postura(qs):
    comp = {}
    for i, q in qs.items():
        comp.setdefault(R.COMPONENTE[i], []).append(q)
    return 100 * sum(R.PESOS[c] * sum(v) / len(v) for c, v in comp.items())

def trayectoria(tipo, i, t):
    """Calidad latente del ODM i en la semana t."""
    if tipo == "transforma":   # mejora escalonada: cada capacidad arranca en otra semana
        ini = 4 + 3 * ((i * 5) % 13) / 1.3
        return .25 + .72 / (1 + math.exp(-(t - ini - 8) / 3))
    if tipo == "estancado":
        return .40
    if tipo.startswith("fijo:"):
        return float(tipo[5:])
    if tipo == "degrada":
        return max(.05, .85 - .012 * t)
    raise ValueError(tipo)

def medible_desde(i, escenario):
    """Semana en que el ODM i tiene productor y muestras."""
    if escenario == "todo":
        return 0
    return 0 if i <= 4 else (2 if i <= 7 else 10 + 2 * (i - 8))  # 8-13 llegan escalonados

def informar(niveles, estrategia):
    """Lo que el operador manda: todo, o solo lo que le favorece."""
    if estrategia == "todo":
        return niveles
    if estrategia == "selectivo":  # en cada componente solo se envía el mejor ODM
        mejor = {}
        for i, n in niveles.items():
            c = R.COMPONENTE[i]
            if c not in mejor or n > niveles[mejor[c]]:
                mejor[c] = i
        return {i: niveles[i] for i in mejor.values()}
    raise ValueError(estrategia)

def coi_variante(niveles, var):
    """Variantes del índice: la de referencia y dos correcciones propuestas."""
    if var == "referencia":
        return R.coi(niveles)
    if var == "ausente_cero":  # un ODM no enviado o en L1 cuenta 0 puntos
        comp = {}
        for i in R.COMPONENTE:
            comp.setdefault(R.COMPONENTE[i], []).append(R.PUNTOS.get(niveles.get(i), 0.0))
        return sum(R.PESOS[c] * sum(v) / len(v) for c, v in comp.items()), 1.0
    if var == "continuo":  # puntos continuos; ausente = 0 puntos
        comp = {}
        for i in R.COMPONENTE:
            comp.setdefault(R.COMPONENTE[i], []).append(niveles.get(i, 0.0))
        return round(sum(R.PESOS[c] * sum(v) / len(v) for c, v in comp.items()), 2), 1.0
    raise ValueError(var)

def serie(tipo, cfg, estrategia="todo", var="referencia", semilla=SEMILLA):
    rng = random.Random(semilla)
    filas = []
    for t in range(SEMANAS):
        qs = {i: trayectoria(tipo, i, t) for i in range(1, 14)}
        cfg_t = dict(cfg)
        cfg_t["acordado"] = cfg["acordado_desde"] is not None and t >= cfg["acordado_desde"]
        firmes = cfg["firmes_desde"] is not None and t >= cfg["firmes_desde"]
        cfg_t["defs"] = definiciones(firmes)
        niveles = {}
        for i in range(1, 14):
            if t >= medible_desde(i, cfg["medicion"]):
                if var == "continuo":
                    niveles[i] = puntos_continuos(i, qs[i], cfg_t, rng)
                    continue
                n = nivel(i, qs[i], cfg_t, rng)
                if n >= 2:
                    niveles[i] = n
        enviados = informar(niveles, estrategia)
        total, cob = coi_variante(enviados, var)
        filas.append({"t": t, "postura": postura(qs), "coi": total, "cobertura": cob, "niveles": niveles})
    return filas
