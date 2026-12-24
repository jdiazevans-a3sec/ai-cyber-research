"""Desplegar un parche de golpe, esperar o hacerlo por anillos: días de exposición frente a equipos rotos.

Uso: python3 -I anillos.py <regresiones.json> <salida.json>
Simulación sintética (semilla fija). Para cada entorno y estrategia se simulan muchos parches:
  - un parche es «malo» (regresión) con la tasa medida en Debian (DSA, 2016-2026);
  - la flota tiene 20 configuraciones de tamaño desigual (Zipf); un parche malo rompe cada
    configuración con probabilidad q, y al menos una (q=0: rompe exactamente una);
  - la corrección pública llega a los D días, con D sacado de los días medidos hasta la regresión;
  - un equipo roto se nota cada día con probabilidad «deteccion» (sondas de salud, usuarios);
  - al notar una rotura, se detiene el despliegue y se revierte lo desplegado en «reversion_dias»;
  - con la corrección publicada, lo pendiente se instala con la versión buena.
Mide, por cada 100 parches y 1.000 equipos:
  exposicion   equipo-días sin el arreglo de seguridad (sin parche o revertido)
  roto         equipo-días con el servicio roto por el parche
"""
import json, math, random, statistics as st, sys

SEMILLA, PARCHES = 20261224, 100000
ENTORNOS = {   # deteccion diaria de un equipo roto, días para revertir, cada cuántos días se puede tocar
    "servidores_propios": {"n": 400, "deteccion": 0.8, "reversion_dias": 0.5, "ventana_dias": 1},
    "puestos":            {"n": 2000, "deteccion": 0.3, "reversion_dias": 1.0, "ventana_dias": 1},
    "nube_inmutable":     {"n": 200, "deteccion": 0.95, "reversion_dias": 0.05, "ventana_dias": 1},
    "ot":                 {"n": 60, "deteccion": 0.5, "reversion_dias": 3.0, "ventana_dias": 30},
}
ESTRATEGIAS = {   # (fracción acumulada, días de espera antes del siguiente anillo)
    "todo_el_dia_0": [(1.0, 0)],
    "esperar_7_dias": "esperar",
    "anillos_1_10_50_100": [(0.01, 1), (0.10, 1), (0.50, 1), (1.0, 0)],
    "anillos_5_25_100": [(0.05, 2), (0.25, 2), (1.0, 0)],
    "anillos_estratificados": ("estratificado", [(0.01, 1), (0.10, 1), (0.50, 1), (1.0, 0)]),
}
Q = (0.0, 0.2, 1.0)   # 0.0 = rompe una sola configuración (la mínima posible)

def arriba(t, ven, fase=0.0):
    """Primer momento >= t en que se puede tocar el entorno (OT: solo en ventanas cada «ven» días,
    la primera a los «fase» días de publicarse el parche)."""
    return t if ven <= 1 else fase + ven * max(0, math.ceil((t - fase) / ven - 1e-9))

CLASES = 20      # configuraciones distintas en la flota (Zipf: unas pocas dominan, cola larga)

def clases_de(n):
    pesos = [1 / (c + 1) for c in range(CLASES)]
    tot = sum(pesos); cuenta = [max(1, round(n * p / tot)) for p in pesos]
    cuenta[0] += n - sum(cuenta)
    return [c for c, k in enumerate(cuenta) for _ in range(k)]

def simular(env, estr, q, tasa, dias_fix, rnd, clases):
    n, det, rev, ven = env["n"], env["deteccion"], env["reversion_dias"], env["ventana_dias"]
    estratificado = isinstance(estr, tuple)
    if estratificado:
        estr = estr[1]
    t0, plan = (7, [(1.0, 0)]) if estr == "esperar" else (0, estr)
    fase = rnd.random() * ven if ven > 1 else 0.0
    arriba_ = lambda t, v: arriba(t, v, fase)
    # calendario sin incidencias: momento y tamaño de cada anillo
    anillos, t, hechos = [], arriba_(t0, ven), 0
    for frac, espera in plan:
        k = round(frac * n) - hechos
        if estratificado and not anillos:
            k = max(k, CLASES)
        anillos.append((t, k)); hechos += k
        t = arriba_(t + espera, ven)
    anillos = [(t, k) for t, k in anillos if k > 0]
    sigs = [a[0] for a in anillos[1:]] + [math.inf]
    if rnd.random() >= tasa:                        # parche bueno
        return sum(t * k for t, k in anillos), 0.0, None
    D = rnd.choice(dias_fix)                        # día en que se publica la corrección
    # qué configuraciones rompe: cada una con probabilidad q, al menos una
    rotas = {c for c in range(CLASES) if rnd.random() < q} or {rnd.randrange(CLASES)}
    orden = list(range(n)); rnd.shuffle(orden)
    if estratificado:                               # anillo 0: un equipo de cada configuración
        primero = {}
        for h in orden:
            primero.setdefault(clases[h], h)
        cabeza = list(primero.values()); resto = [h for h in orden if h not in set(cabeza)]
        orden = cabeza + resto
    tasa_det = -math.log(1 - det) if det < 1 else math.inf
    malos, primera, alto, ini = [], math.inf, None, 0   # anillos con la versión mala
    for (t, k), sig in zip(anillos, sigs):
        if t >= D or alto is not None:
            break
        rotos = sum(clases[h] in rotas for h in orden[ini:ini + k]); ini += k
        malos.append((t, k, rotos))
        for _ in range(rotos):
            primera = min(primera, t + rnd.expovariate(tasa_det))
        if primera < min(sig, D):                   # se nota antes del siguiente anillo
            alto = primera
    if alto is None and primera < D:
        alto = primera                              # se nota tras el último anillo, antes de la corrección
    buena = arriba_(D, ven)
    expo = roto = 0.0; n_malos = sum(k for _, k, _ in malos)
    for t, k, rotos in malos:
        expo += t * k
        fin = (alto + rev) if alto is not None else (D + rev)
        roto += rotos * max(0.0, fin - t)
    if alto is not None:                            # revertidos: expuestos hasta la versión buena
        expo += n_malos * max(0.0, buena - (alto + rev))
    for t, k in anillos[len(malos):]:               # pendientes: con la buena, en su turno o tras la corrección
        expo += k * (max(t, buena) if alto is not None or t < D else t)
    return expo, roto, n_malos / n

def main(reg, salida):
    r = json.load(open(reg))["DSA"]
    tasa, dias_fix = r["tasa_regresion"], r["dias_lista"]
    rnd = random.Random(SEMILLA)
    res = {"semilla": SEMILLA, "parches": PARCHES, "tasa_regresion": tasa, "clases": CLASES,
           "mediana_dias_correccion": st.median(dias_fix), "entornos": ENTORNOS, "resultados": {}}
    for en, env in ENTORNOS.items():
        clases = clases_de(env["n"])
        for q in Q:
            for es, estr in ESTRATEGIAS.items():
                if isinstance(estr, tuple) and CLASES > 0.1 * env["n"]:
                    continue   # flota demasiado pequeña: el anillo 0 estratificado ya sería un tercio
                ex = ro = 0.0; alcances = []
                for _ in range(PARCHES):
                    a, b, al = simular(env, estr, q, tasa, dias_fix, rnd, clases)
                    ex += a; ro += b
                    if al is not None:
                        alcances.append(al)
                esc = 100 / PARCHES * 1000 / env["n"]
                fila = {"exposicion_dias_por_equipo_y_parche": round(ex / PARCHES / env["n"], 2),
                        "roto_por_100_parches_y_1000_equipos": round(ro * esc, 1),
                        "malos": len(alcances),
                        "malo_llega_a_mas_del_10pct": round(sum(a > 0.1 for a in alcances) / max(1, len(alcances)), 3)}
                res["resultados"].setdefault(en, {}).setdefault(f"q={q}", {})[es] = fila
                print(en, q, es, fila)
    json.dump(res, open(salida, "w"), indent=1, ensure_ascii=False)

if __name__ == "__main__":
    main(*sys.argv[1:3])
