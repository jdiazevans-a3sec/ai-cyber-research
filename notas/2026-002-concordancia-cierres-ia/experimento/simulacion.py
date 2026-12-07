"""Simulación de las trampas al medir la concordancia entre un sistema de IA
que cierra alertas y el veredicto de los analistas. Datos 100 % sintéticos.

Uso: python -I simulacion.py [semilla]
"""
import json
import math
import random
import sys

FP, TP, DUDA = "FP", "TP", "DUDA"


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return (round(c - m, 3), round(c + m, 3))


def kappa(pares):
    """Kappa de Cohen sobre pares (sistema, humano) sin abstenciones."""
    n = len(pares)
    if n == 0:
        return None
    acuerdo = sum(s == h for s, h in pares) / n
    ps = sum(s == FP for s, _ in pares) / n
    ph = sum(h == FP for _, h in pares) / n
    esperado = ps * ph + (1 - ps) * (1 - ph)
    return round((acuerdo - esperado) / (1 - esperado), 3) if esperado < 1 else 0.0


def metricas(pred, verdad):
    n = len(verdad)
    dec = [(p, v) for p, v in zip(pred, verdad) if p != DUDA]
    tps = [p for p, v in zip(pred, verdad) if v == TP]
    k = sum(p == v for p, v in dec)
    return {
        "cobertura": round(len(dec) / n, 3),
        "acuerdo_bruto_sobre_decididos": round(k / len(dec), 3) if dec else None,
        "ic95_acuerdo": wilson(k, len(dec)),
        "acuerdo_sobre_todos (duda = error)": round(k / n, 3),
        "kappa_sobre_decididos": kappa(dec),
        "tp_cerrados_como_fp (tasa sobre TP reales)": round(sum(p == FP for p in tps) / len(tps), 3),
    }


def main(semilla=7):
    rnd = random.Random(semilla)
    n, prev_fp = 2000, 0.80
    verdad = [FP if rnd.random() < prev_fp else TP for _ in range(n)]
    res = {"parametros": {"casos": n, "prevalencia_fp": prev_fp, "semilla": semilla}}

    # S1. Línea base trivial: cerrar todo como falso positivo.
    res["S1_siempre_fp"] = metricas([FP] * n, verdad)

    # S2. Sistema que duda casi siempre y acierta cuando decide.
    s2 = []
    for v in verdad:
        s2.append(v if rnd.random() < 0.03 else DUDA)
    res["S2_abstencion_masiva"] = metricas(s2, verdad)

    # S3. Sistema útil: decide el 60 %, acierta el 95 % de FP y el 85 % de TP.
    s3 = []
    for v in verdad:
        if rnd.random() > 0.60:
            s3.append(DUDA)
        elif v == FP:
            s3.append(FP if rnd.random() < 0.95 else TP)
        else:
            s3.append(TP if rnd.random() < 0.85 else FP)
    res["S3_sistema_util"] = metricas(s3, verdad)

    # S4. Confianza autodeclarada frente a acierto real (calibración).
    cubos = {c: [0, 0] for c in (0.6, 0.7, 0.8, 0.9)}
    for v in verdad:
        conf = rnd.choice(list(cubos))
        acierto_real = 0.55 + 0.25 * (conf - 0.6) / 0.3  # sobreconfiado: 0,55 a 0,80
        cubos[conf][0] += rnd.random() < acierto_real
        cubos[conf][1] += 1
    ece = sum(abs(k / t - c) * t for c, (k, t) in cubos.items()) / n
    res["S4_calibracion"] = {
        "acierto_por_confianza_declarada": {str(c): round(k / t, 3) for c, (k, t) in cubos.items()},
        "ece": round(ece, 3),
    }

    # S5. ¿Cuántos casos hacen falta para que el límite inferior del IC95 supere el 85 %?
    tamanos = {}
    for real in (0.90, 0.92, 0.95, 0.98):
        m = 10
        while wilson(round(real * m), m)[0] < 0.85 and m < 5000:
            m += 1
        tamanos[str(real)] = m
    res["S5_casos_necesarios_limite_inferior_085"] = tamanos
    res["S5_ejemplo_17_de_20"] = {"acuerdo": 0.85, "ic95": wilson(17, 20)}

    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 7)
