"""Reimplementación mínima de las reglas de los 13 ODM y del COI descritas en la nota.

No es el código de producción: reproduce sus reglas (tabla de umbrales, tres reglas
del nivel, puntos por nivel, componentes, pesos y renormalización) para poder
simularlas. Fracciones de 0 a 1; tiempos en la unidad indicada.
"""
from dataclasses import dataclass, replace

@dataclass(frozen=True)
class Def:
    odm: int
    nombre: str
    principal: str
    unidad: str
    menor_es_mejor: bool
    l3: tuple
    l4: tuple
    l5: tuple
    objetivo_fijo: bool = False
    provisional: bool = False

T = True
DEFS = {d.odm: d for d in [
    Def(1, "Latencia de descubrimiento", "mediana_h_tier01", "h", True,
        (("mediana_h_tier01", "<=", 168),), (("mediana_h", "<=", 48), ("p90_h", "<=", 168)),
        (("mediana_h", "<=", 4), ("remediacion_autonoma", "es", T))),
    Def(2, "Ventana de exposición", "ventana_d_tier0", "d", True,
        (("ventana_d_tier0", "<=", 14),),
        (("ventana_d_tier0", "<=", 3), ("ventana_d_resto", "<=", 14),
         ("exposicion_conocida_explotada", "<=", .05), ("divergencia_exposiciones", "<=", .001)),
        (("ventana_d_tier0", "<=", 1), ("remediacion_autonoma", "es", T))),
    Def(3, "Cobertura efectiva Tier-0", "cobertura_tier0", "fracción", False,
        (("cobertura_tier0", ">=", .90),),
        (("cobertura_tier0", ">=", .95), ("cobertura_tier1", ">=", .85), ("frescura_h", "<=", 24)),
        (("cobertura_tier0", ">=", .98), ("reconexion_autonoma", "es", T))),
    Def(4, "Riesgo sin dueño", "huerfanas", "fracción", True,
        (("huerfanas", "<=", .10), ("huerfanas_tier0", "<=", 0.0)),
        (("huerfanas", "<=", .03), ("vigencia_validada", "es", T)),
        (("huerfanas", "<=", .01), ("propuesta_de_owner", "es", T))),
    Def(5, "Resolución sin humano", "resolucion_sin_humano", "fracción", False,
        (("resolucion_sin_humano", ">=", .40), ("reversion", "<=", .05)),
        (("resolucion_sin_humano", ">=", .70), ("reversion", "<=", .02)),
        (("resolucion_sin_humano", ">=", .85), ("ampliacion_propuesta", "es", T))),
    Def(6, "Fuga crítica", "mrcrit", "fracción", True,
        (("mrcrit", "<=", .05), ("fn_medidos", "es", T)),
        (("mrcrit", "<=", .02), ("red_team", "es", T)),
        (("mrcrit", "<=", .01), ("correccion_propuesta", "es", T)), objetivo_fijo=True),
    Def(7, "Trazabilidad agéntica", "trazables", "fracción", False,
        (("trazables", ">=", .95), ("reproducibilidad", ">=", .90), ("reproducibilidad_muestras", ">=", 30)),
        (("trazables", ">=", 1.0), ("reproducibilidad", ">=", .98), ("reconstruccion_min", "<=", 60)),
        (("trazables", ">=", 1.0), ("reproducibilidad", ">=", .98), ("reconstruccion_min", "<=", 60),
         ("integridad_criptografica", "es", T))),
    Def(8, "Efectividad de controles", "controles_efectivos", "fracción", False,
        (("controles_efectivos", ">=", .80),),
        (("controles_efectivos", ">=", .90), ("evidencia_automatica", ">=", .80)),
        (("controles_efectivos", ">=", .95), ("evidencia_automatica", ">=", .95), ("correccion_propuesta", "es", T)),
        provisional=True),
    Def(9, "Visibilidad de detección", "tecnicas_visibles", "fracción", False,
        (("tecnicas_visibles", ">=", .70),), (("tecnicas_visibles", ">=", .85),),
        (("tecnicas_visibles", ">=", .95), ("deteccion_propuesta", "es", T)), provisional=True),
    Def(10, "Tiempo de adaptación", "ta_mediana_d", "d", True,
        (("ta_mediana_d", "<=", 7),), (("ta_mediana_d", "<=", 2), ("validadas_por_emulacion", ">=", .50)),
        (("ta_mediana_d", "<=", 1), ("validadas_por_emulacion", ">=", .80), ("deteccion_propuesta", "es", T)),
        provisional=True),
    Def(11, "Tiempo de respuesta", "mttr_h", "h", True,
        (("mttr_h", "<=", 4), ("mttd_min", "<=", 15)), (("mttr_h", "<=", 1), ("rafagas_contenidas_min", "<=", 15)),
        (("mttr_h", "<=", .5), ("rafagas_contenidas_min", "<=", 5), ("contencion_autonoma", "es", T)),
        provisional=True),
    Def(12, "Exposición de identidades", "identidades_seguras", "fracción", False,
        (("identidades_seguras", ">=", .90),), (("identidades_seguras", ">=", .98),),
        (("identidades_seguras", ">=", .99), ("correccion_propuesta", "es", T)), provisional=True),
    Def(13, "Agentes gobernados", "agentes_gobernados", "fracción", False,
        (("agentes_gobernados", ">=", .80),), (("agentes_gobernados", ">=", .95),),
        (("agentes_gobernados", ">=", .99), ("ampliacion_propuesta", "es", T)), provisional=True),
]}

COMPONENTE = {1: "calidad_activos", 4: "calidad_activos", 2: "riesgo", 12: "riesgo",
              6: "deteccion", 9: "deteccion", 10: "deteccion", 3: "cobertura", 7: "cobertura",
              8: "cobertura", 13: "cobertura", 5: "mejora", 11: "mejora"}
PESOS = {"riesgo": .35, "deteccion": .20, "cobertura": .20, "calidad_activos": .15, "mejora": .10}
PUNTOS = {2: 25.0, 3: 50.0, 4: 75.0, 5: 100.0}

def firmes():
    """Las definiciones con los umbrales de los ODM 8-13 ya fijados."""
    return {k: replace(d, provisional=False) for k, d in DEFS.items()}

def _falla(peldano, m):
    for clave, op, u in peldano:
        v = m.get(clave)
        if v is None:
            return True
        if op == "es":
            if v is not True:
                return True
        elif (op == "<=" and not v <= u) or (op == ">=" and not v >= u):
            return True
    return False

def nivel(odm, valor, muestras, metricas, objetivo, defs=DEFS):
    """Nivel L1-L5. Reglas: sin medir = L1; L3 exige objetivo acordado (salvo el ODM 6);
    umbrales provisionales = L2 como mucho; lo que no llega no sube."""
    d = defs[odm]
    if valor is None or muestras <= 0:
        return 1
    m = {**metricas, d.principal: valor}
    if odm == 4 and m.get("huerfanas_tier0") is None and metricas.get("_exposiciones_tier0") == 0:
        m["huerfanas_tier0"] = 0.0
    cumple = None
    if objetivo is not None:
        cumple = valor <= objetivo if d.menor_es_mejor else valor >= objetivo
    if d.provisional:
        return 2
    if not (d.objetivo_fijo or objetivo is not None) or cumple is False:
        return 2
    n = 2
    for k, p in ((3, d.l3), (4, d.l4), (5, d.l5)):
        if _falla(p, m):
            break
        n = k
    return n

def coi(niveles):
    """COI (0-100) y cobertura: media de puntos por componente con los pesos renormalizados
    sobre los componentes presentes. Un ODM en L1 o no enviado queda ausente."""
    comp = {}
    for o, n in niveles.items():
        if n in PUNTOS:
            comp.setdefault(COMPONENTE[o], []).append(PUNTOS[n])
    if not comp:
        return None, 0.0
    suma = sum(PESOS[c] for c in comp)
    medias = {c: round(sum(v) / len(v), 2) for c, v in comp.items()}
    total = sum(PESOS[c] / suma * medias[c] for c in medias)
    return round(total, 2), round(suma, 4)
