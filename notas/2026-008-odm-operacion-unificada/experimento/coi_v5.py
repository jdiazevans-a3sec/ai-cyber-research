"""Reimplementación mínima del marco revisado (versión 0.2 de la nota): 14 ODM y COI v5.

Cambios frente a `coi_referencia.py` (marco de la versión 0.1):
* sale el ODM 10 (queda como detalle del 9); entran el 14 (exposición explotable
  validada, componente riesgo) y el 15 (acierto de decisiones, componente mejora),
  los dos con umbrales provisionales;
* los umbrales de los ODM 8, 9, 12 y 13 son firmes; el 11 sigue provisional;
* el ODM 1 mide todos los activos propios (Tier-0/1 pasa a condición de L4) y el
  ODM 2 la ventana de Tier-0 y Tier-1 (Tier-0 pasa a condición de L4 y L5);
* los ODM 6 y 11 «no aplican» en un periodo sin incidentes críticos;
* COI v5: un ODM que aplica y no llega, o llega en L1, cuenta 0 (R1), y la variación
  entre periodos compara solo los ODM medidos en los dos (R3).
No es el código de producción: reproduce sus reglas para simularlas.
"""
import os, sys
from dataclasses import replace
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import coi_referencia as R

T = True
DEFS = {k: replace(d, provisional=False) for k, d in R.DEFS.items() if k != 10}
DEFS[1] = R.Def(1, "Latencia de descubrimiento", "mediana_h", "h", True,
                (("mediana_h", "<=", 168),),
                (("mediana_h", "<=", 48), ("p90_h", "<=", 168), ("mediana_h_tier01", "<=", 48)),
                (("mediana_h", "<=", 4), ("remediacion_autonoma", "es", T)))
DEFS[2] = R.Def(2, "Ventana de exposición", "ventana_d_tier01", "d", True,
                (("ventana_d_tier01", "<=", 14),),
                (("ventana_d_tier01", "<=", 7), ("ventana_d_tier0", "<=", 3), ("ventana_d_resto", "<=", 14),
                 ("exposicion_conocida_explotada", "<=", .05), ("divergencia_exposiciones", "<=", .001)),
                (("ventana_d_tier01", "<=", 3), ("ventana_d_tier0", "<=", 1), ("remediacion_autonoma", "es", T)))
DEFS[11] = replace(R.DEFS[11], provisional=True)
DEFS[14] = R.Def(14, "Exposición explotable validada", "exposicion_conocida_explotada", "fracción", True,
                 (("exposicion_conocida_explotada", "<=", .10),), (("exposicion_conocida_explotada", "<=", .05),),
                 (("exposicion_conocida_explotada", "<=", .01), ("correccion_propuesta", "es", T)), provisional=True)
DEFS[15] = R.Def(15, "Acierto de decisiones", "acierto", "fracción", False,
                 (("acierto", ">=", .95),), (("acierto", ">=", .98),),
                 (("acierto", ">=", .99), ("correccion_propuesta", "es", T)), provisional=True)
ODM = tuple(sorted(DEFS))
COMPONENTE = {**{o: c for o, c in R.COMPONENTE.items() if o != 10}, 14: "riesgo", 15: "mejora"}
NO_APLICA_SIN_INCIDENTES = frozenset({6, 11})
PUNTOS = R.PUNTOS

def nivel(odm, valor, muestras, metricas, objetivo):
    return R.nivel(odm, valor, muestras, metricas, objetivo, DEFS)

def coi(niveles, no_aplican=frozenset()):
    """COI v5: todo ODM que aplica pesa; el ausente o en L1 aporta 0 puntos. Un componente
    cuyos ODM no aplican sale del reparto y los pesos se renormalizan."""
    comp = {}
    for o, c in COMPONENTE.items():
        if o in no_aplican:
            continue
        comp.setdefault(c, []).append(PUNTOS.get(niveles.get(o), 0.0))
    if not comp:
        return None
    suma = sum(R.PESOS[c] for c in comp)
    medias = {c: round(sum(v) / len(v), 2) for c, v in comp.items()}
    return round(sum(R.PESOS[c] / suma * medias[c] for c in medias), 2)

def delta_comparable(ahora, antes, fuera_ahora=frozenset(), fuera_antes=frozenset()):
    """R3: variación calculada solo con los ODM medidos (L2 o más) en los dos periodos."""
    a = {o: n for o, n in ahora.items() if n in PUNTOS}
    b = {o: n for o, n in antes.items() if n in PUNTOS}
    comunes = set(a) & set(b)
    fuera = frozenset(fuera_ahora) | frozenset(fuera_antes)
    return round(coi({o: a[o] for o in comunes}, fuera) - coi({o: b[o] for o in comunes}, fuera), 2)
