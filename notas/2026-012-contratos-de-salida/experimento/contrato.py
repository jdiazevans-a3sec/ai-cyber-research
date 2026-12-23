"""Contrato de salida «salida/1» para herramientas de agente y la regla de lectura del anfitrión.

Un sobre por respuesta:
  {"contrato": "salida/1", "estado": ..., "motivo": ..., "cobertura": {...}, "resultados": [...]}
estado  ok | vacio | parcial | error | no_medible
motivo  None si ok/vacio; si no, uno de MOTIVOS (enumeración cerrada: sin texto libre del proveedor)
cobertura  {"fuentes_consultadas": [...], "fuentes_omitidas": [...], "devueltos": n, "total": n|None}
Regla del anfitrión: solo se concluye «no hay nada» con estado == "vacio".
"""
ESTADOS = {"ok", "vacio", "parcial", "error", "no_medible"}
MOTIVOS = {"permiso", "tiempo_agotado", "limite", "proveedor", "cuota", "sin_fuente", "argumentos"}

def validar(s):
    """Lista de incumplimientos (vacía si el sobre es válido)."""
    e = []
    if not isinstance(s, dict) or s.get("contrato") != "salida/1":
        return ["sin_sobre"]
    est, mot, cob, res = s.get("estado"), s.get("motivo"), s.get("cobertura"), s.get("resultados")
    if est not in ESTADOS: e.append("estado_desconocido")
    if not isinstance(res, list): e.append("resultados_no_lista")
    if not isinstance(cob, dict) or not {"fuentes_consultadas", "fuentes_omitidas", "devueltos", "total"} <= set(cob):
        return e + ["cobertura_incompleta"]
    if est in ("ok", "vacio") and mot is not None: e.append("motivo_sobra")
    if est in ("parcial", "error", "no_medible") and mot not in MOTIVOS: e.append("motivo_falta_o_libre")
    if est == "vacio" and (res or cob["fuentes_omitidas"] or cob["total"] != 0): e.append("vacio_no_completo")
    if est == "ok" and (not res or cob["fuentes_omitidas"] or cob["total"] != cob["devueltos"]): e.append("ok_no_completo")
    if est == "parcial" and not (cob["fuentes_omitidas"] or (cob["total"] or 0) > cob["devueltos"]): e.append("parcial_sin_hueco")
    if isinstance(res, list) and cob["devueltos"] != len(res): e.append("devueltos_no_cuadra")
    return e

def sobre(estado, resultados=(), *, motivo=None, consultadas=("siem",), omitidas=(), total=None):
    r = list(resultados)
    return {"contrato": "salida/1", "estado": estado, "motivo": motivo,
            "cobertura": {"fuentes_consultadas": list(consultadas), "fuentes_omitidas": list(omitidas),
                          "devueltos": len(r), "total": len(r) if total is None else total},
            "resultados": r}

def concluye_ausencia(s):
    """Regla del anfitrión: ¿puede el agente afirmar que no hay nada?"""
    return not validar(s) and s["estado"] == "vacio"
