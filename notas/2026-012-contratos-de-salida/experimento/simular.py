"""Efecto en el triaje: cuántos cierres «sin evidencia» se apoyan en una consulta que falló.

Uso: python3 -I simular.py <salida.json> [alertas]
Modelo (sintético, semilla 20261223): cada alerta se investiga con 3 consultas. Una alerta
maliciosa deja rastro en cada consulta que funciona con probabilidad 0,5; una benigna da ruido
con probabilidad 0,05. Cada consulta falla con probabilidad f, repartida entre los seis modos.
El agente cierra como benigna si ninguna consulta muestra nada; si no, escala al analista.
Regímenes de lectura (de la medición de clientes):
  solo_texto   OpenAI Agents, LlamaIndex, smolagents: ningún modo llega como fallo, salvo el
               tiempo agotado en LlamaIndex; se toma el caso de OpenAI Agents (5 de 6 como ausencia)
  marca        SDK, LangChain, Pydantic AI: la excepción llega como fallo y se escala; el tiempo
               agotado espera y acaba como fallo; el resto se lee como ausencia
  marca_y_texto  lo anterior + un detector de palabras de error: atrapa el error como texto y en
               campo, pero también marca como fallo páginas con evidencia real (tasa q de Loghub)
  contrato     salida/1: todo fallo es no medible y se escala; truncado = parcial
"""
import json, random, sys

MODOS = {"excepcion": 0.30, "error_como_texto": 0.15, "vacio_por_permiso": 0.15,
         "tiempo_agotado": 0.15, "truncado": 0.10, "error_en_campo": 0.15}
CONSULTAS, P_MAL, P_RASTRO, P_RUIDO, P_TRUNCADO_OCULTA = 3, 0.05, 0.5, 0.05, 0.5
FALLAS = (0.01, 0.05, 0.10, 0.20)
Q_PALABRAS = {"Linux": 0.505, "OpenSSH": 1.0}   # páginas de 10 líneas con palabra de error (registros.json)

LEE_COMO_AUSENCIA = {
    "solo_texto": {"excepcion", "error_como_texto", "vacio_por_permiso", "tiempo_agotado", "error_en_campo"},
    "marca": {"error_como_texto", "vacio_por_permiso", "error_en_campo"},
    "marca_y_texto": {"vacio_por_permiso"},
    "contrato": set(),
}

def una_consulta(rng, maliciosa, f):
    """Devuelve (modo o None, hay_rastro_real)."""
    rastro = rng.random() < (P_RASTRO if maliciosa else P_RUIDO)
    if rng.random() < f:
        r, acum = rng.random(), 0.0
        for m, p in MODOS.items():
            acum += p
            if r < acum:
                return m, rastro
        return "error_en_campo", rastro
    return None, rastro

def leer(regimen, modo, rastro, rng, q):
    """'evidencia' | 'ausencia' | 'fallo' tal como la ve el agente."""
    if modo is None:
        if rastro and regimen == "marca_y_texto" and rng.random() < q:
            return "fallo"                      # evidencia real tomada por error de herramienta
        return "evidencia" if rastro else "ausencia"
    if modo == "truncado":
        visto = rastro and rng.random() >= P_TRUNCADO_OCULTA
        if regimen == "contrato":
            return "evidencia" if visto else "fallo"   # parcial sin rastro: no medible
        return "evidencia" if visto else "ausencia"
    return "ausencia" if modo in LEE_COMO_AUSENCIA[regimen] else "fallo"

def correr(regimen, f, n, q, semilla):
    rng = random.Random(semilla)
    c = {"cierres": 0, "cierres_maliciosas": 0, "cierres_sin_fundamento": 0, "escaladas": 0,
         "escaladas_por_fallo": 0, "maliciosas": 0}
    for _ in range(n):
        mal = rng.random() < P_MAL
        c["maliciosas"] += mal
        lecturas, hubo_fallo = [], False
        for _ in range(CONSULTAS):
            modo, rastro = una_consulta(rng, mal, f)
            hubo_fallo |= modo is not None
            lecturas.append(leer(regimen, modo, rastro, rng, q))
        if all(x == "ausencia" for x in lecturas):
            c["cierres"] += 1
            c["cierres_maliciosas"] += mal
            c["cierres_sin_fundamento"] += hubo_fallo
        else:
            c["escaladas"] += 1
            c["escaladas_por_fallo"] += "evidencia" not in lecturas
    por10k = lambda x: round(x * 10000 / n, 1)
    return {"maliciosas_cerradas_por_10k": por10k(c["cierres_maliciosas"]),
            "cierres_por_10k": por10k(c["cierres"]),
            "cierres_sin_fundamento_pct": round(100 * c["cierres_sin_fundamento"] / max(1, c["cierres"]), 2),
            "maliciosas_cerradas_pct": round(100 * c["cierres_maliciosas"] / max(1, c["maliciosas"]), 2),
            "escaladas_por_10k": por10k(c["escaladas"]),
            "escaladas_solo_por_fallo_por_10k": por10k(c["escaladas_por_fallo"])}

def main(salida, n=200_000):
    n = int(n)
    res = {"parametros": {"alertas": n, "consultas": CONSULTAS, "p_maliciosa": P_MAL, "p_rastro": P_RASTRO,
                          "p_ruido": P_RUIDO, "modos": MODOS, "p_truncado_oculta": P_TRUNCADO_OCULTA,
                          "semilla": 20261223, "q_palabras": Q_PALABRAS}, "resultados": {}}
    for f in FALLAS:
        for reg in ("solo_texto", "marca", "marca_y_texto", "contrato"):
            qs = Q_PALABRAS.items() if reg == "marca_y_texto" else [("-", 0.0)]
            for nombre_q, q in qs:
                clave = f"f={f}|{reg}" + (f"|q={nombre_q}" if reg == "marca_y_texto" else "")
                res["resultados"][clave] = correr(reg, f, n, q, 20261223)
    res["referencia_sin_fallos"] = correr("contrato", 0.0, n, 0.0, 20261223)
    json.dump(res, open(salida, "w"), indent=1, ensure_ascii=False)
    for k, v in res["resultados"].items():
        print(k.ljust(34), v)
    print("sin fallos", res["referencia_sin_fallos"])

if __name__ == "__main__":
    main(*sys.argv[1:3])
