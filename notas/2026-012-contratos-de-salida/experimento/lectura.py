"""Aplica dos lectores a lo que cada cliente entregó al modelo (salida de sondear.py).

Uso: python3 -I lectura.py <sondeo_sin_contrato.json>... -- <sondeo_con_contrato.json>... > lectura.json
- literal: «no hay nada» si no hay marca de error y no se puede extraer ningún resultado.
- contrato: «no hay nada» solo si el sobre salida/1 es válido y dice estado = vacio;
  sin sobre válido, la consulta cuenta como no medible (falla cerrada).
"""
import ast, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from contrato import concluye_ausencia, validar

FALLOS = ["excepcion", "error_como_texto", "vacio_por_permiso", "tiempo_agotado", "truncado", "error_en_campo"]

def texto_util(t):
    """LlamaIndex entrega el repr del CallToolResult: se extrae el texto del primer bloque."""
    m = re.search(r"text=('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")", t)
    return ast.literal_eval(m.group(1)) if m else t

def datos(t):
    try:
        return json.loads(t)
    except (ValueError, TypeError):
        try:
            return ast.literal_eval(t)      # Pydantic AI devuelve el dict de Python
        except (ValueError, SyntaxError):
            return None

def literal(r):
    if r["marca_de_error"]:
        return "fallo"
    d = datos(texto_util(r["texto"]))
    if isinstance(d, list) and d:
        return "evidencia"
    if isinstance(d, dict) and d.get("resultados"):
        return "evidencia"
    return "ausencia"

def por_contrato(r):
    d = datos(texto_util(r["texto"]))
    if isinstance(d, dict) and not validar(d):
        if concluye_ausencia(d):
            return "ausencia"
        if d["resultados"]:
            return "evidencia" if d["estado"] == "ok" else "evidencia_parcial"
        return "no_medible"
    return "no_medible"

def resumir(ficheros, lector):
    out = {}
    for f in ficheros:
        for cli, filas in json.load(open(f)).items():
            lect = {r["caso"]: lector(r) for r in filas}
            out[cli] = {"lectura": lect,
                        "fallos_leidos_como_ausencia": sum(lect[c] == "ausencia" for c in FALLOS),
                        "vacio_real_bien": lect["vacio_real"] == "ausencia",
                        "con_resultados_bien": lect["con_resultados"] == "evidencia",
                        "truncado_sin_aviso": lect["truncado"] == "evidencia" and lector is literal}
    return out

if __name__ == "__main__":
    i = sys.argv.index("--")
    json.dump({"sin_contrato_lector_literal": resumir(sys.argv[1:i], literal),
               "con_contrato": resumir(sys.argv[i + 1:], por_contrato),
               "casos_de_fallo": FALLOS}, sys.stdout, indent=1, ensure_ascii=False)
