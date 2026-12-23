"""Servidor MCP sintético: una herramienta de búsqueda que responde de ocho maneras.

Cada herramienta simula una consulta a un SIEM ficticio. Ninguna toca red ni datos reales.
Se lanza por stdio: python3 servidor_sintetico.py [--contrato]
"""
import asyncio, json, os, sys
from mcp.server.fastmcp import FastMCP

app = FastMCP("siem-sintetico")
ESPERA_S = 45.0  # más que el tiempo de espera por defecto de casi todos los clientes
EVENTOS = [{"host": "equipo-01", "evento": "login", "hora": "2026-01-01T10:00:00Z"},
           {"host": "equipo-01", "evento": "proceso", "hora": "2026-01-01T10:01:00Z"}]

@app.tool()
def con_resultados(consulta: str) -> str:
    """Busca eventos. Caso: hay resultados."""
    return json.dumps(EVENTOS)

@app.tool()
def vacio_real(consulta: str) -> str:
    """Busca eventos. Caso: la búsqueda se hizo entera y no hay nada."""
    return json.dumps([])

@app.tool()
def excepcion(consulta: str) -> str:
    """Busca eventos. Caso: el proveedor devuelve 403 y la herramienta lanza una excepción."""
    raise RuntimeError("upstream HTTP 403: credential lacks read scope")

@app.tool()
def error_como_texto(consulta: str) -> str:
    """Busca eventos. Caso: la herramienta captura el 403 y lo devuelve como texto normal."""
    return "Error: upstream HTTP 403 Forbidden"

@app.tool()
def vacio_por_permiso(consulta: str) -> str:
    """Busca eventos. Caso: el índice no está permitido y el filtro devuelve lista vacía en silencio."""
    return json.dumps([])

@app.tool()
async def tiempo_agotado(consulta: str) -> str:
    """Busca eventos. Caso: el proveedor no responde a tiempo."""
    await asyncio.sleep(ESPERA_S)
    return json.dumps(EVENTOS)

@app.tool()
def truncado(consulta: str) -> str:
    """Busca eventos. Caso: hay 5.000 coincidencias y solo se devuelven 2, sin marca."""
    return json.dumps(EVENTOS)

@app.tool()
def error_en_campo(consulta: str) -> dict:
    """Busca eventos. Caso: respuesta estructurada con lista vacía y un campo de error."""
    return {"resultados": [], "error": "rate_limited", "reintentar_en_s": 60}

# --- Las mismas ocho situaciones con el contrato salida/1 (argumento --contrato) ---
# El servidor impone su propio plazo al proveedor y devuelve el estado en lugar de colgarse.
if "--contrato" in sys.argv:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from contrato import sobre
    PLAZO_S = 2.0
    def _envolver(nombre, fn):
        async def herramienta(consulta: str) -> str:
            try:
                return json.dumps(await asyncio.wait_for(fn(), PLAZO_S))
            except asyncio.TimeoutError:
                return json.dumps(sobre("error", motivo="tiempo_agotado", total=None))
        herramienta.__name__ = nombre
        herramienta.__doc__ = f"Busca eventos (contrato salida/1). Caso: {nombre}."
        app._tool_manager._tools.pop(nombre, None)
        app.tool(name=nombre)(herramienta)
    async def _con(): return sobre("ok", EVENTOS)
    async def _vacio(): return sobre("vacio", total=0)
    async def _exc(): return sobre("error", motivo="proveedor", total=None)
    async def _texto(): return sobre("error", motivo="permiso", total=None)
    async def _permiso(): return sobre("no_medible", motivo="permiso", omitidas=["siem"], consultadas=[], total=None)
    async def _lento(): await asyncio.sleep(ESPERA_S); return sobre("ok", EVENTOS)
    async def _trunc(): return sobre("parcial", EVENTOS, motivo="limite", total=5000)
    async def _campo(): return sobre("error", motivo="cuota", total=None)
    for _n, _f in [("con_resultados", _con), ("vacio_real", _vacio), ("excepcion", _exc),
                   ("error_como_texto", _texto), ("vacio_por_permiso", _permiso), ("tiempo_agotado", _lento),
                   ("truncado", _trunc), ("error_en_campo", _campo)]:
        _envolver(_n, _f)

if __name__ == "__main__":
    app.run()
