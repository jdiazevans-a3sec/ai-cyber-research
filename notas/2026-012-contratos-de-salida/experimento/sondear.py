"""Qué recibe el modelo cuando la herramienta falla: sondeo de clientes MCP públicos.

Uso: [CONTRATO=1] python3 sondear.py <cliente> [<cliente> ...] > salida.json
Clientes: sdk, langchain, openai_agents, llamaindex, smolagents, pydantic_ai.
Lanza servidor_sintetico.py por stdio (SERVIDOR_PY = intérprete con el SDK de MCP) y llama a
cada una de sus ocho herramientas con la configuración POR DEFECTO de cada cliente.
No hay ningún modelo en el bucle: se captura lo que el cliente entregaría al modelo.
"""
import asyncio, json, os, sys, time

SERV = os.environ.get("SERVIDOR_PY", sys.executable)
ARGS = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "servidor_sintetico.py")]
if os.environ.get("CONTRATO") == "1":
    ARGS.append("--contrato")
TOPE_S = 70          # tope del propio sondeo; el servidor tarda 45 s en el caso tiempo_agotado
CASOS = ["con_resultados", "vacio_real", "excepcion", "error_como_texto",
         "vacio_por_permiso", "tiempo_agotado", "truncado", "error_en_campo"]

def fila(caso, *, forma, marca, texto, segundos):
    """forma: lo que ve el modelo. marca: canal de error explícito (bool)."""
    return {"caso": caso, "forma": forma, "marca_de_error": marca,
            "texto": str(texto)[:4000], "segundos": round(segundos, 1)}

async def medir(caso, llamada):
    t = time.monotonic()
    try:
        forma, marca, texto = await asyncio.wait_for(llamada(), TOPE_S)
    except asyncio.TimeoutError:
        forma, marca, texto = "sin_respuesta", False, f"sin respuesta en {TOPE_S} s"
    except BaseException as e:  # el cliente lanza al código anfitrión
        forma, marca, texto = "excepcion_al_anfitrion", True, f"{type(e).__name__}: {e}"
    seg = time.monotonic() - t
    return fila(caso, forma=forma, marca=marca, texto=texto, segundos=seg)

async def sdk():
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    out = []
    async with stdio_client(StdioServerParameters(command=SERV, args=ARGS)) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            for c in CASOS:
                async def ll(c=c):
                    res = await s.call_tool(c, {"consulta": "x"})
                    txt = " ".join(getattr(x, "text", "") for x in res.content)
                    return ("contenido", bool(res.isError), txt)
                out.append(await medir(c, ll))
    return out

async def langchain():
    from langchain_mcp_adapters.client import MultiServerMCPClient
    cli = MultiServerMCPClient({"s": {"command": SERV, "args": ARGS, "transport": "stdio"}})
    tools = {t.name: t for t in await cli.get_tools()}
    out = []
    for c in CASOS:
        async def ll(c=c):
            m = await tools[c].ainvoke({"name": c, "args": {"consulta": "x"}, "id": "1", "type": "tool_call"})
            txt = " ".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in m.content) if isinstance(m.content, list) else m.content
            return ("ToolMessage", m.status == "error", txt)
        out.append(await medir(c, ll))
    return out

async def openai_agents():
    from agents import Agent
    from agents.mcp import MCPServerStdio, MCPUtil
    from agents.run_context import RunContextWrapper
    from agents.tool_context import ToolContext
    out = []
    async with MCPServerStdio(params={"command": SERV, "args": ARGS}) as srv:
        tools = {t.name: t for t in await MCPUtil.get_function_tools(
            srv, convert_schemas_to_strict=False, run_context=RunContextWrapper(None), agent=Agent(name="a"))}
        for c in CASOS:
            async def ll(c=c):
                ctx = ToolContext(context=None, tool_name=c, tool_call_id="1", tool_arguments='{"consulta":"x"}')
                o = await tools[c].on_invoke_tool(ctx, '{"consulta":"x"}')
                txt = o.get("text", o) if isinstance(o, dict) else o
                # la salida de función de OpenAI no lleva campo de error: solo texto
                return ("function_call_output", False, txt)
            out.append(await medir(c, ll))
    return out

async def llamaindex():
    from llama_index.tools.mcp import BasicMCPClient, McpToolSpec
    tools = {t.metadata.name: t for t in await McpToolSpec(client=BasicMCPClient(SERV, args=ARGS)).to_tool_list_async()}
    out = []
    for c in CASOS:
        async def ll(c=c):
            o = await tools[c].acall(consulta="x")
            return ("ToolOutput", bool(o.is_error), o.content)
        out.append(await medir(c, ll))
    return out

async def smolagents():
    from mcp import StdioServerParameters
    from smolagents import ToolCollection
    out = []
    with ToolCollection.from_mcp(StdioServerParameters(command=SERV, args=ARGS), trust_remote_code=True,
                                 structured_output=False) as tc:
        tools = {t.name: t for t in tc.tools}
        for c in CASOS:
            async def ll(c=c):
                o = await asyncio.to_thread(tools[c], consulta="x")
                return ("observacion", False, o)
            out.append(await medir(c, ll))
    return out

async def pydantic_ai():
    from fastmcp.client.transports import StdioTransport
    from pydantic_ai.exceptions import ModelRetry
    from pydantic_ai.mcp import MCPToolset
    out = []
    async with MCPToolset(StdioTransport(command=SERV, args=ARGS)) as ts:
        for c in CASOS:
            async def ll(c=c):
                try:
                    r = await ts.direct_call_tool(c, {"consulta": "x"})
                    return ("ToolReturnPart", False, r)
                except ModelRetry as e:   # el modelo recibe un RetryPromptPart
                    return ("RetryPromptPart", True, e.message)
            out.append(await medir(c, ll))
    return out

async def main(nombres):
    res = {}
    for n in nombres:
        res[n] = await globals()[n]()
        print(f"{n}: hecho", file=sys.stderr)
    json.dump(res, sys.stdout, indent=1, ensure_ascii=False)

if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
