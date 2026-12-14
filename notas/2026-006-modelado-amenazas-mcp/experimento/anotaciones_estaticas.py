"""Adopción de anotaciones MCP por análisis estático del código publicado (sin ejecutar nada)."""
import os,re,json,collections
HINTS=['readOnlyHint','destructiveHint','idempotentHint','openWorldHint']
# uso: la clave con un valor (literal o expresión), excluyendo las definiciones de esquema del SDK
USO={h:re.compile(r'["\']?\b%s["\']?\s*[:=]\s*(?!z\.|Optional|bool\b|boolean\b|Field\(|"boolean")'%h) for h in HINTS}
REGISTRO=re.compile(r'inputSchema|input_schema|registerTool\(|\.tool\(|@mcp\.tool|@server\.tool|types\.Tool\(|\bTool\(\s*name=|ListToolsRequestSchema|list_tools')
SDK=re.compile(r'/(node_modules|@modelcontextprotocol/sdk|mcp/types\.py|mcp/server/fastmcp/)')
import sys
R={r['pkg']:r for r in json.load(open(sys.argv[1]))}; SALIDA=os.path.abspath(sys.argv[3]); os.chdir(sys.argv[2])
out=[]
for d in sorted(x for x in os.listdir('.') if os.path.isdir(x)):
    pkg=next(k for k in R if k.replace('/','_')==d)
    c=collections.Counter(); reg=0
    for root,_,fs in os.walk(d):
        for f in fs:
            p=os.path.join(root,f)
            if SDK.search(p) or f.endswith(('.json','.d.ts','.map')) or '/test' in p: continue
            s=open(p,errors='replace').read()
            reg+=len(REGISTRO.findall(s))
            for h in HINTS: c[h]+=len(USO[h].findall(s))
    r=R[pkg]
    out.append({'pkg':pkg,'eco':r['eco'],'version':r['version'],'descargas_mes':r.get('descargas_mes'),'deprecado':bool(r.get('deprecated')),
                'medible':reg>0,'marcas_registro':reg,**{h:c[h] for h in HINTS},'alguna':sum(c.values())>0})
json.dump(out,open(SALIDA,'w'),indent=1)
m=[x for x in out if x['medible']]
print('paquetes',len(out),'medibles',len(m),'con anotaciones',sum(x['alguna'] for x in m))
print('no medibles:',[x['pkg'] for x in out if not x['medible']])
