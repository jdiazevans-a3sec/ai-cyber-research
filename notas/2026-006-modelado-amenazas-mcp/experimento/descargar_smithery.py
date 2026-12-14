"""Descarga el listado público del registro Smithery y la ficha (manifiesto de herramientas) de cada servidor. No ejecuta ni invoca ningún servidor."""
import json,urllib.request,urllib.parse,time,os,sys
H={'User-Agent':'research-client/1.0'}
def get(u):
    for k in range(4):
        try: return json.load(urllib.request.urlopen(urllib.request.Request(u,headers=H),timeout=40))
        except Exception as e:
            err=e; time.sleep(2*(k+1))
    raise err
DEST=sys.argv[1]; os.makedirs(DEST,exist_ok=True); os.chdir(DEST)
lst=[];p=1
while True:
    d=get(f'https://registry.smithery.ai/servers?pageSize=100&page={p}')
    lst+=d['servers']; tp=d['pagination']['totalPages']
    if p>=tp or not d['servers']: break
    p+=1
json.dump(lst,open('listado.json','w'))
print('listado',len(lst),file=sys.stderr)
os.makedirs('det',exist_ok=True)
for s in lst:
    q=s['qualifiedName']; f='det/'+urllib.parse.quote(q,safe='')+'.json'
    if os.path.exists(f): continue
    try: d=get('https://registry.smithery.ai/servers/'+urllib.parse.quote(q,safe='/@'))
    except Exception as e: d={'error':str(e)[:100]}
    json.dump(d,open(f,'w')); time.sleep(0.25)
print('hecho',file=sys.stderr)
