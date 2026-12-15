"""Genera preguntas de 7 tipos con su respuesta de referencia (conjunto de identificadores) sacada de los datos estructurados."""
import json,sys,random,collections,re,os
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from kag import KAG
k=KAG(sys.argv[1]); SAL=sys.argv[2]; POR_TIPO=int(sys.argv[3]) if len(sys.argv)>3 else 50
R=random.Random(20261215); N=k.N
def mencion(i):
    n=N[i]; al=n.get('alias',[])
    return (R.choice(al),True) if al and R.random()<0.4 else (n['nombre'],False)
ids=lambda H,campo='objeto':sorted({h[campo] for h in H})
Q=[]
def add(tipo,texto,oro,plan,alias=False,**x):
    if oro: Q.append({'id':f'{tipo}-{len([q for q in Q if q["tipo"]==tipo]):03d}','tipo':tipo,'pregunta':texto,'oro':oro,'plan':plan,'alias':alias,**x})
grupos=[i for i,n in N.items() if n['tipo']=='grupo']; tecs=[i for i,n in N.items() if n['tipo']=='tecnica']
R.shuffle(grupos); R.shuffle(tecs)
# 1 hecho simple
for g in grupos:
    if len([q for q in Q if q['tipo']=='hecho'])>=POR_TIPO: break
    o=ids(k.usa(g,'tecnica'))
    if 3<=len(o)<=15:
        m,a=mencion(g); add('hecho',f'Which ATT&CK techniques does the threat group {m} use?',o,['resolver','usa:tecnica'],a,ancla=g)
# 2 varios saltos
for g in grupos:
    if len([q for q in Q if q['tipo']=='saltos'])>=POR_TIPO: break
    T=ids(k.usa(g,'tecnica'))
    if not 2<=len(T)<=12: continue
    o=sorted({h['sujeto'] for t in T for h in k.mitigaciones(t)})
    if 2<=len(o)<=25:
        m,a=mencion(g); add('saltos',f'Which mitigations address the techniques used by the threat group {m}?',o,['resolver','usa:tecnica','mitigaciones'],a,ancla=g,evidencia=sorted(set(T)|set(o)))
# 3 cadena CVE→CWE→CAPEC→ATT&CK
cves=[i for i,n in N.items() if n['tipo']=='vulnerabilidad']; R.shuffle(cves)
for c in cves:
    if len([q for q in Q if q['tipo']=='cadena'])>=POR_TIPO: break
    o=sorted({h['objeto'] for h in k.cadena_cve(c) if h['rel']=='corresponde_a'})
    if 1<=len(o)<=15: add('cadena',f'Which ATT&CK techniques are related to the weaknesses behind {c}?',o,['cadena_cve'],ancla=c)
# 4 conteo
for t in tecs:
    if len([q for q in Q if q['tipo']=='conteo'])>=POR_TIPO: break
    o=ids(k.usuarios(t,'grupo'),'sujeto')
    if 3<=len(o)<=40: add('conteo',f'How many threat groups use the technique {N[t]["nombre"]}?',o,['resolver','usuarios:grupo','contar'],ancla=t,respuesta=len(o))
# 5 ausencia
for g in grupos:
    if len([q for q in Q if q['tipo']=='ausencia'])>=POR_TIPO: break
    T=ids(k.usa(g,'tecnica'))
    if not 3<=len(T)<=25: continue
    o=[t for t in T if not k.mitigaciones(t)]
    if 1<=len(o)<=10:
        m,a=mencion(g); add('ausencia',f'Which techniques used by the threat group {m} have no mitigation?',o,['resolver','usa:tecnica','mitigaciones','filtrar_vacias'],a,ancla=g,n_tecnicas=len(T),evidencia=T)
# 6 tiempo
vm=collections.Counter(((N[c]['proveedor'] or ''),(N[c]['fecha_kev'] or '')[:7]) for c in cves)
pares=[p for p,n in vm.items() if 2<=n<=12 and p[0]]; R.shuffle(pares)
for v,mes in pares[:POR_TIPO]:
    add('tiempo',f'Which {v} vulnerabilities were added to the CISA KEV catalog in {mes}?',ids(k.kev(v,mes),'sujeto'),['kev(proveedor,mes)'],ancla=v+'|'+mes)
# 7 descriptiva: primera frase de la descripción, sin el nombre
for t in tecs:
    if len([q for q in Q if q['tipo']=='descriptiva'])>=POR_TIPO: break
    d=N[t]['desc']; f=re.split(r'(?<=\.)\s',d)[0] if d else ''
    nombre=N[t]['nombre']
    for w in sorted(set(re.findall(r'[A-Za-z]{3,}',nombre)),key=len,reverse=True): f=re.sub(r'\b'+re.escape(w)+r'\b','…',f,flags=re.I)
    if 60<=len(f)<=300 and N[t]['nombre'].lower() not in f.lower():
        add('descriptiva',f'Which ATT&CK technique matches this description: "{f}"',[t],['buscar_nombre'],ancla=t)
json.dump(Q,open(SAL,'w'),indent=1,ensure_ascii=False)
print(collections.Counter(q['tipo'] for q in Q), sum(q['alias'] for q in Q))
