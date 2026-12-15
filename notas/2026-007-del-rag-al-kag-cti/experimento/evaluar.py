"""Evalúa BM25, vectores, híbrido (RRF) y KAG: ¿contiene el contexto recuperado toda la respuesta, con cuántos tokens?"""
import json,sys,os,re,math,collections
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import numpy as np
from kag import KAG
grafo,frag,emb,preg,sal=sys.argv[1:6]
k=KAG(grafo); F=json.load(open(frag)); X=np.load(emb); Q=json.load(open(preg))
TOK=[max(1,len(f['texto'])//4) for f in F]
PRESUPUESTOS=(2000,8000); TOPE=64000
# --- BM25 (k1=1.2, b=0.75) ---
tk=lambda s:re.findall(r'[a-z0-9]+(?:\.[0-9]+)?',s.lower())
docs=[tk(f['texto']) for f in F]; L=[len(d) for d in docs]; avg=sum(L)/len(L)
inv=collections.defaultdict(list)
for j,d in enumerate(docs):
    for t,c in collections.Counter(d).items(): inv[t].append((j,c))
idf={t:math.log(1+(len(docs)-len(v)+.5)/(len(v)+.5)) for t,v in inv.items()}
def bm25(q,n=600):
    s=collections.defaultdict(float)
    for t in set(tk(q)):
        for j,c in inv.get(t,()): s[j]+=idf[t]*c*2.2/(c+1.2*(1-.75+.75*L[j]/avg))
    return [j for j,_ in sorted(s.items(),key=lambda x:-x[1])[:n]]
from fastembed import TextEmbedding
M=TextEmbedding('BAAI/bge-small-en-v1.5',threads=4)
QE=np.array(list(M.embed(['Represent this sentence for searching relevant passages: '+q['pregunta'] for q in Q])),dtype=np.float32)
QE/=np.linalg.norm(QE,axis=1,keepdims=True)
def denso(i,n=600): return list(np.argsort(-(X@QE[i]))[:n])
def rrf(a,b,n=600):
    s=collections.defaultdict(float)
    for r,j in enumerate(a): s[j]+=1/(60+r)
    for r,j in enumerate(b): s[j]+=1/(60+r)
    return [j for j,_ in sorted(s.items(),key=lambda x:-x[1])[:n]]
pat=lambda i:re.compile(r'(?<![\w.-])'+re.escape(i)+r'(?![\w]|\.\d)')
def cobertura(rank,oro):
    """Recall de la respuesta dentro de cada presupuesto de tokens (fragmentos enteros, en orden) y tokens hasta cubrirla entera."""
    P={o:pat(o) for o in oro}; vistos=set(); tok=0; rec={b:0.0 for b in PRESUPUESTOS}; necesarios=None
    for j in rank:
        tok+=TOK[j]
        if tok>TOPE: break
        for o in oro:
            if o not in vistos and P[o].search(F[j]['texto']): vistos.add(o)
        for b in PRESUPUESTOS:
            if tok<=b: rec[b]=len(vistos)/len(oro)
        if necesarios is None and len(vistos)==len(oro): necesarios=tok
    return {**{f'recall_{b}':rec[b] for b in PRESUPUESTOS},'tokens_completo':necesarios}
MENC={'hecho':r'threat group (.+) use\?','saltos':r'threat group (.+)\?$','ausencia':r'threat group (.+) have','conteo':r'technique (.+)\?$'}
def kag(q):
    t=q['tipo']; H=[]
    if t in ('hecho','saltos','ausencia'):
        g=k.resolver(re.search(MENC[t],q['pregunta']).group(1),{'grupo'})
        if g:
            T=k.usa(g,'tecnica'); H=T
            if t=='saltos': H=T+[h for x in T for h in k.mitigaciones(x['objeto'])]; r={h['sujeto'] for h in H if h['rel']=='mitigates'}
            elif t=='ausencia': r={x['objeto'] for x in T if not k.mitigaciones(x['objeto'])}
            else: r={x['objeto'] for x in T}
        else: r=set()
    elif t=='conteo':
        x=k.resolver(re.search(MENC[t],q['pregunta']).group(1),{'tecnica'}); H=k.usuarios(x,'grupo') if x else []; r={h['sujeto'] for h in H}
    elif t=='cadena':
        c=re.search(r'(CVE-\d+-\d+)',q['pregunta']).group(1); H=k.cadena_cve(c); r={h['objeto'] for h in H if h['rel']=='corresponde_a'}
    elif t=='tiempo':
        v,m=re.search(r'Which (.+) vulnerabilities were added to the CISA KEV catalog in (\d{4}-\d{2})',q['pregunta']).groups(); H=k.kev(v,m); r={h['sujeto'] for h in H}
    elif t=='descriptiva':
        H=k.buscar_nombre(q['pregunta'],'tecnica'); r={h['sujeto'] for h in H}
    oro=set(q['oro']); txt=k.texto(H)
    return {'recall':len(r&oro)/len(oro),'exacto':r==oro,'tokens':max(1,len(txt)//4),'hechos':len(H),'hechos_con_fuente':sum(1 for h in H if h['fuente']!='grafo')}
def kag_vec(i,q):
    # vectores anclados al grafo: fragmentos densos → id de página → solo técnicas, 5 primeras
    r=[];
    for j in denso(i,200):
        p=F[j]['pagina']
        if k.N[p]['tipo']=='tecnica' and p not in r: r.append(p)
        if len(r)==5: break
    return {'recall':len(set(r)&set(q['oro']))/len(q['oro']),'tokens':5*20}
R=[]
for i,q in enumerate(Q):
    b,d=bm25(q['pregunta']),denso(i); h=rrf(b,d)
    fila={'id':q['id'],'tipo':q['tipo'],'alias':q['alias'],'n_oro':len(q['oro']),'bm25':cobertura(b,q['oro']),'denso':cobertura(d,q['oro']),'hibrido':cobertura(h,q['oro']),'kag':kag(q)}
    if q['tipo']=='descriptiva': fila['kag_vectores']=kag_vec(i,q)
    if q.get('evidencia'): fila['evidencia']={m:cobertura(r,q['evidencia']) for m,r in (('bm25',b),('denso',d),('hibrido',h))}
    R.append(fila)
json.dump(R,open(sal,'w'),indent=0)
# resumen
for t in ['hecho','saltos','cadena','conteo','ausencia','tiempo','descriptiva']:
    S=[r for r in R if r['tipo']==t]; n=len(S)
    lin=[t,n]
    for m in ('bm25','denso','hibrido'):
        lin.append(f"{m} R8k={sum(r[m]['recall_8000'] for r in S)/n:.2f} completo8k={sum(1 for r in S if r[m]['tokens_completo'] and r[m]['tokens_completo']<=8000)}/{n}")
    lin.append(f"kag R={sum(r['kag']['recall'] for r in S)/n:.2f} exacto={sum(r['kag']['exacto'] for r in S)}/{n} tok_med={sorted(r['kag']['tokens'] for r in S)[n//2]}")
    if t=='descriptiva': lin.append(f"kag_vec R={sum(r['kag_vectores']['recall'] for r in S)/n:.2f}")
    print(*lin)
