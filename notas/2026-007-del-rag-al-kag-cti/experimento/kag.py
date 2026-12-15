"""Operadores del KAG sobre el grafo: cada uno devuelve hechos tipados con su fuente (cita)."""
import json,collections,difflib,re
class KAG:
    def __init__(s,ruta):
        G=json.load(open(ruta)); s.N={n['id']:n for n in G['nodos']}
        s.sal=collections.defaultdict(list); s.ent=collections.defaultdict(list)
        for e in G['aristas']: s.sal[e['de']].append(e); s.ent[e['a']].append(e)
        s.nombres={}
        for n in G['nodos']:
            for a in [n['nombre']]+n.get('alias',[]): s.nombres.setdefault(a.lower(),n['id'])
    # resolución de entidades: exacta por nombre o alias, si no la más parecida
    def resolver(s,texto,tipos=None):
        t=texto.lower().strip()
        if t.upper() in s.N: return t.upper()
        if t in s.nombres and (not tipos or s.N[s.nombres[t]]['tipo'] in tipos): return s.nombres[t]
        cand=[k for k,v in s.nombres.items() if not tipos or s.N[v]['tipo'] in tipos]
        m=difflib.get_close_matches(t,cand,n=1,cutoff=0.8)
        return s.nombres[m[0]] if m else None
    def _h(s,e,sujeto,rel,objeto): return {'sujeto':sujeto,'rel':rel,'objeto':objeto,'fuente':e['fuente'] if e else 'grafo'}
    def usa(s,x,tipo):   return [s._h(e,x,'uses',e['a']) for e in s.sal[x] if e['rel']=='uses' and s.N[e['a']]['tipo']==tipo]
    def mitigaciones(s,t): return [s._h(e,e['de'],'mitigates',t) for e in s.ent[t] if e['rel']=='mitigates']
    def usuarios(s,t,tipo): return [s._h(e,e['de'],'uses',t) for e in s.ent[t] if e['rel']=='uses' and s.N[e['de']]['tipo']==tipo]
    def cadena_cve(s,c):
        H=[]
        for e in s.sal[c]:
            if e['rel']!='tiene_debilidad': continue
            H.append(s._h(e,c,'tiene_debilidad',e['a']))
            for e2 in s.ent[e['a']]:
                if e2['rel']!='explota_debilidad': continue
                H.append(s._h(e2,e2['de'],'explota_debilidad',e['a']))
                H+=[s._h(e3,e2['de'],'corresponde_a',e3['a']) for e3 in s.sal[e2['de']] if e3['rel']=='corresponde_a']
        return H
    def kev(s,proveedor,mes):
        return [{'sujeto':n['id'],'rel':'fecha_kev','objeto':n['fecha_kev'],'fuente':'kev:'+n['id']} for n in s.N.values()
                if n['tipo']=='vulnerabilidad' and (n['proveedor'] or '').lower()==proveedor.lower() and (n['fecha_kev'] or '').startswith(mes)]
    def buscar_nombre(s,texto,tipo,k=5):
        # sin vectores: solo coincidencia de palabras con el NOMBRE (lo que da un grafo sin texto)
        q=set(re.findall(r'[a-z]{4,}',texto.lower()))
        pun=sorted(((len(q&set(re.findall(r'[a-z]{4,}',n['nombre'].lower()))),i) for i,n in s.N.items() if n['tipo']==tipo),reverse=True)
        return [{'sujeto':i,'rel':'nombre_coincide','objeto':s.N[i]['nombre'],'fuente':'grafo'} for p,i in pun[:k] if p>0]
    def texto(s,H):
        return '\n'.join(f"{h['sujeto']} ({s.N[h['sujeto']]['nombre'] if h['sujeto'] in s.N else ''}) {h['rel']} {h['objeto']} ({s.N[h['objeto']]['nombre'] if h['objeto'] in s.N else ''}) [{h['fuente']}]" for h in H)
