"""Genera el corpus del RAG: una «página» de texto por entidad, como la publica cada fuente en su web
(descripción + relaciones con nombre e identificador + ejemplos de procedimiento), troceada en fragmentos."""
import json,sys,collections
G=json.load(open(sys.argv[1])); SAL=sys.argv[2]; PAL=int(sys.argv[3]) if len(sys.argv)>3 else 150; SOL=30
N={n['id']:n for n in G['nodos']}
sal=collections.defaultdict(list); ent=collections.defaultdict(list)
for e in G['aristas']: sal[e['de']].append(e); ent[e['a']].append(e)
TIPO_EN={'tecnica':'ATT&CK technique','grupo':'threat group','software':'software','mitigacion':'mitigation','campana':'campaign','deteccion':'detection strategy','debilidad':'CWE weakness','patron_capec':'CAPEC attack pattern','vulnerabilidad':'known exploited vulnerability'}
nm=lambda i:f"{N[i]['nombre']} ({i})"
def pagina(n):
    i=n['id']; L=[f"{n['nombre']} ({i}). Type: {TIPO_EN[n['tipo']]}."]
    if n.get('alias'): L.append('Also known as: '+', '.join(n['alias'])+'.')
    if n.get('tacticas'): L.append('Tactics: '+', '.join(n['tacticas'])+'. Platforms: '+', '.join(n['plataformas'])+'.')
    if n['tipo']=='vulnerabilidad': L.append(f"Vendor: {n['proveedor']}. Product: {n['producto']}. Added to the KEV catalog on {n['fecha_kev']}. Known ransomware campaign use: {'yes' if n['ransomware'] else 'unknown'}.")
    if n['tipo']=='campana': L.append(f"First seen: {n['primera']}. Last seen: {n['ultima']}.")
    L.append(n['desc'])
    for e in sal[i]:
        if e['rel']=='uses': L.append(f"Uses {nm(e['a'])}. {e['texto']}")
        elif e['rel']=='mitigates': L.append(f"Mitigates {nm(e['a'])}. {e['texto']}")
        elif e['rel']=='subtechnique-of': L.append(f"Sub-technique of {nm(e['a'])}.")
        elif e['rel']=='attributed-to': L.append(f"Attributed to {nm(e['a'])}.")
        elif e['rel']=='detects': L.append(f"Detects {nm(e['a'])}.")
        elif e['rel'] in ('explota_debilidad','tiene_debilidad'): L.append(f"Related weakness: {nm(e['a'])}.")
        elif e['rel']=='corresponde_a': L.append(f"Related ATT&CK technique: {nm(e['a'])}.")
    for e in ent[i]:
        if e['rel']=='uses': L.append(f"Procedure example: {nm(e['de'])}. {e['texto']}")
        elif e['rel']=='mitigates': L.append(f"Mitigation: {nm(e['de'])}. {e['texto']}")
        elif e['rel']=='explota_debilidad': L.append(f"Related CAPEC attack pattern: {nm(e['de'])}.")
        elif e['rel']=='corresponde_a': L.append(f"Related CAPEC pattern: {nm(e['de'])}.")
        elif e['rel']=='subtechnique-of': L.append(f"Sub-technique: {nm(e['de'])}.")
        elif e['rel']=='attributed-to': L.append(f"Attributed campaign: {nm(e['de'])}.")
        elif e['rel']=='detects': L.append(f"Detection strategy: {nm(e['de'])}.")
    return ' '.join(x for x in L if x)
frag=[]
for n in G['nodos']:
    p=pagina(n).split(); cab=f"[{n['id']}]"
    k=0
    while True:
        trozo=p[k:k+PAL]
        frag.append({'id':f"{n['id']}#{k//(PAL-SOL)}",'pagina':n['id'],'texto':cab+' '+' '.join(trozo)})
        if k+PAL>=len(p): break
        k+=PAL-SOL
json.dump(frag,open(SAL,'w'),ensure_ascii=False)
tok=sum(len(f['texto']) for f in frag)/4
print('paginas',len(G['nodos']),'fragmentos',len(frag),'tokens~',int(tok))
