"""Construye el grafo de conocimiento (nodos, aristas con fuente) y las páginas de texto para el RAG,
a partir de ATT&CK Enterprise (STIX 2.1), CAPEC, CWE y KEV. Solo datos públicos; sin red."""
import json,sys,zipfile,re,xml.etree.ElementTree as ET,collections
D=sys.argv[1]; SAL=sys.argv[2]
N={}; E=[]
def nodo(i,tipo,nombre,desc='',**k): N[i]={'id':i,'tipo':tipo,'nombre':nombre,'desc':desc,**k}
def arista(a,rel,b,fuente,texto=''): E.append({'de':a,'rel':rel,'a':b,'fuente':fuente,'texto':texto})
limpia=lambda s:re.sub(r'\(Citation:[^)]*\)','',re.sub(r'\[([^\]]+)\]\([^)]*\)',r'\1',s or '')).strip()
# --- ATT&CK ---
A=json.load(open(D+'/enterprise-attack.json'))['objects']
TIPO={'attack-pattern':'tecnica','intrusion-set':'grupo','malware':'software','tool':'software','course-of-action':'mitigacion','campaign':'campana','x-mitre-detection-strategy':'deteccion'}
st2id={}
for o in A:
    if o['type'] not in TIPO or o.get('revoked') or o.get('x_mitre_deprecated'): continue
    ext=[r['external_id'] for r in o.get('external_references',[]) if r.get('source_name')=='mitre-attack' and r.get('external_id')]
    if not ext: continue
    i=ext[0]; st2id[o['id']]=i
    extra={}
    if o['type']=='attack-pattern':
        extra=dict(tacticas=[p['phase_name'] for p in o.get('kill_chain_phases',[])],plataformas=o.get('x_mitre_platforms',[]),sub=bool(o.get('x_mitre_is_subtechnique')))
    if o['type'] in ('intrusion-set','malware','tool'): extra=dict(alias=[a for a in (o.get('aliases') or o.get('x_mitre_aliases') or []) if a!=o['name']])
    if o['type']=='campaign': extra=dict(primera=o.get('first_seen','')[:10],ultima=o.get('last_seen','')[:10])
    nodo(i,TIPO[o['type']],o['name'],limpia(o.get('description','')),**extra)
for o in A:
    if o['type']!='relationship' or o.get('revoked') or o.get('x_mitre_deprecated'): continue
    a,b=st2id.get(o['source_ref']),st2id.get(o['target_ref'])
    if a and b and o['relationship_type'] in ('uses','mitigates','subtechnique-of','attributed-to','detects'):
        arista(a,o['relationship_type'],b,'attack:'+o['id'],limpia(o.get('description','')))
# --- CWE ---
z=zipfile.ZipFile(D+'/cwe.zip'); x=ET.fromstring(z.read([n for n in z.namelist() if n.endswith('.xml')][0]))
ns={'c':x.tag.split('}')[0][1:]}
for w in x.iter('{%s}Weakness'%ns['c']):
    if w.get('Status')=='Deprecated': continue
    d=w.find('c:Description',ns)
    nodo('CWE-'+w.get('ID'),'debilidad',w.get('Name'),(d.text or '').strip() if d is not None else '')
# --- CAPEC ---
x=ET.parse(D+'/capec.xml').getroot(); ns={'c':x.tag.split('}')[0][1:]}
for p in x.iter('{%s}Attack_Pattern'%ns['c']):
    if p.get('Status')=='Deprecated': continue
    i='CAPEC-'+p.get('ID'); d=p.find('c:Description',ns)
    nodo(i,'patron_capec',p.get('Name'),' '.join(''.join(d.itertext()).split()) if d is not None else '')
    for r in p.iter('{%s}Related_Weakness'%ns['c']):
        if 'CWE-'+r.get('CWE_ID') in N: arista(i,'explota_debilidad','CWE-'+r.get('CWE_ID'),'capec:'+i)
    for m in p.iter('{%s}Taxonomy_Mapping'%ns['c']):
        if m.get('Taxonomy_Name')=='ATTACK':
            e=m.find('c:Entry_ID',ns)
            if e is not None and e.text:
                t='T'+e.text.strip().lstrip('T')
                if t in N: arista(i,'corresponde_a',t,'capec:'+i)
# --- KEV ---
K=json.load(open(D+'/kev.json'))
for v in K['vulnerabilities']:
    i=v['cveID']
    nodo(i,'vulnerabilidad',v.get('vulnerabilityName',''),v.get('shortDescription',''),proveedor=v.get('vendorProject'),producto=v.get('product'),
         fecha_kev=v.get('dateAdded'),ransomware=v.get('knownRansomwareCampaignUse')=='Known')
    for c in v.get('cwes',[]) or []:
        if c in N: arista(i,'tiene_debilidad',c,'kev:'+i)
json.dump({'nodos':list(N.values()),'aristas':E,'versiones':{'attack':[o.get('x_mitre_version') for o in A if o['type']=='x-mitre-collection'][0],'kev':K.get('catalogVersion'),'cwe':x.get('Version') and None}},open(SAL,'w'),ensure_ascii=False)
c=collections.Counter(n['tipo'] for n in N.values()); r=collections.Counter(e['rel'] for e in E)
print(len(N),c.most_common()); print(len(E),r.most_common())
