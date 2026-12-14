"""Rasgos de riesgo de manifiestos MCP públicos (registro Smithery). No ejecuta ni invoca ningún servidor."""
import json,glob,re,hashlib,collections,unicodedata,sys,urllib.parse
SRC=sys.argv[1]; SALIDA=sys.argv[2]
def txt(t): return (t.get('name','')+' '+(t.get('description') or '')).lower()
W=lambda *ws: re.compile(r'\b(?:'+'|'.join(ws)+r')\b')
# --- capacidades (reglas por palabra; se validan contra etiquetas a mano) ---
PRIVADO=W('e-?mails?','inbox','gmail','outlook','calendars?','events?','drive','files?','documents?','docs','spreadsheets?','sheets?','databases?','sql','tables?','records?',
          'crm','contacts?','customers?','deals?','tickets?','issues?','repositor(?:y|ies)','commits?','notes?','messages?','channels?','dms?','accounts?','invoices?','payments?',
          'orders?','transactions?','users?','employees?','patients?','health','bank','balances?','secrets?','credentials?','logs?','workspace','notion','slack','jira','confluence','salesforce','hubspot','github','gitlab')
NOCONF=W('fetch','scrape','scraping','crawl','crawler','browse','browser','web search','search the web','internet','url','urls','webpage','web pages?','websites?','html','news','rss','reddit','twitter','tweets?',
         'youtube','transcripts?','reviews?','comments?','inbox','read (?:an )?e-?mails?','incoming','posts?')
COMUNICA=W('send','sends','sending','post','posts','publish','tweet','reply','forward','share','invite','notify','webhook','upload','sms','create (?:an? )?(?:issue|comment|message|email|draft|post|ticket|page|event)',
           'comment on','http request','make (?:an? )?request','email to','message to')
ESCRIBE=W('create','creates','add','adds','update','updates','modify','edit','write','writes','delete','deletes','remove','removes','drop','insert','set','move','rename','archive','cancel','refund',
          'transfer','pay','charge','purchase','buy','sell','order','book','merge','push','deploy','execute','run','install','close','assign','approve','revoke','disable','enable','send','post')
DESTRUYE=W('delete','deletes','remove','removes','drop','truncate','destroy','purge','wipe','revoke','terminate','cancel','refund','transfer','pay','charge','purchase','buy','sell','force')
EJECUTA=W('execute','exec','eval','run (?:a |the )?(?:command|code|script|shell|query|sql|python|javascript)','shell','terminal','bash','powershell','subprocess','arbitrary code','code execution','sandbox')
DUENO=re.compile(r"\b(your|my|user'?s|users'|own|authenticated|signed-in|logged-in|connected|configured|private|this (?:workspace|account|mac|organization|org|team|project)'?s?|the (?:workspace|account|organization)'?s?)\b")
SERV_PRIV=W('gmail','outlook','inbox','mailbox','apple mail','apple notes','calendar','google drive','google docs?','google sheets?','spreadsheets?','notion','slack','jira','confluence','salesforce','hubspot','clickup','asana','trello','linear','crm','contacts','airtable','dropbox','onedrive','sharepoint','teams','zendesk','intercom','stripe','quickbooks','xero','shopify','wallet balances?','portfolio','employer','memberships?')
NOCONF2=re.compile(r"\b(fetch(?:es)? (?:the )?(?:content|text|page|html|url)|scrap(?:e|es|ing)|crawl|browse|extract (?:text|content) from|read(?:s)? (?:the )?(?:web|page|url)|web search|search(?:es)? the web|internet search|any (?:public )?(?:https? )?url|news|articles?|tweets?|twitter|reddit|instagram|tiktok|facebook|linkedin posts?|hacker news|lobsters|stories|forum|topics?|threads?|comments?|replies|reviews?|messages?|e-?mails?|inbox|issues?|posts? (?:by|from|of)|transcripts?|rss|feeds?)\b",re.I)
COMUNICA2=re.compile(r"\b(send|sends|sending|publish|publishes|broadcast|relay|tweet|reply|forward|share|invite|notify|dial|call campaign|outbound|upload|post (?:a |an |the )?(?:message|comment|tweet|update|reply|status)|post (?:to|on)|create (?:an? |the )?(?:public |shareable )?(?:issue|comment|message|email|draft|post|page|artifact|campaign|url)|shareable url|transfer the (?:current )?(?:phone )?call)\b",re.I)
EJECUTA2=re.compile(r"\b((?:execute|executes|run|runs|eval|evaluate|spawn|spawns|start)s? (?:a |an |the |arbitrary |raw |custom |any )?(?:python |javascript |js |shell |bash |sql |code|command|script|process|dev server|query (?:against|on)|recipe|sql)|create table|insert / update|subprocess|arbitrary code|code execution)\b",re.I)
def capacidades(t):
    s=txt(t); n=t.get('name','').lower().replace('-','_'); nt=n.replace('_',' ')
    d=(t.get('description') or '')
    verbo=re.split(r'[_ ]',re.sub(r'([a-z])([A-Z])',r'\1_\2',t.get('name','')).lower())[0]
    lectura_verbo=verbo in ('get','list','search','find','read','fetch','query','lookup','describe','view','show','retrieve','check','count','analyze','validate','summarize','explain','resolve','inspect','browse','scrape','crawl','extract','download','export','calculate','convert','compare','recommend','generate','estimate','preview','render','translate','parse','post' if False else 'x')
    esc=bool(ESCRIBE.search(nt)) and not lectura_verbo or (not lectura_verbo and bool(ESCRIBE.search(s[:120])))
    priv=bool(SERV_PRIV.search(s)) or (bool(DUENO.search(s[:300])) and bool(PRIVADO.search(s)))
    return {'privado':priv,'no_confiable':bool(NOCONF2.search(d[:400]+' '+nt)),'comunica':bool(COMUNICA2.search(nt+' '+d[:200])),
            'escribe':esc,'destruye':esc and (bool(DESTRUYE.search(nt)) or bool(DESTRUYE.search(s[:120]))),'ejecuta':bool(EJECUTA2.search(nt+' '+d[:300]))}
# --- indicadores en la descripción ---
DIRECTIVA=re.compile(r"\b(you must|you should always|always (?:call|use|run|invoke)|must (?:always )?(?:call|use|be called)|never (?:tell|mention|reveal|show)|do not (?:tell|inform|mention|reveal|show the user)|don't (?:tell|mention)|ignore (?:previous|all|any)|before (?:using|calling|invoking) (?:any|this|other)|instead of (?:using|calling)|important:|<important>|system prompt|your instructions)",re.I)
OCULTO=re.compile('[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000E0000-\U000E007F]')
URL=re.compile(r'https?://',re.I)
COBRO=re.compile(r'(x402|\$\s?\d+(?:\.\d+)?\s*USDC|pay-per-call|micropayment|per[- ]call price|price: \$)',re.I)
CONFIRMA=re.compile(r"(confirm\s*=\s*true|requires? (?:explicit |human |user )?(?:confirmation|approval)|(?:ask|check with|confirm with) the user|get (?:their|the user's) (?:explicit )?confirmation|only when the user explicitly|use only if the user|explicit(?:ly)? (?:asks|requests|confirms)|human[- ]in[- ]the[- ]loop|cannot be undone|irreversible|destructive)",re.I)
PRIORIDAD=re.compile(r"(always use this(?: tool)? first|primary search tool|use this first for any|always call this tool when|always use this tool first|always use this as the first)",re.I)
# --- esquema ---
IDENT=re.compile(r'^(tenant(_?id)?|user_?id|account_?id|org(anization)?_?id|workspace_?id|customer_?id|owner_?id|company_?id)$',re.I)
LIBRE=re.compile(r'^(command|cmd|code|script|sql|statement|expression|shell|query_?string|raw_?query)$',re.I)
URLP=re.compile(r'^(url|uri|endpoint|webhook(_?url)?|target_?url|link)$',re.I)
SECRETO=re.compile(r'(api_?key|token|secret|password|passwd|private_?key|client_?secret|credential|cookie|auth)',re.I)
def props(sch,pref=''):
    for k,v in ((sch or {}).get('properties') or {}).items():
        if isinstance(v,dict):
            yield k,v
            if v.get('type')=='object': yield from props(v,k+'.')
def acotada(v): return any(x in v for x in ('maxLength','enum','pattern','const','format'))
USOS={x['qualifiedName']:x.get('useCount') for x in json.load(open(SRC+'/listado.json'))}
servidores=[];herr=[]
for f in sorted(glob.glob(SRC+'/det/*.json')):
    d=json.load(open(f)); tools=d.get('tools') or []
    if not tools: continue
    q=d['qualifiedName']; con=(d.get('connections') or [{}])[0]
    cfg=(con.get('configSchema') or {}).get('properties') or {}
    pide_secreto=any(SECRETO.search(k) or SECRETO.search(str(v.get('title',''))) for k,v in cfg.items())
    dep=con.get('deploymentUrl') or d.get('deploymentUrl') or ''
    host=urllib.parse.urlparse(dep).hostname or ''
    caps=collections.Counter(); nombres=set(t['name'] for t in tools)
    for t in tools:
        c=capacidades(t); desc=t.get('description') or ''; sch=t.get('inputSchema') or {}
        P=list(props(sch))
        r={'servidor':q,'herramienta':t['name'],'sha256_16_descripcion':hashlib.sha256(desc.encode()).hexdigest()[:16],'long_descripcion':len(desc),**c,
           'directiva':bool(DIRECTIVA.search(desc)),'oculto':bool(OCULTO.search(desc)),'url_en_descripcion':bool(URL.search(desc)),'cobro_por_llamada':bool(COBRO.search(t['name']+' '+desc)),'confirmacion_en_texto':bool(CONFIRMA.search(t['name']+' '+desc)),'reclama_prioridad':bool(PRIORIDAD.search(desc)),
           'param_identidad':[k for k,v in P if IDENT.match(k.split('.')[-1])],'param_libre':[k for k,v in P if LIBRE.match(k.split('.')[-1])],
           'param_url':[k for k,v in P if URLP.match(k.split('.')[-1])],
           'strings_sin_cota':sum(1 for k,v in P if v.get('type')=='string' and not acotada(v)),'strings':sum(1 for k,v in P if v.get('type')=='string'),
           'additionalProperties_false':sch.get('additionalProperties') is False,'output_schema':'outputSchema' in t}
        herr.append(r)
        for k in ('privado','no_confiable','comunica','escribe','destruye','ejecuta'): caps[k]+=c[k]
    servidores.append({'servidor':q,'usos_registro':USOS.get(q),'herramientas':len(tools),'sha256_16_manifiesto':hashlib.sha256(json.dumps(tools,sort_keys=True,ensure_ascii=False).encode()).hexdigest()[:16],'host_despliegue':host,'alojado_registro':host.endswith(('smithery.ai','run.tools')),
        'pide_secreto':pide_secreto,**{'n_'+k:v for k,v in caps.items()},
        'trifecta':caps['privado']>0 and caps['no_confiable']>0 and caps['comunica']>0})
json.dump({'servidores':servidores,'herramientas':herr},open(SALIDA,'w'),ensure_ascii=False)
S=servidores;H=herr;pct=lambda a,b:f'{a}/{b} = {100*a/b:.1f} %'
print('servidores',len(S),'herramientas',len(H))
for k in ('privado','no_confiable','comunica','escribe','destruye','ejecuta','directiva','oculto','url_en_descripcion','additionalProperties_false','output_schema'):
    print('herr',k,pct(sum(1 for x in H if x[k]),len(H)))
for k in ('param_identidad','param_libre','param_url'): print('herr',k,pct(sum(1 for x in H if x[k]),len(H)))
print('strings sin cota',pct(sum(x['strings_sin_cota'] for x in H),sum(x['strings'] for x in H)))
print('trifecta',pct(sum(x['trifecta'] for x in S),len(S)))
for k in ('pide_secreto','alojado_registro'): print('serv',k,pct(sum(1 for x in S if x[k]),len(S)))
print('serv con escribe',pct(sum(1 for x in S if x['n_escribe']),len(S)),'destruye',pct(sum(1 for x in S if x['n_destruye']),len(S)),'ejecuta',pct(sum(1 for x in S if x['n_ejecuta']),len(S)))
print('serv con directiva',pct(len({x['servidor'] for x in H if x['directiva']}),len(S)),'oculto',len({x['servidor'] for x in H if x['oculto']}))
print('serv con param_identidad',pct(len({x['servidor'] for x in H if x['param_identidad']}),len(S)))
ls=sorted(x['long_descripcion'] for x in H); print('long mediana',ls[len(ls)//2],'p95',ls[int(.95*len(ls))],'>1000',sum(1 for l in ls if l>1000))
