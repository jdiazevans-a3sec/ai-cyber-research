"""Tabla de resultados por tipo de pregunta a partir de evaluacion.json."""
import json,sys,statistics
R=json.load(open(sys.argv[1])); TIPOS=['hecho','saltos','cadena','conteo','ausencia','tiempo','descriptiva']
out={}
for t in TIPOS:
    S=[r for r in R if r['tipo']==t]; n=len(S); o={'n':n,'mediana_respuesta':statistics.median(r['n_oro'] for r in S)}
    for m in ('bm25','denso','hibrido'):
        tc=[r[m]['tokens_completo'] for r in S if r[m]['tokens_completo']]
        o[m]={'recall_2000':round(sum(r[m]['recall_2000'] for r in S)/n,3),'recall_8000':round(sum(r[m]['recall_8000'] for r in S)/n,3),
              'completas_8000':sum(1 for x in tc if x<=8000),'completas_64000':len(tc),'tokens_mediana_hasta_completa':int(statistics.median(tc)) if tc else None}
        if S[0].get('evidencia'): o[m]['evidencia_recall_8000']=round(sum(r['evidencia'][m]['recall_8000'] for r in S)/n,3)
    o['kag']={'recall':round(sum(r['kag']['recall'] for r in S)/n,3),'exactas':sum(r['kag']['exacto'] for r in S),
              'tokens_mediana':int(statistics.median(r['kag']['tokens'] for r in S)),'hechos_con_fuente':sum(r['kag']['hechos_con_fuente'] for r in S),'hechos':sum(r['kag']['hechos'] for r in S)}
    if t=='descriptiva': o['kag_con_vectores_top5']=round(sum(r['kag_vectores']['recall'] for r in S)/n,3)
    out[t]=o
A=[r for r in R if r['tipo'] in ('hecho','saltos','ausencia')]
out['alias']={m:{'con_alias':round(sum(r[m]['recall_8000' if m!='kag' else 'recall'] for r in A if r['alias'])/max(1,sum(r['alias'] for r in A)),3),
                 'con_nombre':round(sum(r[m]['recall_8000' if m!='kag' else 'recall'] for r in A if not r['alias'])/sum(not r['alias'] for r in A),3)} for m in ('bm25','denso','hibrido','kag')}
out['alias']['n_con_alias']=sum(r['alias'] for r in A)
json.dump(out,open(sys.argv[2],'w'),indent=1,ensure_ascii=False)
for t in TIPOS:
    o=out[t]; print(t,o['n'],o['mediana_respuesta'],*[f"{m}:{o[m]['recall_8000']}/{o[m]['completas_8000']}/{o[m]['tokens_mediana_hasta_completa']}" for m in ('bm25','denso','hibrido')],'kag',o['kag']['recall'],o['kag']['exactas'],o['kag']['tokens_mediana'])
print(out['alias'])
