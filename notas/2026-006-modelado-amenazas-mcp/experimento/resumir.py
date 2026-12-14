"""Cifras de la nota a partir de rasgos.json, anotaciones_paquetes.json y las dos validaciones."""
import json,sys,collections
rasgos,anot,vprueba,salida=sys.argv[1:5]; ETQ=sys.argv[5:]
import csv,math
R=json.load(open(rasgos));S=R['servidores'];H=R['herramientas'];A=json.load(open(anot))
f=lambda a,b:{'n':a,'de':b,'pct':round(100*a/b,1)}
srv=lambda k:len({h['servidor'] for h in H if h[k]})
out={'corpus_registro':{'servidores':len(S),'herramientas':len(H),'herramientas_con_anotaciones':sum(1 for h in H if h.get('annotations')),
      'mediana_herramientas_por_servidor':sorted(x['herramientas'] for x in S)[len(S)//2]},
 'reglas_herramienta':{k:f(sum(1 for h in H if h[k]),len(H)) for k in ('privado','no_confiable','comunica','escribe','destruye','ejecuta')},
 'reglas_servidor':{**{k:f(sum(1 for x in S if x['n_'+k]),len(S)) for k in ('escribe','destruye','ejecuta')},'trifecta':f(sum(x['trifecta'] for x in S),len(S))},
 'descripciones':{'directiva':f(sum(h['directiva'] for h in H),len(H)),'servidores_con_directiva':f(srv('directiva'),len(S)),
      'reclama_prioridad':f(sum(h['reclama_prioridad'] for h in H),len(H)),'caracteres_ocultos':sum(h['oculto'] for h in H),
      'confirmacion_en_texto':f(sum(h['confirmacion_en_texto'] for h in H),len(H)),'servidores_confirmacion_en_texto':f(srv('confirmacion_en_texto'),len(S)),
      'confirmacion_entre_las_que_escriben':f(sum(1 for h in H if h['escribe'] and h['confirmacion_en_texto']),sum(1 for h in H if h['escribe'])),
      'cobro_por_llamada':f(sum(h['cobro_por_llamada'] for h in H),len(H)),'servidores_cobro_por_llamada':f(srv('cobro_por_llamada'),len(S)),
      'longitud_mediana':sorted(h['long_descripcion'] for h in H)[len(H)//2],'longitud_p95':sorted(h['long_descripcion'] for h in H)[int(.95*len(H))]},
 'esquemas':{'param_identidad':f(sum(1 for h in H if h['param_identidad']),len(H)),'servidores_param_identidad':f(len({h['servidor'] for h in H if h['param_identidad']}),len(S)),
      'param_codigo_libre':f(sum(1 for h in H if h['param_libre']),len(H)),'param_url':f(sum(1 for h in H if h['param_url']),len(H)),
      'strings_sin_cota':f(sum(h['strings_sin_cota'] for h in H),sum(h['strings'] for h in H)),'output_schema':f(sum(h['output_schema'] for h in H),len(H))},
}
M=[a for a in A if a['medible']]; w=sum(a['descargas_mes'] or 0 for a in M); wa=sum(a['descargas_mes'] or 0 for a in M if a['alguna'])
out['paquetes']={'analizados':len(A),'medibles':len(M),'con_alguna_anotacion':f(sum(a['alguna'] for a in M),len(M)),
   'peso_descargas_con_anotacion_pct':round(100*wa/w,1),
   'por_pista':{h:sum(1 for a in M if a[h]) for h in ('readOnlyHint','destructiveHint','idempotentHint','openWorldHint')},
   'no_deprecados_medibles':f(sum(1 for a in M if not a['deprecado'] and a['alguna']),sum(1 for a in M if not a['deprecado'])),
   'deprecados_medibles_con_anotacion':f(sum(1 for a in M if a['deprecado'] and a['alguna']),sum(1 for a in M if a['deprecado']))}
out['validacion_prueba']=json.load(open(vprueba))
def wil(a,n,z=1.96):
    p=a/n;d=1+z*z/n;c=(p+z*z/(2*n))/d;h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d;return [round(p,3),round(max(0,c-h),3),round(min(1,c+h),3)]
al=[r for e in ETQ for r in csv.DictReader(open(e)) if r['estrato']=='aleatorio']
out['prevalencia_a_mano']={'n':len(al),**{k:{'n':sum(r[k]=='1' for r in al),'wilson':wil(sum(r[k]=='1' for r in al),len(al))} for k in ('privado','no_confiable','comunica','escribe','destruye','ejecuta')}}
json.dump(out,open(salida,'w'),indent=1,ensure_ascii=False)
print(json.dumps(out,ensure_ascii=False)[:3000])
