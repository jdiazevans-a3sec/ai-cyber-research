"""Precisión y exhaustividad de las reglas de capacidad frente a etiquetas hechas a mano (intervalos de Wilson al 95 %)."""
import json,math,sys,csv
etiquetas,rasgos,salida=sys.argv[1:4]
K=('privado','no_confiable','comunica','escribe','destruye','ejecuta')
idx={(h['servidor'],h['herramienta']):h for h in json.load(open(rasgos))['herramientas']}
L=list(csv.DictReader(open(etiquetas)))
def wil(a,n,z=1.96):
    if n==0: return None
    p=a/n;d=1+z*z/n;c=(p+z*z/(2*n))/d;h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d;return [round(p,3),round(max(0,c-h),3),round(min(1,c+h),3)]
res={'n':len(L),'n_aleatorio':sum(1 for r in L if r['estrato']=='aleatorio')}
for k in K:
    tp=fp=fn=tpa=fna=posa=0
    for r in L:
        y=r[k]=='1'; p=idx[(r['servidor'],r['herramienta'])][k]
        tp+=y and p; fp+=(not y) and p; fn+=y and not p
        if r['estrato']=='aleatorio': tpa+=y and p; fna+=y and not p; posa+=y
    res[k]={'vp':tp,'fp':fp,'fn':fn,'precision':wil(tp,tp+fp),'exhaustividad_aleatoria':wil(tpa,tpa+fna),'prevalencia_aleatoria':wil(posa,res['n_aleatorio'])}
json.dump(res,open(salida,'w'),indent=1)
for k in K: print(k,res[k])
