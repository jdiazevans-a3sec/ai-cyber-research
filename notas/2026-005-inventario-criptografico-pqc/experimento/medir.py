#!/usr/bin/env python3
"""Métricas de la nota 2026-005 a partir de hallazgos.json.
Uso: python3 -I medir.py <hallazgos.json> <corpus.json> <resultados.json>"""
import json, sys, collections as C
VULN = {'RSA', 'DSA', 'ECDSA', 'ECDH', 'EC', 'DH', 'EdDSA', 'XDH'}
d = json.load(open(sys.argv[1])); corpus = json.load(open(sys.argv[2]))
propio = lambda x: not x['test'] and not x['vendor']
G = [x for x in d['grep'] if propio(x)]; A = [x for x in d['ast'] if propio(x)]
k = lambda x: (x['fichero'], x['linea'])
Gv = {k(x) for x in G if x['alg'] in VULN}; Av = {k(x) for x in A if x['alg'] in VULN}
zona = {}
for x in G:
    if x['alg'] in VULN: zona.setdefault(k(x), x['zona'])
inter = Gv & Av
r = {}
r['corpus'] = dict(paquetes=len(corpus), ficheros_py=sum(e['ficheros_py'] for e in corpus))
r['grep_total_lineas_vuln'] = len(Gv); r['ast_total_lineas_vuln'] = len(Av)
r['coinciden'] = len(inter)
r['precision_grep'] = round(len(inter) / len(Gv), 3); r['recall_grep'] = round(len(inter) / len(Av), 3)
r['grep_solo_por_zona'] = dict(C.Counter(zona[x] for x in Gv - Av))
r['grep_todas_por_zona'] = dict(C.Counter(zona[x] for x in Gv))
# paquetes
pg = {x['paquete'] for x in G if x['alg'] in VULN}; pa = {x['paquete'] for x in A if x['alg'] in VULN}
r['paquetes_vuln_grep'] = len(pg); r['paquetes_vuln_ast'] = len(pa)
r['paquetes_vuln_ast_lista'] = sorted(pa); r['paquetes_solo_grep'] = sorted(pg - pa)
# concentración
cnt = C.Counter(x['paquete'] for x in A if x['alg'] in VULN)
r['concentracion_ast'] = cnt.most_common()
# agilidad: puntos de decisión criptográfica en código propio
ag = C.Counter()
for x in A:
    if x['alg'] in VULN: ag['fijo_' + x['tipo']] += 1
    elif x['alg'] == 'AGNOSTICO': ag['agnostico'] += 1
    elif x['alg'] == 'PARAMETRIZADO': ag['parametrizado'] += 1
r['agilidad'] = dict(ag)
r['agnostico_paquetes'] = sorted({x['paquete'] for x in A if x['alg'] == 'AGNOSTICO'})
r['tam_clave'] = [(x['paquete'], x['alg'], x['extra']) for x in A if x['tipo'] == 'tam_clave']
r['literales'] = dict(C.Counter(x['alg'] + ':' + str(x['extra']) for x in A if x['tipo'] == 'literal').most_common(25))
# por algoritmo (AST, líneas únicas)
pa_alg = C.defaultdict(set)
for x in A: pa_alg[x['alg']].add(k(x))
r['ast_lineas_por_alg'] = {a: len(s) for a, s in sorted(pa_alg.items(), key=lambda t: -len(t[1]))}
pg_alg = C.defaultdict(set)
for x in G: pg_alg[x['alg']].add(k(x))
r['grep_lineas_por_alg'] = {a: len(s) for a, s in sorted(pg_alg.items(), key=lambda t: -len(t[1]))}
# lo excluido
r['excluido'] = dict(grep_test=sum(x['test'] for x in d['grep']), grep_vendor=sum(x['vendor'] for x in d['grep']),
                     ast_test=sum(x['test'] for x in d['ast']), ast_vendor=sum(x['vendor'] for x in d['ast']))
r['vendor_paquetes'] = sorted({x['paquete'] for x in d['ast'] if x['vendor']})
r['ejemplos_ast_sin_grep'] = sorted(Av - Gv)[:40]
r['ejemplos_grep_codigo_sin_ast'] = sorted(x for x in Gv - Av if zona[x] == 'codigo')[:60]
json.dump(r, open(sys.argv[3], 'w'), indent=1, ensure_ascii=False)
for kk in list(r)[:16]: print(kk, r[kk])
