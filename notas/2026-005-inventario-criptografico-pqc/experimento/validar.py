#!/usr/bin/env python3
"""Precisión y exhaustividad de cada técnica con la muestra etiquetada a mano (etiquetas.csv).
Uso: python3 -I validar.py <hallazgos.json> <etiquetas.csv> <validacion.json>
La verdad de referencia es la unión de lo que marca alguna de las dos técnicas: lo que no marca
ninguna queda fuera, así que la exhaustividad es una cota superior para las dos."""
import csv, json, math, sys, collections as C
VULN = {'RSA', 'DSA', 'ECDSA', 'ECDH', 'EC', 'DH', 'EdDSA', 'XDH'}
d = json.load(open(sys.argv[1])); lab = list(csv.DictReader(open(sys.argv[2])))
p = lambda x: not x['test'] and not x['vendor']; k = lambda x: (x['fichero'], x['linea'])
Gv = {}
for x in d['grep']:
    if p(x) and x['alg'] in VULN: Gv.setdefault(k(x), x['zona'])
Av = {k(x) for x in d['ast'] if p(x) and x['alg'] in VULN}
N = {'solo_grep': len(set(Gv) - Av), 'ambos': len(set(Gv) & Av), 'solo_ast': len(Av - set(Gv))}
n = C.Counter(l['estrato'] for l in lab); r1 = C.Counter(l['estrato'] for l in lab if l['real'] == '1')

def wilson(x, m, z=1.96):
    if m == 0: return (0, 1)
    ph = x / m; den = 1 + z * z / m; c = (ph + z * z / (2 * m)) / den
    h = z * math.sqrt(ph * (1 - ph) / m + z * z / (4 * m * m)) / den
    return (round(c - h, 3), round(c + h, 3))

def metricas(q):  # q = proporción real por estrato
    real = {e: N[e] * q[e] for e in N}; tot = sum(real.values())
    out = {}
    for nombre, estr, extra in [('texto', ('solo_grep', 'ambos'), 0), ('ast', ('ambos', 'solo_ast'), 0)]:
        marc = sum(N[e] for e in estr); tp = sum(real[e] for e in estr)
        out[nombre] = dict(marcadas=marc, reales=round(tp), precision=round(tp / marc, 3), exhaustividad=round(tp / tot, 3))
    # texto sin comentarios ni docstrings: proporción real dentro del estrato solo_grep restringido a código y cadenas
    sg = [l for l in lab if l['estrato'] == 'solo_grep']
    sgc = [l for l in sg if Gv[(l['fichero'], int(l['linea']))] in ('codigo', 'cadena')]
    frac_c = len(sgc) / len(sg); q_c = sum(l['real'] == '1' for l in sgc) / len(sgc)
    amb_c = sum(1 for kk in set(Gv) & Av if Gv[kk] in ('codigo', 'cadena'))
    marc = N['solo_grep'] * frac_c + amb_c; tp = N['solo_grep'] * frac_c * q_c * (q['solo_grep'] / (r1['solo_grep'] / n['solo_grep'])) + amb_c * q['ambos']
    out['texto_sin_comentarios'] = dict(marcadas=round(marc), reales=round(tp), precision=round(tp / marc, 3), exhaustividad=round(tp / tot, 3))
    out['reales_estimadas'] = round(tot)
    return out

q = {e: r1[e] / n[e] for e in N}
ic = {e: wilson(r1[e], n[e]) for e in N}
res = dict(poblacion=N, muestra=dict(n), reales_en_muestra=dict(r1), ic95_proporcion_real=ic,
           puntual=metricas(q),
           cota_baja_solo_grep=metricas({**q, 'solo_grep': ic['solo_grep'][0]}),
           cota_alta_solo_grep=metricas({**q, 'solo_grep': ic['solo_grep'][1]}),
           solo_grep_por_zona_y_etiqueta={f'{z}:{e}': c for (z, e), c in C.Counter(
               (Gv[(l['fichero'], int(l['linea']))], l['real']) for l in lab if l['estrato'] == 'solo_grep').items()})
json.dump(res, open(sys.argv[3], 'w'), indent=1)
print(json.dumps(res['puntual'], indent=1)); print(ic)
print('bajo', res['cota_baja_solo_grep']['texto'], res['cota_baja_solo_grep']['ast'])
print('alto', res['cota_alta_solo_grep']['texto'], res['cota_alta_solo_grep']['ast'])
