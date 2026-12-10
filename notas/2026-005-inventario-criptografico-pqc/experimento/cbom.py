#!/usr/bin/env python3
"""CBOM CycloneDX 1.6 y tabla de prioridad a partir de hallazgos.json (solo AST, código propio).
Uso: python3 -I cbom.py <hallazgos.json> <corpus.json> <cbom.json> <prioridad.csv>"""
import json, sys, uuid, collections as C
PRIM = {'RSA': 'pke', 'DSA': 'signature', 'ECDSA': 'signature', 'ECDH': 'key-agree', 'EC': 'signature',
        'DH': 'key-agree', 'EdDSA': 'signature', 'XDH': 'key-agree', 'MD5': 'hash', 'SHA1': 'hash',
        'PQC': 'kem', 'AES': 'block-cipher', 'ChaCha20': 'stream-cipher', 'SHA2/SHA3/BLAKE2': 'hash',
        'HMAC': 'mac', 'DES/3DES/RC4': 'block-cipher', 'ECB': 'block-cipher'}
QSL = {'RSA': 0, 'DSA': 0, 'ECDSA': 0, 'ECDH': 0, 'EC': 0, 'DH': 0, 'EdDSA': 0, 'XDH': 0,
       'MD5': 0, 'SHA1': 0, 'DES/3DES/RC4': 0, 'ECB': 0}
# NIST IR 8547: cuantum-vulnerable de 112 bits obsoleto tras 2030, todo prohibido tras 2035
PLAZO = {a: '2030 obsoleto / 2035 prohibido (NIST IR 8547)' for a in ('RSA', 'DSA', 'ECDSA', 'ECDH', 'EC', 'DH', 'EdDSA', 'XDH')}
INTERCAMBIO = {'ECDH', 'DH', 'XDH'}  # RSA aparece aquí solo en firma (PKCS#1 v1.5/PSS)
d = json.load(open(sys.argv[1])); corpus = {e['paquete']: e for e in json.load(open(sys.argv[2]))}
A = [x for x in d['ast'] if not x['test'] and not x['vendor'] and x['alg'] in PRIM]
occ = C.defaultdict(list)
for x in A: occ[x['alg']].append(x)
comps = []
for alg, xs in sorted(occ.items()):
    c = {'type': 'cryptographic-asset', 'bom-ref': f'crypto/algorithm/{alg}', 'name': alg,
         'cryptoProperties': {'assetType': 'algorithm', 'algorithmProperties': {'primitive': PRIM[alg]}},
         'evidence': {'occurrences': [{'location': x['fichero'], 'line': x['linea']} for x in xs]}}
    if alg in QSL: c['cryptoProperties']['algorithmProperties']['nistQuantumSecurityLevel'] = QSL[alg]
    if alg == 'PQC': c['cryptoProperties']['algorithmProperties']['nistQuantumSecurityLevel'] = 1
    comps.append(c)
libs = [{'type': 'library', 'bom-ref': f'pkg:pypi/{p}@{e["version"]}', 'name': p, 'version': e['version'],
         'purl': f'pkg:pypi/{p}@{e["version"]}'} for p, e in sorted(corpus.items())
        if any(x['paquete'] == p for x in A)]
deps = [{'ref': l['bom-ref'], 'dependsOn': sorted({f'crypto/algorithm/{x["alg"]}' for x in A if x['paquete'] == l['name']})} for l in libs]
bom = {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'serialNumber': f'urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, "ai-cyber-research/2026-005")}',
       'version': 1, 'metadata': {'component': {'type': 'application', 'name': 'top-100-pypi-2026-12'}},
       'components': libs + comps, 'dependencies': deps}
json.dump(bom, open(sys.argv[3], 'w'), indent=1)
# Prioridad por paquete
with open(sys.argv[4], 'w') as f:
    f.write('paquete,version,algoritmos_vulnerables,intercambio_de_clave,puntos_fijos,puntos_parametrizados,puntos_agnosticos,ofrece_pqc,plazo\n')
    for p in sorted({x['paquete'] for x in d['ast'] if not x['test'] and not x['vendor']}):
        xs = [x for x in d['ast'] if x['paquete'] == p and not x['test'] and not x['vendor']]
        v = sorted({x['alg'] for x in xs if x['alg'] in PLAZO})
        if not v and not any(x['alg'] in ('AGNOSTICO',) for x in xs): continue
        f.write(','.join(map(str, [p, corpus[p]['version'], '|'.join(v) or '-', 'si' if set(v) & INTERCAMBIO else 'no',
                 sum(x['alg'] in PLAZO for x in xs), sum(x['alg'] == 'PARAMETRIZADO' for x in xs),
                 sum(x['alg'] == 'AGNOSTICO' for x in xs), 'si' if any(x['alg'] == 'PQC' for x in xs) else 'no',
                 '2030/2035' if v else 'depende del dato'])) + '\n')
print(len(comps), 'algoritmos', len(libs), 'bibliotecas')
