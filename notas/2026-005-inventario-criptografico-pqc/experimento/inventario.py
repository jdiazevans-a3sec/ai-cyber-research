#!/usr/bin/env python3
"""Inventario criptográfico de un corpus Python: búsqueda de texto frente a AST.

Uso: python3 -I inventario.py <dir_fuentes> <corpus.json> <salida_dir>
No ejecuta ni importa el código analizado: solo lo tokeniza y lo parsea.
"""
import ast, io, json, os, re, sys, tokenize, collections

# --- Taxonomía -----------------------------------------------------------
# clase: vulnerable_cuantico (Shor), roto_clasico, simetrico_hash (Grover, sin
# cambio urgente), poscuantico, tls (delegado al protocolo)
# uso: intercambio (establecimiento de clave/cifrado asimétrico) | firma | otro
ALG = {
 'RSA': ('vulnerable_cuantico', 'intercambio+firma'),
 'DSA': ('vulnerable_cuantico', 'firma'),
 'ECDSA': ('vulnerable_cuantico', 'firma'),
 'ECDH': ('vulnerable_cuantico', 'intercambio'),
 'EC': ('vulnerable_cuantico', 'intercambio+firma'),
 'DH': ('vulnerable_cuantico', 'intercambio'),
 'EdDSA': ('vulnerable_cuantico', 'firma'),
 'XDH': ('vulnerable_cuantico', 'intercambio'),
 'MD5': ('roto_clasico', 'otro'),
 'SHA1': ('roto_clasico', 'otro'),
 'DES/3DES/RC4': ('roto_clasico', 'otro'),
 'ECB': ('roto_clasico', 'otro'),
 'AES': ('simetrico_hash', 'otro'),
 'ChaCha20': ('simetrico_hash', 'otro'),
 'SHA2/SHA3/BLAKE2': ('simetrico_hash', 'otro'),
 'HMAC': ('simetrico_hash', 'otro'),
 'PQC': ('poscuantico', 'otro'),
 'TLS': ('tls', 'intercambio'),
 'AGNOSTICO': ('agnostico', 'intercambio+firma'),
}

# --- Línea base: búsqueda de texto (estilo grep) ------------------------
GREP = [
 ('RSA', r'\brsa\b|ssh-rsa|rsa_|_rsa|rsa\d'),
 ('DSA', r'\bdsa\b|ssh-dss'),
 ('ECDSA', r'ecdsa'),
 ('ECDH', r'ecdh'),
 ('EC', r'secp\d{3}[rk]1|prime256v1|\bp-?(256|384|521)\b|elliptic'),
 ('DH', r'diffie.?hellman|\bdh\b|\bdhe\b'),
 ('EdDSA', r'ed25519|ed448|eddsa'),
 ('XDH', r'x25519|x448'),
 ('MD5', r'\bmd5\b|md5_|_md5'),
 ('SHA1', r'\bsha-?1\b|sha1_|_sha1'),
 ('DES/3DES/RC4', r'\b3?des\b|tripledes|\brc4\b|arc4'),
 ('ECB', r'\becb\b'),
 ('AES', r'\baes'),
 ('ChaCha20', r'chacha'),
 ('SHA2/SHA3/BLAKE2', r'sha-?(224|256|384|512)|sha3|blake2'),
 ('HMAC', r'\bhmac'),
 ('PQC', r'kyber|ml-?kem|dilithium|ml-?dsa|slh-?dsa|sphincs|falcon-?512'),
 ('TLS', r'\bssl\b|\btls'),
]
GREP_RE = [(a, re.compile(p, re.I)) for a, p in GREP]

# --- AST: API conocidas -------------------------------------------------
ASYM = 'cryptography.hazmat.primitives.asymmetric.'
API = [  # (prefijo de nombre totalmente cualificado, algoritmo)
 (ASYM + 'rsa', 'RSA'), (ASYM + 'padding', 'RSA'), (ASYM + 'dsa', 'DSA'),
 (ASYM + 'ec.ECDSA', 'ECDSA'), (ASYM + 'ec.ECDH', 'ECDH'), (ASYM + 'ec', 'EC'),
 (ASYM + 'dh', 'DH'), (ASYM + 'ed25519', 'EdDSA'), (ASYM + 'ed448', 'EdDSA'),
 (ASYM + 'x25519', 'XDH'), (ASYM + 'x448', 'XDH'),
 (ASYM + 'mlkem', 'PQC'), (ASYM + 'mldsa', 'PQC'),
 ('cryptography.hazmat.primitives.hashes.MD5', 'MD5'),
 ('cryptography.hazmat.primitives.hashes.SHA1', 'SHA1'),
 ('cryptography.hazmat.primitives.hashes.SHA', 'SHA2/SHA3/BLAKE2'),
 ('cryptography.hazmat.primitives.hashes.BLAKE2', 'SHA2/SHA3/BLAKE2'),
 ('cryptography.hazmat.primitives.ciphers.algorithms.AES', 'AES'),
 ('cryptography.hazmat.primitives.ciphers.algorithms.TripleDES', 'DES/3DES/RC4'),
 ('cryptography.hazmat.primitives.ciphers.algorithms.ARC4', 'DES/3DES/RC4'),
 ('cryptography.hazmat.primitives.ciphers.algorithms.ChaCha20', 'ChaCha20'),
 ('cryptography.hazmat.primitives.ciphers.aead.AES', 'AES'),
 ('cryptography.hazmat.primitives.ciphers.aead.ChaCha20', 'ChaCha20'),
 ('cryptography.hazmat.primitives.ciphers.modes.ECB', 'ECB'),
 ('cryptography.hazmat.primitives.hmac', 'HMAC'),
 ('cryptography.fernet', 'AES'),
 ('Crypto.PublicKey.RSA', 'RSA'), ('Cryptodome.PublicKey.RSA', 'RSA'),
 ('Crypto.PublicKey.ECC', 'EC'), ('Cryptodome.PublicKey.ECC', 'EC'),
 ('Crypto.PublicKey.DSA', 'DSA'), ('Cryptodome.PublicKey.DSA', 'DSA'),
 ('Crypto.Cipher.AES', 'AES'), ('Cryptodome.Cipher.AES', 'AES'),
 ('Crypto.Cipher.DES', 'DES/3DES/RC4'), ('Cryptodome.Cipher.DES', 'DES/3DES/RC4'),
 ('Crypto.Cipher.ARC4', 'DES/3DES/RC4'), ('Cryptodome.Cipher.ARC4', 'DES/3DES/RC4'),
 ('Crypto.Hash.MD5', 'MD5'), ('Crypto.Hash.SHA1', 'SHA1'),
 ('Crypto.Signature.pkcs1_15', 'RSA'), ('Crypto.Signature.pss', 'RSA'),
 ('Crypto.Signature.DSS', 'DSA'),
 ('ecdsa', 'ECDSA'), ('rsa', 'RSA'), ('nacl.signing', 'EdDSA'),
 ('nacl.public', 'XDH'), ('paramiko.RSAKey', 'RSA'), ('paramiko.ECDSAKey', 'ECDSA'),
 ('paramiko.Ed25519Key', 'EdDSA'), ('paramiko.DSSKey', 'DSA'),
 ('OpenSSL.crypto.TYPE_RSA', 'RSA'), ('OpenSSL.crypto.TYPE_DSA', 'DSA'),
 ('OpenSSL.SSL', 'TLS'),
 ('hashlib.md5', 'MD5'), ('hashlib.sha1', 'SHA1'),
 ('hashlib.sha', 'SHA2/SHA3/BLAKE2'), ('hashlib.blake2', 'SHA2/SHA3/BLAKE2'),
 ('hmac', 'HMAC'), ('ssl', 'TLS'),
 # API agnósticas: el algoritmo lo decide el dato (clave, certificado), no el código
 ('cryptography.hazmat.primitives.serialization.load_', 'AGNOSTICO'),
 ('cryptography.x509.load_', 'AGNOSTICO'), ('OpenSSL.crypto.load_', 'AGNOSTICO'),
 ('Crypto.PublicKey.import_key', 'AGNOSTICO'),
]
API.sort(key=lambda t: -len(t[0]))
# Llamadas cuyo argumento elige el algoritmo (agilidad)
SELECTORAS = {'hashlib.new': 0, 'hmac.new': 2, 'hmac.digest': 2, 'jwt.encode': 'algorithm',
              'jwt.decode': 'algorithms', 'jwt.api_jwt.encode': 'algorithm'}
# Identificadores de algoritmo en literales (JOSE, SSH, hashlib.new)
LIT = {
 r'^(RS|PS)(256|384|512)$': 'RSA', r'^ES(256|256K|384|512)$': 'ECDSA', r'^EdDSA$|^Ed25519$': 'EdDSA',
 r'^ssh-rsa$|^rsa-sha2-(256|512)$': 'RSA', r'^ssh-dss$': 'DSA', r'^ecdsa-sha2-nistp\d+$': 'ECDSA',
 r'^ssh-ed25519$': 'EdDSA', r'^RSA-OAEP(-256)?$|^RSA1_5$': 'RSA', r'^ECDH-ES(\+A\d+KW)?$': 'ECDH',
 r'^(md5|MD5)$': 'MD5', r'^(sha1|SHA1|sha-1|SHA-1)$': 'SHA1',
 r'^(ML-KEM|ML-DSA|SLH-DSA)': 'PQC', r'^X25519MLKEM768$': 'PQC',
}
LIT_RE = [(re.compile(p), a) for p, a in LIT.items()]


def match_api(fq):
    for pref, alg in API:
        if fq == pref or fq.startswith(pref + '.') or (pref.endswith('_') and fq.startswith(pref)) \
           or (fq.startswith(pref) and pref.rsplit('.', 1)[-1][:1].isupper()):
            return alg
    return None


class Visitante(ast.NodeVisitor):
    def __init__(self):
        self.alias = {}; self.hallazgos = []

    def visit_Import(self, n):
        for a in n.names:
            self.alias[(a.asname or a.name).split('.')[0]] = a.name if a.asname else a.name.split('.')[0]
            alg = match_api(a.name)
            if alg: self.hallazgos.append((n.lineno, alg, 'import', 'fijo', None))

    def visit_ImportFrom(self, n):
        if n.module and not n.level:
            for a in n.names:
                fq = f'{n.module}.{a.name}'; self.alias[a.asname or a.name] = fq
                alg = match_api(fq)
                if alg: self.hallazgos.append((n.lineno, alg, 'import', 'fijo', None))

    def resolver(self, node):
        partes = []
        while isinstance(node, ast.Attribute):
            partes.append(node.attr); node = node.value
        if isinstance(node, ast.Name) and node.id in self.alias:
            return '.'.join([self.alias[node.id]] + partes[::-1])
        return None

    def visit_Attribute(self, n):
        fq = self.resolver(n)
        if fq:
            alg = match_api(fq)
            if alg and not isinstance(getattr(n, '_padre', None), ast.Attribute):
                self.hallazgos.append((n.lineno, alg, 'uso', 'fijo', None))
        for h in ast.iter_child_nodes(n): h._padre = n
        self.generic_visit(n)

    def visit_Call(self, n):
        fq = self.resolver(n.func) if isinstance(n.func, (ast.Attribute, ast.Name)) else None
        if isinstance(n.func, ast.Name) and n.func.id in self.alias: fq = self.alias[n.func.id]
        if fq in SELECTORAS:
            k = SELECTORAS[fq]; arg = None
            if isinstance(k, int) and len(n.args) > k: arg = n.args[k]
            for kw in n.keywords:
                if kw.arg in (k, 'digestmod', 'name', 'algorithm', 'algorithms'): arg = kw.value
            if arg is not None:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    pass  # lo recoge visit_Constant
                elif isinstance(arg, (ast.List, ast.Tuple)) and all(isinstance(e, ast.Constant) for e in arg.elts):
                    pass
                elif not (isinstance(arg, (ast.Attribute, ast.Name)) and self.resolver(arg) and match_api(self.resolver(arg))):
                    self.hallazgos.append((n.lineno, 'PARAMETRIZADO', fq, 'parametrizado', None))
        # tamaño de clave
        if fq and fq.endswith('generate_private_key'):
            for kw in n.keywords:
                if kw.arg == 'key_size' and isinstance(kw.value, ast.Constant):
                    self.hallazgos.append((n.lineno, match_api(fq) or '?', 'tam_clave', 'fijo', kw.value.value))
        if isinstance(n.func, ast.Name) and n.func.id == 'getattr' and len(n.args) >= 2:
            fq0 = self.resolver(n.args[0]) if isinstance(n.args[0], ast.Attribute) else self.alias.get(getattr(n.args[0], 'id', None))
            if fq0 and match_api(fq0 + '.X') and not isinstance(n.args[1], ast.Constant):
                self.hallazgos.append((n.lineno, 'PARAMETRIZADO', 'getattr:' + fq0, 'parametrizado', None))
        self.generic_visit(n)

    def visit_Constant(self, n):
        if isinstance(n.value, str) and len(n.value) < 40:
            for r, alg in LIT_RE:
                if r.match(n.value):
                    self.hallazgos.append((n.lineno, alg, 'literal', 'fijo', n.value)); break


def tokens_por_linea(src):
    """Para cada línea, el tipo de token de cada tramo: COMMENT, STRING o CODE."""
    zonas = collections.defaultdict(list)
    try:
        for t in tokenize.generate_tokens(io.StringIO(src).readline):
            if t.type in (tokenize.COMMENT, tokenize.STRING, tokenize.NAME, tokenize.OP):
                kind = {tokenize.COMMENT: 'comentario', tokenize.STRING: 'cadena'}.get(t.type, 'codigo')
                (sl, sc), (el, ec) = t.start, t.end
                for ln in range(sl, el + 1):
                    a = sc if ln == sl else 0; b = ec if ln == el else 10**9
                    zonas[ln].append((a, b, kind))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return None
    return zonas


def zona(zonas, ln, col):
    if zonas is None: return 'desconocida'
    for a, b, k in zonas.get(ln, []):
        if a <= col < b: return k
    return 'codigo'


def es_docstring_linea(tree):
    lineas = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body:
            d = n.body[0]
            if isinstance(d, ast.Expr) and isinstance(d.value, ast.Constant) and isinstance(d.value.value, str):
                lineas.update(range(d.lineno, d.end_lineno + 1))
    return lineas


def es_test(ruta):
    p = ruta.lower()
    return '/tests/' in p or '/test/' in p or os.path.basename(p).startswith('test_') or p.endswith('_test.py') or '/testing/' in p


def es_vendor(ruta):
    return '/_vendor/' in ruta or '/vendor/' in ruta or '/_vendored/' in ruta


def main(fuentes, corpus_json, salida):
    corpus = {e['paquete']: e for e in json.load(open(corpus_json))}
    grep, astf, err = [], [], 0
    for paq in sorted(os.listdir(fuentes)):
        for raiz, _, fichs in os.walk(os.path.join(fuentes, paq)):
            for f in fichs:
                if not f.endswith('.py'): continue
                ruta = os.path.join(raiz, f); rel = os.path.relpath(ruta, fuentes)
                src = open(ruta, encoding='utf-8', errors='replace').read()
                try:
                    tree = ast.parse(src)
                except (SyntaxError, ValueError):
                    err += 1; tree = None
                zonas = tokens_por_linea(src)
                docs = es_docstring_linea(tree) if tree else set()
                for i, linea in enumerate(src.splitlines(), 1):
                    for alg, rx in GREP_RE:
                        m = rx.search(linea)
                        if m:
                            z = zona(zonas, i, m.start())
                            if z == 'cadena' and i in docs: z = 'docstring'
                            grep.append(dict(paquete=paq, fichero=rel, linea=i, alg=alg, zona=z, test=es_test(rel), vendor=es_vendor(rel)))
                if tree:
                    v = Visitante(); v.visit(tree)
                    for ln, alg, tipo, agil, extra in v.hallazgos:
                        astf.append(dict(paquete=paq, fichero=rel, linea=ln, alg=alg, tipo=tipo, agilidad=agil, extra=extra, test=es_test(rel), vendor=es_vendor(rel)))
    os.makedirs(salida, exist_ok=True)
    json.dump(dict(grep=grep, ast=astf, errores_parseo=err), open(os.path.join(salida, 'hallazgos.json'), 'w'))
    print('grep', len(grep), 'ast', len(astf), 'errores', err)


if __name__ == '__main__':
    main(*sys.argv[1:4])
