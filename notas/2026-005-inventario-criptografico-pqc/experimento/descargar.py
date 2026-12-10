#!/usr/bin/env python3
"""Descarga el corpus fijado en corpus.json (paquete, versión, fichero y sha256 de PyPI) y extrae solo los .py.
Uso: python3 -I descargar.py <corpus.json> <dir_descargas> <dir_fuentes>
No instala ni ejecuta nada: solo descomprime ficheros .py."""
import hashlib, json, os, sys, tarfile, urllib.request, zipfile
corpus, desc, src = sys.argv[1:4]
os.makedirs(desc, exist_ok=True)

def guardar(base, nombre, datos):
    if '..' in nombre.split('/') or nombre.startswith('/'): return
    p = os.path.join(base, nombre); os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, 'wb').write(datos)

for e in json.load(open(corpus)):
    f = os.path.join(desc, e['fichero'])
    if not os.path.exists(f):
        meta = json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{e['paquete']}/{e['version']}/json", timeout=60))
        url = next(u['url'] for u in meta['urls'] if u['filename'] == e['fichero'])
        b = urllib.request.urlopen(url, timeout=120).read()
        if hashlib.sha256(b).hexdigest() != e['sha256']: sys.exit(f"sha256 distinto: {e['fichero']}")
        open(f, 'wb').write(b)
    base = os.path.join(src, e['paquete'])
    if f.endswith(('.whl', '.zip')):
        z = zipfile.ZipFile(f)
        for m in z.namelist():
            if m.endswith('.py'): guardar(base, m, z.read(m))
    else:
        t = tarfile.open(f)
        for m in t.getmembers():
            if m.isfile() and m.name.endswith('.py'): guardar(base, m.name, t.extractfile(m).read())
print('corpus listo')
