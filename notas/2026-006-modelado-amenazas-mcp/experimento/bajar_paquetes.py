"""Descarga el código publicado de cada paquete (npm: tarball; PyPI: rueda), verifica su hash y extrae solo el código. No instala ni ejecuta nada."""
import json,urllib.request,hashlib,base64,os,tarfile,zipfile,io,sys
R=json.load(open(sys.argv[1])); BASE=sys.argv[2]
for r in R:
    if 'error' in r: continue
    d=BASE+'/'+r['pkg'].replace('/','_')
    if os.path.exists(d): continue
    try:
        if r['eco']=='npm':
            m=json.load(urllib.request.urlopen('https://registry.npmjs.org/'+r['pkg'].replace('/','%2f')+'/'+r['version'],timeout=40))
            b=urllib.request.urlopen(m['dist']['tarball'],timeout=120).read()
            alg,h=m['dist']['integrity'].split('-',1)
            assert base64.b64encode(hashlib.new(alg,b).digest()).decode()==h
            os.makedirs(d); t=tarfile.open(fileobj=io.BytesIO(b))
            for mm in t.getmembers():
                if mm.isfile() and mm.name.endswith(('.js','.mjs','.cjs','.ts','.json')) and '..' not in mm.name and not mm.name.startswith('/'):
                    p=os.path.join(d,mm.name); os.makedirs(os.path.dirname(p),exist_ok=True); open(p,'wb').write(t.extractfile(mm).read())
        else:
            m=json.load(urllib.request.urlopen(f"https://pypi.org/pypi/{r['pkg']}/{r['version']}/json",timeout=40))
            w=[u for u in m['urls'] if u['packagetype']=='bdist_wheel']
            if not w: print('sin wheel',r['pkg']); continue
            b=urllib.request.urlopen(w[0]['url'],timeout=120).read()
            assert hashlib.sha256(b).hexdigest()==w[0]['digests']['sha256']==r.get('sha256',w[0]['digests']['sha256'])
            os.makedirs(d); z=zipfile.ZipFile(io.BytesIO(b))
            for n in z.namelist():
                if n.endswith('.py') and '..' not in n and not n.startswith('/'):
                    p=os.path.join(d,n); os.makedirs(os.path.dirname(p),exist_ok=True); open(p,'wb').write(z.read(n))
        print('ok',r['pkg'])
    except Exception as e: print('fallo',r['pkg'],str(e)[:80])
