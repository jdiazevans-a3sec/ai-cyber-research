"""Parte B: controles compensatorios en TI (Windows, Linux, aplicaciones y red de Cisco).

Uso: python3 -I ti.py <ms.jsonl> <redhat.jsonl> <cisco.jsonl> <kev.json> <salida.json>
Aplica a cada fuente la misma clasificación que compensatorios.py (parte A, OT): frases genéricas
dentro de cada fuente, familias de control, nivel según el vector CVSS y si nombra el objeto. En TI
el objeto también puede ser una clave de registro, un servicio, un módulo del núcleo o una directiva
de configuración. Nivel nuevo: «declara_ninguno», cuando el fabricante escribe que no hay medida.
Unidad: CVE (Microsoft, Red Hat) o aviso (Cisco, que publica los workarounds por aviso).
Como las expresiones se quedan cortas en TI (ver muestra_revisada_b.csv), la proporción que cierra se
estima como «tiene texto propio» (medido) × «cierra según la revisión a mano de esa fuente».
Sin parche: Microsoft, sin «vendor fix» y con acción del cliente; Red Hat, sin vendor_fix en ningún
producto; Cisco, sin vendor_fix en el aviso.
"""
import json, os, re, sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compensatorios as A

FAM = dict(A.FAMILIAS)
FAM["elimina"] = re.compile(A.FAMILIAS["elimina"].pattern[:-1] +
    r"|module|driver|macro|plug-?in|extension|add-?in|endpoint|listener|account|feature|rpc|ssl ?vpn|web ?ui|http server|ip http)", re.I | re.S)
FAM["archivos"] = re.compile(A.FAMILIAS["archivos"].pattern + r"|protected view|file block|mark of the web|attachment", re.I | re.S)
FAM["red"] = re.compile(A.FAMILIAS["red"].pattern + r"|access[- ]list|\bacls?\b|infrastructure acl|control plane policing|\bcopp\b|port[- ]?block", re.I | re.S)
NOMBRA = re.compile(A.NOMBRA.pattern + r"|hklm|hkey_|registry|\breg add\b|set-?itemproperty|powershell|sc(\.exe)? (config|stop)|stop-service|set-service|"
                    r"group policy|gpo\b|modprobe|blacklist|sysctl|\bsetsebool\b|\bno ip http|\bno \w+ server\b|interface \w+|configure terminal|\.conf\b|directive", re.I)
NINGUNO = re.compile(r"no (known )?workarounds?|no mitigations?|mitigation for this issue is either not available|"
                     r"there (is|are) (currently )?no (known )?(workaround|mitigation)|not (currently )?available", re.I)
MEGA_FRASE = 10

def cargar(ruta):
    return [json.loads(l) for l in open(ruta, encoding="utf-8")]

def anio(x):
    return int((x.get("fecha") or "0000")[:4])

def clasificar(filas, clave):
    fabs = defaultdict(set)
    for x in filas:
        for t in x["textos"]:
            for s in A.frases(t):
                fabs[s].add(x[clave])
    gen = {s for s, ids in fabs.items() if len(s) > 25 and len(ids) >= MEGA_FRASE and not NOMBRA.search(s)}
    for x in filas:
        texto = " ".join(x["textos"])
        propias = [s for t in x["textos"] for s in A.frases(t) if s not in gen]
        fam = {k for k, rx in FAM.items() if k != "vigilar" and any(rx.search(s) for s in propias)}
        av, ui = x.get("av"), x.get("ui")
        if "elimina" in fam:
            n = "elimina"
        elif av and fam & A.familia_del_vector(av, ui):
            n = "corta_vector"
        elif fam:
            n = "otro_vector"
        elif not texto.strip():
            n = "sin_texto"
        elif NINGUNO.search(texto):
            n = "declara_ninguno"
        elif A.NO_CONTROL["contactar"].search(texto):
            n = "solo_contactar"
        else:
            n = "sin_control_concreto"
        x["nivel"] = n
        x["nombra"] = bool(NOMBRA.search(" ".join(propias)))
        x["familias"] = sorted(fam)
    return len(gen)

GRUPO = {"elimina": "cierra", "corta_vector": "cierra", "otro_vector": "otro"}

def reparto(fs):
    c = Counter(GRUPO.get(f["nivel"], "nada") for f in fs); t = len(fs) or 1
    d = Counter(f["nivel"] for f in fs)
    return {"n": len(fs), "cierra": round(c["cierra"] / t, 3), "otro": round(c["otro"] / t, 3), "nada": round(c["nada"] / t, 3),
            "cierra_y_nombra": round(sum(GRUPO.get(f["nivel"]) == "cierra" and f["nombra"] for f in fs) / t, 3),
            "con_texto_propio": round(sum(f["nivel"] not in ("sin_texto", "declara_ninguno") for f in fs) / t, 3),
            "niveles": {k: round(v / t, 3) for k, v in d.most_common()}}

def wilson(k, n, z=1.96):
    if not n: return [0, 0]
    p = k / n; c = z * ((p * (1 - p) + z * z / (4 * n)) / n) ** 0.5
    return [round((p + z * z / (2 * n) - c) / (1 + z * z / n), 3), round((p + z * z / (2 * n) + c) / (1 + z * z / n), 3)]

def main(ms, rh, cs, kev_path, salida, muestra=None):
    kev = {x["cveID"] for x in json.load(open(kev_path))["vulnerabilities"]}
    fuentes = {}
    m = [x for x in cargar(ms) if re.match(r"CVE-20(2[0-6])-", x["cve"]) and 2020 <= anio(x) <= 2026]
    for x in m:
        x["sin_parche"] = not x["vendor_fix"] and x.get("accion_cliente") != "No"
        x["nube_sin_accion"] = not x["vendor_fix"] and x.get("accion_cliente") == "No"
        x["kev"] = x["cve"] in kev
        x["explotada"] = x["kev"] or x["explotada_msrc"]
    m = [x for x in m if not x["nube_sin_accion"]]
    fuentes["microsoft"] = (m, "cve")
    # solo las CVE que afectan a algún producto de Red Hat (las demás son «no afectado»)
    r = [x for x in cargar(rh) if x["cve"] and 2020 <= int(x["cve"][4:8]) <= 2026
         and {"vendor_fix", "none_available", "no_fix_planned"} & set(x["cats"])]
    for x in r:
        x["sin_parche"] = "vendor_fix" not in x["cats"]
        x["kev"] = x["cve"] in kev
        x["explotada"] = x["kev"]
    fuentes["red_hat"] = (r, "cve")
    c = [x for x in cargar(cs) if 2020 <= anio(x) <= 2026]
    for x in c:
        x["sin_parche"] = not x["vendor_fix"]
        x["kev"] = any(v in kev for v in x["cves"])
        x["explotada"] = x["kev"] or x["explotada_cisco"]
    fuentes["cisco"] = (c, "aviso")
    res = {"red_hat_sin_parche_motivo": dict(Counter(
        ("fuera de soporte" if "Out of support scope" in x["no_fix"] else "no se arreglará" if "Will not fix" in x["no_fix"] else "pendiente")
        for x in r if x["sin_parche"]).most_common())}
    for nombre, (fs, clave) in fuentes.items():
        if not fs: continue
        ng = clasificar(fs, clave)
        sp = [f for f in fs if f["sin_parche"]]
        ex = [f for f in fs if f["explotada"]]
        res[nombre] = {"unidades": len(fs), "frases_genericas": ng,
                       "sin_parche": round(len(sp) / len(fs), 3),
                       "todas": reparto(fs), "sin_parche_reparto": reparto(sp), "explotadas": reparto(ex),
                       "por_vector": {av: reparto([f for f in fs if f.get("av") == av]) for av in ("N", "A", "L", "P")},
                       "por_anio": {str(a): len([f for f in fs if anio(f) == a or (clave == "cve" and nombre == "red_hat" and int(f["cve"][4:8]) == a)]) for a in range(2020, 2027)}}
    if muestra:
        import csv
        filas_m = list(csv.DictReader(open(muestra, encoding="utf-8")))
        for nombre in fuentes:
            mm = [f for f in filas_m if f["fuente"] == nombre]
            k = sum(GRUPO.get(f["nivel_manual"]) == "cierra" for f in mm)
            p = k / len(mm)
            est = {g: round(res[nombre][g]["con_texto_propio"] * p, 3) for g in ("todas", "sin_parche_reparto", "explotadas")}
            res[nombre]["revision_manual"] = {"muestra": len(mm), "cierran": k, "ic95": wilson(k, len(mm)),
                                               "coincide_agrupado": sum(GRUPO.get(f["nivel_manual"], "nada") == GRUPO.get(f["nivel_automatico"], "nada") for f in mm),
                                               "cierra_estimado": est}
    ex_ms = [x for x in m if x["explotada"]]
    res["microsoft"]["explotadas_con_faq_que_habla_de_medida"] = round(sum(x["faq_habla_de_medida"] or x["nivel"] not in ("sin_texto", "declara_ninguno") for x in ex_ms) / len(ex_ms), 3)
    json.dump(res, open(salida, "w"), indent=1, ensure_ascii=False)
    filas = [{"fuente": n, **{k: f.get(k) for k in ("cve", "aviso", "av", "ui", "nivel", "nombra", "sin_parche", "explotada", "familias")},
              "texto": " ".join(f["textos"])[:600]} for n, (fs, _) in fuentes.items() for f in fs]
    json.dump(filas, open(salida.replace(".json", "_filas.json"), "w"), ensure_ascii=False)
    print(json.dumps(res, indent=1, ensure_ascii=False))

if __name__ == "__main__":
    main(*sys.argv[1:7])
