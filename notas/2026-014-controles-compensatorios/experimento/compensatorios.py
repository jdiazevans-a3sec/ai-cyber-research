"""¿Los controles compensatorios que se recomiendan cuando no hay parche cortan el vector de ataque?

Uso: python3 -I compensatorios.py <dir csaf_files/OT/white> <kev.json> <salida.json>

Unidad («caso»): aviso × vector (AV, UI) × conjunto de textos de mitigación, para las
vulnerabilidades con algún producto afectado sin vendor_fix ni mitigación que pida instalar una
versión. Así, las decenas de CVE de componentes de terceros que un aviso trata con el mismo texto
cuentan una vez.
Texto del fabricante: remediations mitigation/workaround de la vulnerabilidad y notas del documento
tituladas «Workarounds» o «Mitigating factors». Las prácticas generales de CISA (notas
«Recommended Practices») no entran.
Frase genérica: aparece en avisos de 3 o más fabricantes, o en 10 o más avisos sin nombrar puerto
ni protocolo. Las familias se buscan solo en las frases no genéricas.
Niveles, en este orden:
  elimina               deshabilita o quita la función, servicio, puerto o interfaz vulnerable
  corta_vector          control de la familia de su vector: AV:N/A → red; AV:L+UI:R → archivos o
                        entradas de confianza; AV:L+UI:N → acceso local, privilegios o credenciales;
                        AV:P → acceso físico
  otro_vector           controles concretos de otra familia
  sin_texto             no hay texto del fabricante
  parche_parcial        el texto habla de una versión o actualización publicada
  sustituir             fin de vida o sustituir el producto
  solo_contactar        solo remite al fabricante o dice que no respondió
  sin_control_concreto  el resto (remite a otro documento, consejos generales…)
Además: edad de los casos en la fecha del corte, si el texto nombra un puerto o protocolo, y los
casos con una CVE del catálogo KEV.
"""
import glob, json, os, re, sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

DESDE, HASTA = 2020, 2026
MEGA = 50   # avisos con ≥50 CVE: casi siempre componentes de terceros (núcleo, bibliotecas)
CORTE = datetime(2026, 12, 18, tzinfo=timezone.utc)   # fecha del commit fijado de CSAF ≈ KEV
PIDE_VERSION = re.compile(
    r"\b(updat|upgrad|patch|install|implement|apply|migrat|download)\w*\b.{0,100}?"
    r"\b(version|release|firmware|v\d|\d+\.\d+|latest|later|newer|hotfix|service pack|patch)\b"
    r"|has (provided|released) (a )?(fix|patch|update|new version)|released.{0,40}\b(version|firmware|fw|v\d)|fixed in", re.I | re.S)
FAMILIAS = {
    "elimina": r"\b(disabl\w*|turn(ing)? off|deactivat\w*|remov\w*|uninstall\w*|close)\b.{0,60}?\b(feature|function\w*|service|port|protocol|interface|server|component|option|setting|web ?server|ftp|telnet|snmp|http|smb|modbus|upnp|bluetooth|wireless|wi-?fi|usb|webserver|\w*synchroni[sz]ation|ntp)",
    "red": r"segment|isolat|air[- ]?gap|firewall|access control list|\bacl\b|allow[- ]?list|whitelist|(restrict|limit|block|filter)\w*.{0,60}(network|traffic|connect|\bip\b|port|tcp|udp|remote|internet|subnet|host|systems)|not (be )?(directly )?(accessible|reachable|exposed).{0,20}(internet|network)|minimi[sz]e network exposure|\bvpn\b|trusted (network|hosts?|systems|parties|ip)|dmz|network zone|vlan|segregat|network access|private (apn|network)",
    "archivos": r"untrusted|trusted source|unknown source|do not open|only open|import.{0,30}(trusted|verified)|project files?|malicious file|e-?mail attachment|social engineering|verif\w+ (the )?integrity",
    "local": r"least privilege|privileg\w*|local (access|account|user)|application (whitelist|allowlist|control)|user account|operating system|permissions?|trusted (personnel|users|operators)|(interactive )?shell|log ?on|engineering (station|workstation)",
    "credenciales": r"password|credential|authenticat|multi-?factor|\bmfa\b",
    "fisico": r"physical\w*",
    "vigilar": r"monitor|logging|audit|detect|intrusion",
}
FAMILIAS = {k: re.compile(v, re.I | re.S) for k, v in FAMILIAS.items()}
NO_CONTROL = {
    "sustituir": re.compile(r"end[- ]of[- ](life|support|sale)|no longer (supported|in business|maintained|sold)|discontinu|successor|replace (the |affected )?(product|device|hardware)|migrat\w* to (a |the )?(newer|successor|supported|new)", re.I),
    "contactar": re.compile(r"contact|did not respond|not respond|reach out", re.I),
}
PARCHE_TEXTO = re.compile(r"\b(has|have) (patched|fixed)|released (a |the following )?(updates?|hotfix|patch|fix)|\bhotfix|security updates? (to address|have been|are deployed|deploy)|began deploying", re.I)
NOTA_FAB = re.compile(r"workaround|mitigat", re.I)
NOMBRA = re.compile(r"\bports?\b ?\d+|\d+/(tcp|udp)|\b(tcp|udp)\b|\b(http|https|ftp|tftp|telnet|ssh|snmp|modbus|dnp3|opc|s7|profinet|ethernet/ip|bacnet|smb|rdp|vnc|mqtt|upnp|dhcp|dns|ldap|ntp|iec 61850|iec 104|goose|cip)\b", re.I)
DEL_VECTOR = {"N": {"red"}, "A": {"red"}, "P": {"fisico"}}

def familia_del_vector(av, ui):
    if av in DEL_VECTOR:
        return DEL_VECTOR[av]
    return {"archivos"} if ui == "R" else {"local", "credenciales"}

def frases(t):
    t = re.sub(r"https?://\S+", " ", t)
    return [re.sub(r"[^a-z ]", "", re.sub(r"\s+", " ", s.lower())).strip()
            for s in re.split(r"(?<=[.;:])\s+|\n+|•", t) if s.strip()]

def vector(v):
    for s in v.get("scores", []):
        c = s.get("cvss_v3")
        if c and c.get("vectorString"):
            m = dict(p.split(":") for p in c["vectorString"].split("/")[1:])
            return m.get("AV"), m.get("PR"), m.get("UI")
    return None, None, None

def fabricante(d):
    for b in d.get("product_tree", {}).get("branches", []):
        if b.get("category") == "vendor":
            return b.get("name", "?").strip().lower()
    return "?"

def fecha(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))

def cargar(dir_):
    out = []
    for f in sorted(glob.glob(os.path.join(dir_, "*", "*.json"))):
        anio = int(os.path.basename(os.path.dirname(f)))
        if DESDE <= anio <= HASTA:
            out.append(json.load(open(f, encoding="utf-8")))
    return out

def sin_parche(v):
    fix = set()
    for r in v.get("remediations", []):
        if r["category"] == "vendor_fix" or (r["category"] == "mitigation" and PIDE_VERSION.search(r.get("details", ""))):
            fix.update(r.get("product_ids", []))
    afect = set(v.get("product_status", {}).get("known_affected", []))
    return bool(afect - fix)

def main(dir_, kev_path, salida):
    avisos = cargar(dir_)
    kev = {x["cveID"] for x in json.load(open(kev_path))["vulnerabilities"]}
    # 1) frases genéricas: aparecen en avisos de ≥3 fabricantes
    fabs_por_frase = defaultdict(set); avisos_por_frase = defaultdict(set)
    for d in avisos:
        fab = fabricante(d)
        ts = [x.get("text", "") for x in d["document"].get("notes", []) if NOTA_FAB.search(x.get("title", ""))]
        for v in d.get("vulnerabilities", []):
            ts += [r.get("details", "") for r in v.get("remediations", []) if r["category"] in ("mitigation", "workaround")]
        for t in set(ts):
            for s in frases(t):
                fabs_por_frase[s].add(fab); avisos_por_frase[s].add(d["document"]["tracking"]["id"])
    generica = {s for s, fs in fabs_por_frase.items()
                if len(s) > 25 and (len(fs) >= 3 or (len(avisos_por_frase[s]) >= 10 and not NOMBRA.search(s)))}
    filas = []; vistos = set()
    for d in avisos:
        fab = fabricante(d); tr = d["document"]["tracking"]
        # el fabricante a veces pone sus medidas en notas del documento («Workarounds», «Mitigating factors»)
        notas_fab = {x.get("text", "").strip() for x in d["document"].get("notes", [])
                     if NOTA_FAB.search(x.get("title", ""))}
        ini = fecha(tr["initial_release_date"])
        for v in d.get("vulnerabilities", []):
            if not v.get("product_status", {}).get("known_affected") or not sin_parche(v):
                continue
            av, pr, ui = vector(v)
            textos = sorted({r.get("details", "").strip() for r in v.get("remediations", [])
                             if r["category"] in ("mitigation", "workaround")} | notas_fab)
            texto = " ".join(textos)
            clave = (tr["id"], av, ui, tuple(textos))
            if clave in vistos:
                continue
            vistos.add(clave)
            fr = frases(texto)
            propias = [s for s in fr if s not in generica]
            fam = {k for k, rx in FAMILIAS.items() if rx.search(texto)}
            fam_propias = {k for k, rx in FAMILIAS.items() if any(rx.search(s) for s in propias)}
            concretas = fam_propias - {"vigilar"}
            if "elimina" in concretas:
                nivel = "elimina"
            elif av and concretas & familia_del_vector(av, ui):
                nivel = "corta_vector"
            elif concretas:
                nivel = "otro_vector"
            elif not texto.strip():
                nivel = "sin_texto"
            elif PIDE_VERSION.search(texto) or PARCHE_TEXTO.search(texto):
                nivel = "parche_parcial"
            elif NO_CONTROL["sustituir"].search(texto):
                nivel = "sustituir"
            elif NO_CONTROL["contactar"].search(texto):
                nivel = "solo_contactar"
            else:
                nivel = "sin_control_concreto"
            n_cves = len(d.get("vulnerabilities", []))
            filas.append({"fab": fab, "anio": ini.year, "edad_dias": (CORTE - ini).days,
                          "av": av, "pr": pr, "ui": ui, "cve": v.get("cve"), "kev": v.get("cve") in kev,
                          "nivel": nivel, "familias": sorted(fam_propias), "hay_texto": bool(fr),
                          "nombra_puerto_o_protocolo": bool(NOMBRA.search(" ".join(propias))),
                          "aviso": tr["id"], "cves_en_aviso": n_cves, "texto": texto[:600]})
    n = len(filas)
    def reparto(fs, clave="nivel"):
        c = Counter(f[clave] for f in fs); t = sum(c.values()) or 1
        return {"n": t, **{k: round(v / t, 3) for k, v in c.most_common()}}
    normales = [f for f in filas if f["cves_en_aviso"] < MEGA]
    edades = sorted(f["edad_dias"] for f in filas)
    def pct(p): return edades[int(p * (len(edades) - 1))]
    con_red = [f for f in filas if "red" in f["familias"]]
    k = [f for f in filas if f["kev"]]
    res = {"ventana": [DESDE, HASTA], "avisos": len(avisos),
           "frases_distintas": len(fabs_por_frase), "frases_genericas_3_fabricantes": len(generica),
           "casos_sin_parche": n, "avisos_con_casos": len({f["aviso"] for f in filas}),
           "casos_en_avisos_de_menos_de_%d_cve" % MEGA: len(normales),
           "nivel": reparto(filas), "nivel_sin_avisos_grandes": reparto(normales),
           "nivel_por_vector": {av: reparto([f for f in normales if f["av"] == av]) for av in ("N", "A", "L", "P")},
           "nivel_local_por_interaccion": {ui: reparto([f for f in normales if f["av"] == "L" and f["ui"] == ui]) for ui in ("R", "N")},
           "control_de_red_nombra_puerto_o_protocolo": round(sum(f["nombra_puerto_o_protocolo"] for f in con_red) / max(len(con_red), 1), 3),
           "casos_con_control_de_red": len(con_red),
           "control_de_red_en_vector_local": round(sum("red" in f["familias"] for f in normales if f["av"] == "L") / max(sum(f["av"] == "L" for f in normales), 1), 3),
           "edad_dias_p25_p50_p75_p90": [pct(.25), pct(.5), pct(.75), pct(.9)],
           "mas_de_1_anio": round(sum(e > 365 for e in edades) / n, 3),
           "mas_de_3_anios": round(sum(e > 3 * 365 for e in edades) / n, 3),
           "kev_sin_parche": {"cves": sorted({f["cve"] for f in k}), "nivel": reparto(k), "vector": reparto(k, "av")},
           "por_anio": {str(a): reparto([f for f in normales if f["anio"] == a]) for a in range(DESDE, HASTA + 1)}}
    json.dump(res, open(salida, "w"), indent=1, ensure_ascii=False)
    json.dump(filas, open(salida.replace(".json", "_filas.json"), "w"), ensure_ascii=False)
    print(json.dumps(res, indent=1, ensure_ascii=False))

if __name__ == "__main__":
    main(*sys.argv[1:4])
