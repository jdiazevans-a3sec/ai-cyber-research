"""Avisos ICS de CISA (CSAF, TLP:WHITE): ¿hay parche para cada producto afectado? ¿Qué se recomienda si no?

Uso: python3 -I avisos_ot.py <dir csaf_files/OT/white> <salida.json>
Unidad: producto afectado dentro de un aviso (aviso × product_id en known_affected de alguna
vulnerabilidad). Se cuenta una vez aunque el aviso traiga cientos de CVE (los de componentes de
terceros de un mismo equipo inflarían cualquier recuento por par vulnerabilidad-producto).
  con_parche  para TODAS sus vulnerabilidades hay vendor_fix, o una mitigation que pide instalar
              una versión concreta («update to version 3.2», «implement release 5.35.2»)
  sin_parche  alguna vulnerabilidad del producto solo tiene none_available, no_fix_planned o
              mitigaciones genéricas (segmentar, restringir…)
Además, en los avisos con algún producto sin parche, clasifica por palabras los controles
compensatorios que se recomiendan, y mide cuántos parches piden contactar con el fabricante.
"""
import glob, json, os, re, sys
from collections import Counter, defaultdict

DESDE, HASTA = 2020, 2026
PIDE_VERSION = re.compile(
    r"\b(update|upgrade|patch|install|implement|apply|migrate|download)\w*\b.{0,100}?"
    r"\b(version|release|firmware|v\d|\d+\.\d+|latest|later|newer|hotfix|service pack|patch)\b"
    r"|has (provided|released) (a )?(fix|patch|update|new version)|fixed in", re.I | re.S)
CONTACTO = re.compile(r"\bcontact\b.{0,60}\b(vendor|support|sales|representative|service|technical|customer|local)\b", re.I | re.S)
CONTROLES = {
    "segmentar_o_aislar": r"segment|isolat|air[- ]?gap|behind firewall|not accessible from the internet|minimi[sz]e network exposure|separate.{0,30}network",
    "cortafuegos_o_restringir_acceso": r"firewall|access control list|\bacl\b|allow[- ]?list|whitelist|restrict.{0,30}access|limit.{0,30}access|trusted (personnel|users|networks)",
    "vpn_acceso_remoto": r"\bvpn\b|virtual private network|remote access",
    "deshabilitar_funcion_o_puerto": r"disabl|turn off|deactivat|close.{0,20}port|unused (port|service)",
    "credenciales_y_autenticacion": r"password|credential|authenticat|multi-?factor|\bmfa\b",
    "vigilar_registros": r"monitor|logging|audit log|detect",
    "fisico": r"physical(ly)? (access|security|protect)",
}
CONTROLES = {k: re.compile(v, re.I) for k, v in CONTROLES.items()}

def fabricante(d):
    for pt in d.get("product_tree", {}).get("branches", []):
        if pt.get("category") == "vendor":
            return pt.get("name", "?")
    return "?"

def productos(d):
    """{product_id: True si tiene parche para todas sus vulnerabilidades}."""
    estado = {}
    for v in d.get("vulnerabilities", []):
        cubre = defaultdict(lambda: False)
        for r in v.get("remediations", []):
            if r["category"] == "vendor_fix" or (r["category"] == "mitigation" and PIDE_VERSION.search(r.get("details", ""))):
                for p in r.get("product_ids", []):
                    cubre[p] = True
            elif r["category"] in ("none_available", "no_fix_planned"):
                for p in r.get("product_ids", []):
                    cubre[p] = cubre[p] or False
        for p in v.get("product_status", {}).get("known_affected", []):
            estado[p] = estado.get(p, True) and cubre[p]
    return estado

def main(dir_, salida):
    tot = Counter(); por_anio = defaultdict(Counter); por_fab = defaultdict(Counter)
    ctrl = Counter(); avisos = avisos_sin = 0; vf = vf_contacto = 0; sin_texto = 0
    for f in sorted(glob.glob(os.path.join(dir_, "*", "*.json"))):
        anio = int(os.path.basename(os.path.dirname(f)))
        if not DESDE <= anio <= HASTA:
            continue
        d = json.load(open(f, encoding="utf-8")); avisos += 1
        est = productos(d)
        fab = fabricante(d)
        for ok in est.values():
            k = "con_parche" if ok else "sin_parche"
            tot[k] += 1; por_anio[anio][k] += 1; por_fab[fab][k] += 1
        textos = []
        for v in d.get("vulnerabilities", []):
            for r in v.get("remediations", []):
                if r["category"] == "vendor_fix":
                    vf += 1; vf_contacto += bool(CONTACTO.search(r.get("details", "")))
                elif r["category"] in ("mitigation", "workaround"):
                    textos.append(r.get("details", ""))
        # los consejos generales de CISA (defensa en profundidad) van en document.notes
        if est and not all(est.values()):
            avisos_sin += 1
            t = " ".join(textos)
            if not t.strip():
                sin_texto += 1
            for c, rx in CONTROLES.items():
                ctrl[c] += bool(rx.search(t))
    n = sum(tot.values())
    fabs = sorted(por_fab.items(), key=lambda x: -sum(x[1].values()))[:8]
    res = {"ventana": [DESDE, HASTA], "avisos": avisos, "productos_en_avisos": n,
           "productos_sin_parche": tot["sin_parche"], "sin_parche_pct": round(tot["sin_parche"] / n, 4),
           "avisos_con_algun_producto_sin_parche": avisos_sin,
           "avisos_con_algun_producto_sin_parche_pct": round(avisos_sin / avisos, 4),
           "por_anio": {str(a): {"productos": sum(c.values()), "sin_parche_pct": round(c["sin_parche"] / sum(c.values()), 4)}
                        for a, c in sorted(por_anio.items())},
           "fabricantes_con_mas_productos": {f: {"productos": sum(c.values()), "sin_parche_pct": round(c["sin_parche"] / sum(c.values()), 4)} for f, c in fabs},
           "controles_en_avisos_sin_parche": {c: round(v / avisos_sin, 3) for c, v in ctrl.most_common()},
           "avisos_sin_parche_sin_texto_de_mitigacion": sin_texto,
           "parches_que_piden_contactar_al_fabricante_pct": round(vf_contacto / vf, 4)}
    json.dump(res, open(salida, "w"), indent=1, ensure_ascii=False)
    print(json.dumps(res, indent=1, ensure_ascii=False))

if __name__ == "__main__":
    main(*sys.argv[1:3])
