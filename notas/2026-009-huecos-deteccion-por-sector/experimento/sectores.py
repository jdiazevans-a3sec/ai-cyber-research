"""Sectores objetivo por grupo ATT&CK, extraídos de la descripción con un diccionario de palabras clave."""
import json, re, sys
SECT = {
 "financiero": r"financial (institution|sector|services|organi[sz]ation|industr)|\bbank|banking|\batm\b|swift|payment|fintech|cryptocurrenc|insurance|investment",
 "telco": r"telecom|telecommunication|internet service provider|\bisps?\b|mobile operator",
 "salud": r"health ?care|hospital(?!ity)|medical|pharmaceutical|biotech",
 "gobierno": r"government|ministry|ministries|diplomat|embass|public sector|municipal",
 "defensa": r"defen[cs]e|military|armed forces|aerospace",
 "energia": r"\benergy\b|oil and gas|\boil\b|utilit|electric|power grid|nuclear|petrochemical",
 "educacion": r"universit|academ|education|research institut|think tank",
 "manufactura": r"manufactur|industrial|engineering|automotive|semiconductor",
 "tecnologia": r"\btechnology\b|software|\bit (service|compan|provider)|managed service provider|\bmsps?\b|cloud provider",
 "transporte": r"transportation|aviation|airline|maritime|shipping|logistics|railway",
 "retail_hosteleria": r"retail|hospitality|hotel|restaurant|point of sale|\bpos\b|gaming|casino|e-commerce",
 "medios": r"\bmedia\b|journalis|news|entertainment|broadcast",
}
# Frases que nombran a quien ATACA o a una técnica, no al sector atacado (ajustado sobre una muestra de 40 pares, semilla 2026).
RUIDO = [
 (r"defen[cs]e industrial base", "defense"),
 (r"ministry of [a-z ]*(security|intelligence)", " "),
 (r"(sponsored|associated with|attributed to|linked to|nexus to|behalf of|backed by|support of)( the)? [a-z' -]{0,30}government", " "),
 (r"non-?governmental", " "),
 (r"operational technology|reverse engineering|social engineering|defen[cs]e evasion|security (software|products?)|news ?letter", " "),
 (r"software supply chain|underlying software|science and technology development", " "),
]
def depurar(d):
    for p, r in RUIDO: d = re.sub(p, r, d)
    return d
def limpiar(t): return re.sub(r"\(Citation:[^)]*\)","",re.sub(r"\[([^\]]+)\]\([^)]*\)",r"\1",t or ""))
def main(src,out):
    O=json.load(open(src))["objects"]
    G=[o for o in O if o["type"]=="intrusion-set" and not o.get("revoked") and not o.get("x_mitre_deprecated")]
    res={}
    for g in G:
        d=depurar(limpiar(g.get("description","")).lower())
        gid=next(r["external_id"] for r in g["external_references"] if r.get("source_name")=="mitre-attack")
        res[gid]={"nombre":g["name"],"sectores":sorted(k for k,p in SECT.items() if re.search(p,d))}
    json.dump(res,open(out,"w"),indent=1,ensure_ascii=False)
    n=sum(1 for v in res.values() if v["sectores"])
    print(f"{len(res)} grupos, {n} con sector")
    from collections import Counter
    print(Counter(s for v in res.values() for s in v["sectores"]).most_common())
if __name__=="__main__": main(*sys.argv[1:3])
