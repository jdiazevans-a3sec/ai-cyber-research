"""Resume los documentos CVRF mensuales del MSRC (2020-2026) a una línea por CVE asignada por Microsoft.

Uso: python3 -I resumir_msrc.py <dir msrc> <salida.jsonl>
Por CVE guarda: vector CVSS v3 (AV, UI), si hay vendor fix (tipo 2), los textos de workaround (0) y
mitigation (1), si la FAQ habla de mitigar, deshabilitar o bloquear, si el MSRC la marca como explotada («Exploited:Yes») y la fecha de publicación.
Solo cuenta las CVE cuya CNA es Microsoft (nota de tipo 8 «Microsoft»): las de Chromium, Linux o
de terceros que el MSRC reproduce para Edge o Azure Linux no son de Microsoft.
"""
import glob, html, json, os, re, sys

def limpio(t):
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", t or ""))).strip()

def main(dir_, salida):
    vistos = {}
    for f in sorted(glob.glob(os.path.join(dir_, "*.json"))):
        d = json.load(open(f, encoding="utf-8"))
        for v in d.get("Vulnerability") or []:
            if not any(n.get("Type") == 8 and n.get("Title") == "Microsoft" for n in v.get("Notes", [])):
                continue
            av = ui = None
            for s in v.get("CVSSScoreSets") or []:
                if s.get("Vector"):
                    p = dict(x.split(":") for x in s["Vector"].split("/")[1:] if ":" in x)
                    av, ui = p.get("AV"), p.get("UI"); break
            tipos = {r.get("Type") for r in v.get("Remediations") or []}
            textos = sorted({limpio((r.get("Description") or {}).get("Value")) for r in v.get("Remediations") or []
                             if r.get("Type") in (0, 1)} - {""})
            explotada = any("Exploited:Yes" in ((t.get("Description") or {}).get("Value") or "") for t in v.get("Threats") or [])
            rh = v.get("RevisionHistory") or []
            fecha = (rh[0].get("Date") if rh else None) or d["DocumentTracking"]["InitialReleaseDate"]
            accion = next((limpio(n.get("Value")) for n in v.get("Notes", []) if n.get("Title") == "Customer Action Required"), "")
            faq = " ".join(limpio(n.get("Value")) for n in v.get("Notes", []) if n.get("Title") == "FAQ")
            vistos[v["CVE"]] = {"cve": v["CVE"], "fecha": fecha, "accion_cliente": accion,
                                "faq_habla_de_medida": bool(re.search(r"mitigat|workaround|disabl|block", faq, re.I)),
                                "av": av, "ui": ui, "vendor_fix": 2 in tipos, "textos": textos, "explotada_msrc": explotada}
    with open(salida, "w") as o:
        for x in vistos.values():
            o.write(json.dumps(x, ensure_ascii=False) + "\n")

if __name__ == "__main__":
    main(*sys.argv[1:3])
