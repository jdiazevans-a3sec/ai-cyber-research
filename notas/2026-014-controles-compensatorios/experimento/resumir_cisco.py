"""Resume los avisos CSAF de Cisco (2020-2026) a una línea por aviso.

Uso: python3 -I resumir_cisco.py <dir cisco> <salida.jsonl>
Cisco da los «Workarounds» por aviso (nota del documento), no por vulnerabilidad. Por aviso guarda:
el vector CVSS v3 (AV, UI) de la vulnerabilidad de mayor puntuación, las CVE, si hay vendor_fix, el
texto de «Workarounds» y las remediaciones workaround/mitigation, si la nota «Exploitation and Public
Announcements» dice que Cisco sabe de explotación, y la fecha de publicación.
"""
import glob, json, os, re, sys

EXPLOTADA = re.compile(r"\b(is|became|has become) aware of (attempted |active |limited )?exploitation|has been exploited|exploited in the wild|observed (attempted )?exploitation", re.I)

def main(dir_, salida):
    with open(salida, "w") as o:
        for f in sorted(glob.glob(os.path.join(dir_, "*.json"))):
            d = json.load(open(f, encoding="utf-8"))
            mejor, av, ui, fix, textos, cves = -1, None, None, False, set(), []
            for v in d.get("vulnerabilities", []):
                cves.append(v.get("cve"))
                for s in v.get("scores", []):
                    c = s.get("cvss_v3")
                    if c and c.get("vectorString") and c.get("baseScore", 0) > mejor:
                        p = dict(x.split(":") for x in c["vectorString"].split("/")[1:])
                        mejor, av, ui = c["baseScore"], p.get("AV"), p.get("UI")
                for r in v.get("remediations", []):
                    fix |= r["category"] == "vendor_fix"
                    if r["category"] in ("workaround", "mitigation"):
                        textos.add(r.get("details", "").strip())
            notas = {n.get("title"): n.get("text", "") for n in d["document"].get("notes", [])}
            if notas.get("Workarounds"):
                textos.add(notas["Workarounds"].strip())
            expl = notas.get("Exploitation and Public Announcements", "")
            o.write(json.dumps({"aviso": d["document"]["tracking"]["id"], "fecha": d["document"]["tracking"]["initial_release_date"],
                                "av": av, "ui": ui, "cves": [c for c in cves if c], "vendor_fix": fix,
                                "textos": sorted(textos), "explotada_cisco": bool(EXPLOTADA.search(expl)) and not re.search(r"not aware", expl, re.I)},
                               ensure_ascii=False) + "\n")

if __name__ == "__main__":
    main(*sys.argv[1:3])
