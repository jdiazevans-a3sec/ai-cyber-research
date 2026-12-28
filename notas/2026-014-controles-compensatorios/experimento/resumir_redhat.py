"""Resume el archivo VEX de Red Hat (CSAF) a una línea por CVE de 2020 a 2026.

Uso: python3 -I resumir_redhat.py <csaf_vex_*.tar> <salida.jsonl>   (tar ya descomprimido, o '-' para stdin)
Por CVE guarda: vector CVSS v3 (AV, UI), si hay vendor_fix, si algún producto queda «Affected»
(none_available) o «Will not fix» / «Out of support scope» / «Fix deferred» (no_fix_planned), los
textos distintos de mitigation y workaround, y la fecha de publicación.
"""
import json, re, sys, tarfile

def main(origen, salida):
    t = tarfile.open(fileobj=sys.stdin.buffer, mode="r|") if origen == "-" else tarfile.open(origen, mode="r|")
    out = open(salida, "w")
    for m in t:
        if not m.isfile() or not re.match(r"(\./)?20(2[0-6])/cve-", m.name):
            continue
        d = json.load(t.extractfile(m))
        for v in d.get("vulnerabilities", []):
            av = ui = None
            for s in v.get("scores", []):
                c = s.get("cvss_v3")
                if c and c.get("vectorString"):
                    p = dict(x.split(":") for x in c["vectorString"].split("/")[1:])
                    av, ui = p.get("AV"), p.get("UI"); break
            cats, textos, nofix = set(), set(), set()
            for r in v.get("remediations", []):
                cats.add(r["category"])
                if r["category"] in ("mitigation", "workaround"):
                    textos.add(r.get("details", "").strip())
                if r["category"] == "no_fix_planned":
                    nofix.add(r.get("details", "").strip())
            out.write(json.dumps({"cve": v.get("cve"), "fecha": v.get("release_date") or v.get("discovery_date"),
                                  "av": av, "ui": ui, "cats": sorted(cats), "no_fix": sorted(nofix),
                                  "textos": sorted(textos)}, ensure_ascii=False) + "\n")

if __name__ == "__main__":
    main(*sys.argv[1:3])
