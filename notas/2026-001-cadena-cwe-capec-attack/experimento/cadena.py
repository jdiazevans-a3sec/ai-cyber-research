"""Compara la atribución CVE -> técnica ATT&CK por cadena de catálogos
(CVE -> CWE -> CAPEC -> ATT&CK) con los mapeos manuales del CTID.

Solo datos públicos. Uso:
  python -I cadena.py <kev.csv> <cwe_1000.csv> <capec_1000.csv> <ctid_attack_to_cve.csv> <cwe_de_cves_ctid.csv>

<kev.csv> y <cwe_de_cves_ctid.csv> tienen columnas cveID y cwes (lista separada por comas).
"""
import csv
import json
import re
import statistics
import sys

csv.field_size_limit(10**8)


def tec(t):
    t = t.strip().upper().lstrip("T")
    return "T" + t if t else ""


def padre(t):
    return t.split(".")[0]


def cwes_por_cve(p):
    out = {}
    with open(p, encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            out[r["cveID"].strip()] = {c.strip() for c in (r.get("cwes") or "").split(",") if c.strip().startswith("CWE-")}
    return out


def cargar(kev_p, cwe_p, capec_p, ctid_p):
    kev = cwes_por_cve(kev_p)
    cwe_capec = {}
    with open(cwe_p, encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            ids = set(re.findall(r"::(\d+)", r.get("Related Attack Patterns") or ""))
            cwe_capec.setdefault("CWE-" + r["CWE-ID"].strip(), set()).update(ids)
    capec_attack = {}
    with open(capec_p, encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            cid = r["'ID"].strip() if "'ID" in r else r["ID"].strip()
            att = set()
            for m in re.finditer(r"TAXONOMY NAME:ATTACK:ENTRY ID:([\d.]+)", r.get("Taxonomy Mappings") or ""):
                att.add(tec(m.group(1)))
            capec_attack[cid] = att
            for w in re.findall(r"::(\d+)", r.get("Related Weaknesses") or ""):
                cwe_capec.setdefault("CWE-" + w, set()).add(cid)
    ctid = {}
    with open(ctid_p, encoding="utf-8-sig") as f:
        for r in csv.DictReader(f):
            ts = set()
            for col in ("Primary Impact", "Secondary Impact", "Exploitation Technique", "Uncategorized"):
                ts |= {tec(x) for x in (r.get(col) or "").split(";") if x.strip()}
            ctid[r["CVE ID"].strip()] = ts
    return kev, cwe_capec, capec_attack, ctid


def cadena(cwes, cwe_capec, capec_attack):
    capecs = set().union(*(cwe_capec.get(c, set()) for c in cwes)) if cwes else set()
    tecs = set().union(*(capec_attack.get(c, set()) for c in capecs)) if capecs else set()
    return capecs, tecs


def main(args):
    kev, cwe_capec, capec_attack, ctid = cargar(*args[:4])
    cwe_ctid = cwes_por_cve(args[4])
    genericas = {"NVD-CWE-Other", "NVD-CWE-noinfo"}
    res = {}
    # 1. Cobertura de la cadena sobre todo KEV
    n = len(kev)
    con_cwe = [c for c, w in kev.items() if w - genericas]
    con_capec = con_tec = 0
    tamanos = []
    for c in con_cwe:
        capecs, tecs = cadena(kev[c], cwe_capec, capec_attack)
        con_capec += bool(capecs)
        if tecs:
            con_tec += 1
            tamanos.append(len(tecs))
    res["kev"] = {
        "cves": n,
        "con_cwe_especifica": len(con_cwe),
        "con_capec": con_capec,
        "con_tecnica_por_cadena": con_tec,
        "tecnicas_por_cve_mediana": statistics.median(tamanos) if tamanos else 0,
        "tecnicas_por_cve_p90": sorted(tamanos)[int(0.9 * len(tamanos))] if tamanos else 0,
    }
    # 2. Acuerdo con CTID donde hay ambos
    con_ref = [c for c in ctid if ctid[c]]
    comunes = [c for c in con_ref if cwe_ctid.get(c, set()) - genericas]
    eval_ = {"cves_ctid_con_tecnica": len(con_ref), "con_cwe_especifica": len(comunes)}
    # Línea base trivial: predecir siempre la técnica de referencia más frecuente
    from collections import Counter
    frec = Counter(padre(t) for c in con_ref for t in ctid[c])
    top, _ = frec.most_common(1)[0]
    eval_["linea_base_tecnica_mas_frecuente"] = top
    eval_["linea_base_acierto"] = sum(1 for c in con_ref if top in {padre(t) for t in ctid[c]})
    acierto_exacto = acierto_padre = con_tec = 0
    precisiones, recalls, tam = [], [], []
    for c in comunes:
        _, tecs = cadena(cwe_ctid[c], cwe_capec, capec_attack)
        ref = ctid[c]
        if not ref:
            continue
        if not tecs:
            continue
        con_tec += 1
        inter = tecs & ref
        inter_p = {padre(t) for t in tecs} & {padre(t) for t in ref}
        acierto_exacto += bool(inter)
        acierto_padre += bool(inter_p)
        tam.append(len({padre(t) for t in tecs}))
        precisiones.append(len(inter_p) / len({padre(t) for t in tecs}))
        recalls.append(len(inter_p) / len({padre(t) for t in ref}))
    eval_.update({
        "con_tecnica_por_cadena": con_tec,
        "al_menos_una_coincidencia_exacta": acierto_exacto,
        "al_menos_una_coincidencia_tecnica_padre": acierto_padre,
        "precision_media_padre": round(statistics.mean(precisiones), 3) if precisiones else 0,
        "recall_medio_padre": round(statistics.mean(recalls), 3) if recalls else 0,
        "tecnicas_padre_por_cve_mediana": statistics.median(tam) if tam else 0,
    })
    res["acuerdo_ctid"] = eval_
    # 3. Tamaño del catálogo
    res["catalogo"] = {
        "capec_con_attack": sum(1 for v in capec_attack.values() if v),
        "capec_total": len(capec_attack),
        "cwe_con_capec": sum(1 for v in cwe_capec.values() if v),
    }
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1:6])
