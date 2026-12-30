"""Nota 2026-018 (parte B): resultados públicos de las evaluaciones ATT&CK de MITRE.

Turla (2023): detección y protección de 29 productos, entre ellos CrowdStrike, SentinelOne y Elastic.
Enterprise 2024 (er6) y 2025 (er7): detección y ruido (pasos benignos) de los productos que participaron.
Uso: python3 -I evals.py <dir_evals> <salida.json>
"""
import collections, glob, json, os, statistics, sys

ORDEN = {"None": 0, "N/A": 0, "Not reported": 0, "Telemetry": 1, "General": 2, "Tactic": 3, "Technique": 4}
FOCO = ("crowdstrike", "sentinelone", "elastic")


def cargar(f):
    return json.load(open(f, encoding="utf-8"))[0]["adversaries"][0]


def pasos(x):
    for v in x["Detections_By_Step"].values():
        for st in v["Steps"]:
            for ss in st["Substeps"]:
                if "Detections" in ss and not ss.get("Is_Setup"):
                    yield ss


def deteccion(x):
    ataque = ruido = 0
    tecnica = alguna = retrasada = con_retraso = 0
    falsos = 0
    for ss in pasos(x):
        tipos = [d["Detection_Type"] for d in ss["Detections"]]
        if ss.get("Noise_Category"):
            ruido += 1
            falsos += any(t == "Reported" for t in tipos)
            continue
        ataque += 1
        mejor = max((ORDEN.get(t, 0) for t in tipos), default=0)
        tecnica += mejor >= 4
        alguna += mejor >= 1
        analiticas = [d for d in ss["Detections"] if ORDEN.get(d["Detection_Type"], 0) >= 2]
        if analiticas:
            retrasada += all("Delayed" in d["Modifiers"] for d in analiticas)
            con_retraso += any("Delayed" in d["Modifiers"] for d in analiticas)
    pct = lambda a, b: round(100 * a / b, 1) if b else None
    return {"pasos": ataque, "tecnica_pct": pct(tecnica, ataque), "alguna_pct": pct(alguna, ataque),
            "solo_retrasada_pct": pct(retrasada, ataque), "alguna_retrasada_pct": pct(con_retraso, ataque),
            "pasos_ruido": ruido, "ruido_alertado": falsos}


def _orden(sub):
    return [int(p) if p.isdigit() else p for p in sub.split(".")]


def proteccion(x):
    pruebas = (x.get("Protections") or {}).get("Protection_Tests") or []
    if not pruebas:
        return None
    bloq = 0
    avance = []
    tacticas = collections.Counter()
    tecnicas = collections.Counter()
    for t in pruebas:
        ss = sorted(t["Substeps"], key=lambda s: _orden(s["Substep"]))  # la API no los da en orden
        idx = [i for i, s in enumerate(ss) if s["Protection_Type"] == "Blocked"]
        if idx:
            bloq += 1
            avance.append(idx[0] / len(ss))      # fracción de la prueba que corrió antes del bloqueo
            tacticas[ss[idx[0]]["Tactic"]["Tactic_Name"]] += 1
            tecnicas[ss[idx[0]]["Technique"]["Technique_Id"]] += 1
    return {"pruebas": len(pruebas), "bloqueadas": bloq,
            "avance_antes_del_bloqueo_mediana": round(statistics.median(avance), 2) if avance else None,
            "avances": [round(a, 3) for a in avance], "tactica_del_bloqueo": dict(tacticas), "tecnica_del_bloqueo": dict(tecnicas)}


def main(d, salida):
    res = {}
    for ronda in ("turla", "er6", "er7"):
        filas = {}
        for f in sorted(glob.glob(os.path.join(d, f"*-{ronda}.json"))):
            p = os.path.basename(f)[: -len(f"-{ronda}.json")]
            x = cargar(f)
            prot = proteccion(x) if "Protection Capability" in x["Participant_Capabilities"] else None
            filas[p] = {"anio": x["Evaluation_Year"], "deteccion": deteccion(x), "proteccion": prot}
        todos = list(filas.values())
        med = lambda k: round(statistics.median([v["deteccion"][k] for v in todos]), 1)
        resumen = {"productos": len(todos), "tecnica_pct_mediana": med("tecnica_pct"),
                   "alguna_retrasada_pct_mediana": med("alguna_retrasada_pct"),
                   "con_algo_retrasado": sum(1 for v in todos if v["deteccion"]["alguna_retrasada_pct"])}
        prot = [v["proteccion"] for v in todos if v["proteccion"]]
        if prot:
            resumen["con_proteccion"] = len(prot)
            resumen["todas_bloqueadas"] = sum(1 for p in prot if p["bloqueadas"] == p["pruebas"])
            tac = collections.Counter()
            tec = collections.Counter()
            for p in prot:
                tac.update(p["tactica_del_bloqueo"])
                tec.update(p["tecnica_del_bloqueo"])
            resumen["tactica_del_bloqueo_todos"] = dict(tac)
            resumen["tecnica_del_bloqueo_todos"] = dict(tec.most_common(8))
            resumen["primer_paso_bloqueado_pct"] = round(100 * sum(sum(1 for a in p["avances"] if a == 0) for p in prot) / sum(len(p["avances"]) for p in prot), 1)
            resumen["avance_mediana_todos"] = round(statistics.median(p["avance_antes_del_bloqueo_mediana"] for p in prot if p["avance_antes_del_bloqueo_mediana"] is not None), 2)
            resumen["bloqueadas_pct_mediana"] = round(statistics.median(100 * p["bloqueadas"] / p["pruebas"] for p in prot), 1)
        res[ronda] = {"resumen": resumen, "foco": {p: filas[p] for p in FOCO if p in filas},
                      "todos": filas}
    json.dump(res, open(salida, "w", encoding="utf-8"), ensure_ascii=False, indent=1, sort_keys=True)
    open(salida, "a").write("\n")


if __name__ == "__main__":
    main(*sys.argv[1:3])
