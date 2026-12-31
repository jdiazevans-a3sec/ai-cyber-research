"""Nota 2026-020: ciclo de vida de las reglas públicas de detección (Sigma, Splunk ESCU, Elastic).

Uso: python3 -I ciclo.py <carpeta_repos> <salida.json> [<muestra.csv>]
Lee solo el historial de git (commits de la rama principal, un cambio por PR) de los commits fijados.
"""
import collections
import csv
import json
import os
import random
import re
import statistics
import subprocess
import sys
from datetime import date

REPOS = {
    "sigma": {"commit": "7421f5e4ffa9edc630c54fcd7dd34c57203ac1c8", "ext": ".yml",
              "reglas": re.compile(r"^rules(-[a-z-]+)?/"), "retirada": re.compile(r"^deprecated/")},
    "security_content": {"commit": "f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba", "ext": ".yml",
                         "reglas": re.compile(r"^detections/(?!deprecated/)"), "retirada": re.compile(r"^detections/deprecated/")},
    "detection-rules": {"commit": "ac02ecf0d4129ee9aacb4d547982ae06c8d5435a", "ext": ".toml",
                        "reglas": re.compile(r"^rules(_building_block)?/(?!_deprecated/)"),
                        "retirada": re.compile(r"^rules/_deprecated/")},
}
# Cómo marca cada repositorio un afinado en el título del PR. ESCU no lo marca: no se mide ahí.
AFINADO = {
    "sigma": re.compile(r"false[ _-]?positive|\bfps?\b|noise|noisy|\btun(e|ed|ing)\b|exclu|whitelist|allowlist|"
                        r"\bfilters?\b|benign", re.I),
    "detection-rules": re.compile(r"^\[(rule )?tuning\]|false[ _-]?positive|\bfps?\b|noise|noisy|exclu", re.I),
    "security_content": None,
}
MASIVO = 20  # un commit que toca más reglas que esto se trata como cambio masivo (formato, metadatos)
CORTE = date(2026, 1, 1)  # reglas nacidas antes de esta fecha tienen al menos un año de vida observable


def anonimo(s):
    """Quita de un título de PR el usuario o la cuenta de quien lo envió."""
    s = re.sub(r"Merge PR #\d+ from @\S+ - ", "", s)
    s = re.sub(r"Merge pull request #\d+ from [^/\s]+/", "Rama: ", s)
    return re.sub(r"@\w[\w-]*", "@…", s)


def historial(ruta, commit):
    out = subprocess.run(["git", "-C", ruta, "log", commit, "--first-parent", "--diff-merges=first-parent", "-M100%", "--no-ext-diff",
                          "--name-status", "--reverse", "--format=@@%H|%cs|%s"],
                         capture_output=True, text=True, check=True).stdout
    commits, cur = [], None
    for l in out.splitlines():
        if l.startswith("@@"):
            h, d, s = l[2:].split("|", 2)
            cur = {"h": h, "d": date.fromisoformat(d), "s": s, "f": []}
            commits.append(cur)
        elif l.strip() and cur is not None:
            p = l.split("\t")
            cur["f"].append((p[0][0], p[1:]))
    return commits


def ciclo(ruta, cfg, muestra, masivo_umbral=None):
    masivo_umbral = masivo_umbral or MASIVO
    es_regla = lambda p: p.endswith(cfg["ext"]) and (cfg["reglas"].match(p) or cfg["retirada"].match(p))
    vivas = {}   # ruta actual -> id
    reglas = {}  # id -> datos
    sig = 0
    for c in historial(ruta, cfg["commit"]):
        tocadas = [x for x in c["f"] if any(es_regla(p) for p in x[1])]
        # Un traslado con cambios sale como baja y alta en el mismo commit: se emparejan por nombre de fichero.
        bajas = {os.path.basename(ps[0]): ps[0] for t, ps in tocadas if t == "D" and ps[0] in vivas}
        nuevas = []
        for t, ps in tocadas:
            b = os.path.basename(ps[0])
            if t == "A" and b in bajas:
                nuevas.append(("R", [bajas.pop(b), ps[0]]))
            elif not (t == "D" and os.path.basename(ps[0]) in {os.path.basename(p[0]) for tt, p in tocadas if tt == "A"}
                      and ps[0] in vivas):
                nuevas.append((t, ps))
        tocadas = nuevas
        masivo = len(tocadas) > masivo_umbral
        for tipo, ps in tocadas:
            if tipo == "A" and es_regla(ps[0]):
                if cfg["retirada"].match(ps[0]):
                    continue
                sig += 1
                vivas[ps[0]] = sig
                reglas[sig] = {"alta": c["d"], "cambios": [], "baja": None}
            elif tipo == "R" and ps[0] in vivas:
                i = vivas.pop(ps[0])
                if cfg["retirada"].match(ps[1]) or not es_regla(ps[1]):
                    reglas[i]["baja"] = reglas[i]["baja"] or c["d"]
                else:
                    vivas[ps[1]] = i
                    if tipo == "R" and not masivo:
                        reglas[i]["cambios"].append((c["d"], c["s"], c["h"]))
            elif tipo == "M" and ps[0] in vivas:
                if not masivo:
                    reglas[vivas[ps[0]]]["cambios"].append((c["d"], c["s"], c["h"]))
            elif tipo == "D" and ps[0] in vivas:
                reglas[vivas.pop(ps[0])]["baja"] = c["d"]
    return reglas


def resumen(reglas, hoy, nombre, muestra):
    FP = AFINADO[nombre] or re.compile(r"(?!x)x")
    n = len(reglas)
    viejas = {i: r for i, r in reglas.items() if r["alta"] < CORTE}
    con_cambio = sum(1 for r in viejas.values() if any(d > r["alta"] for d, _, _ in r["cambios"]))
    fp_dias, arr_dias, fp_reglas, fp_90 = [], [], 0, 0
    primer = []
    tasa = []
    for r in viejas.values():
        fin = r["baja"] or hoy
        vida = max((fin - r["alta"]).days, 1)
        posteriores = [(d, s) for d, s, _ in r["cambios"] if d > r["alta"]]
        tasa.append(len(posteriores) / (vida / 365.25))
        if posteriores:
            primer.append((posteriores[0][0] - r["alta"]).days)
        f = [d for d, s in posteriores if FP.search(s)]
        if f:
            fp_reglas += 1
            dd = (f[0] - r["alta"]).days
            fp_dias.append(dd)
            fp_90 += dd <= 90
    bajas = [r for r in reglas.values() if r["baja"]]
    vivas_hoy = [r for r in reglas.values() if not r["baja"]]
    quietud = [(hoy - max([r["alta"]] + [d for d, _, _ in r["cambios"]])).days for r in vivas_hoy]
    vidas_baja = [(r["baja"] - r["alta"]).days for r in bajas]
    # carga mensual de mantenimiento en los últimos 24 meses: cambios por cada 100 reglas vivas
    meses = []
    for k in range(24):
        y, m = hoy.year, hoy.month - 1 - k
        while m < 1:
            m += 12; y -= 1
        ini = date(y, m, 1); fin = date(y + (m == 12), m % 12 + 1, 1)
        vivas = sum(1 for r in reglas.values() if r["alta"] < fin and (r["baja"] is None or r["baja"] >= ini))
        cambios = sum(1 for r in reglas.values() for d, _, _ in r["cambios"] if ini <= d < fin and d > r["alta"])
        fps = sum(1 for r in reglas.values() for d, s, _ in r["cambios"] if ini <= d < fin and d > r["alta"] and FP.search(s))
        meses.append((100 * cambios / vivas if vivas else 0, 100 * fps / vivas if vivas else 0))
    for i, r in reglas.items():
        for d, s, h in r["cambios"]:
            if d > r["alta"] and FP.search(s):
                muestra.append([nombre, h[:12], anonimo(s)[:140]])
    p = lambda a, b: round(100 * a / b, 1) if b else 0.0
    return {
        "reglas_nacidas": n, "nacidas_antes_de_2026": len(viejas), "retiradas": len(bajas),
        "retiradas_pct": p(len(bajas), n),
        "vida_de_las_retiradas_dias_mediana": statistics.median(vidas_baja) if vidas_baja else None,
        "cambiadas_tras_nacer_pct": p(con_cambio, len(viejas)),
        "cambios_por_regla_y_anio_mediana": round(statistics.median(tasa), 2) if tasa else None,
        "cambios_por_regla_y_anio_p75": round(statistics.quantiles(tasa, n=4)[2], 2) if tasa else None,
        "dias_hasta_primer_cambio_mediana": statistics.median(primer) if primer else None,
        "primer_cambio_en_90_dias_pct": p(sum(1 for d in primer if d <= 90), len(primer)),
        "afinado_medible_por_mensaje": AFINADO[nombre] is not None,
        "con_afinado_pct": p(fp_reglas, len(viejas)),
        "dias_hasta_primer_afinado_mediana": statistics.median(fp_dias) if fp_dias else None,
        "primer_afinado_en_90_dias_pct": p(fp_90, fp_reglas),
        "cambios_mes_por_100_reglas_mediana_24m": round(statistics.median(m for m, _ in meses), 1),
        "afinados_mes_por_100_reglas_mediana_24m": round(statistics.median(f for _, f in meses), 2),
        "masivos_excluidos_umbral": MASIVO,
        "vivas": len(vivas_hoy),
        "vivas_sin_tocar_mas_de_2_anios_pct": p(sum(1 for q in quietud if q > 730), len(vivas_hoy)),
        "dias_desde_el_ultimo_cambio_mediana": statistics.median(quietud) if quietud else None,
    }


def main(carpeta, salida, muestra_csv=None):
    res, muestra = {}, []
    for nombre, cfg in REPOS.items():
        hoy = date.fromisoformat(subprocess.run(["git", "-C", os.path.join(carpeta, nombre), "log", "-1", "--format=%cs",
                                                 cfg["commit"]], capture_output=True, text=True, check=True).stdout.strip())
        res[nombre] = resumen(ciclo(os.path.join(carpeta, nombre), cfg, muestra), hoy, nombre, muestra)
        res[nombre]["fecha_del_commit"] = hoy.isoformat()
        sens = {}
        for u in (10, 50):
            r = resumen(ciclo(os.path.join(carpeta, nombre), cfg, [], u), hoy, nombre, [])
            sens[str(u)] = {k: r[k] for k in ("cambiadas_tras_nacer_pct", "cambios_mes_por_100_reglas_mediana_24m",
                                              "vivas_sin_tocar_mas_de_2_anios_pct", "retiradas_pct")}
        res[nombre]["sensibilidad_umbral_masivo"] = sens
    with open(salida, "w", encoding="utf-8") as o:
        json.dump(res, o, ensure_ascii=False, indent=1, sort_keys=True)
        o.write("\n")
    if muestra_csv:
        unicos = sorted({tuple(m) for m in muestra})
        random.seed(20)
        with open(muestra_csv, "w", newline="", encoding="utf-8") as o:
            w = csv.writer(o, lineterminator="\n")
            w.writerow(["repo", "commit", "mensaje"])
            w.writerows(random.sample(unicos, 30))  # solo Sigma y Elastic marcan afinados


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
