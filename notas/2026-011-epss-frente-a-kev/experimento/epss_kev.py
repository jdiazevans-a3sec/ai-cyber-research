"""EPSS frente a KEV: ¿anticipa EPSS qué CVE entrarán en KEV?

Uso: python3 -I epss_kev.py <kev.json> <dir_semanal> <dir_vispera> <salida.json>
Solo biblioteca estándar. Lee las fotos semanales epss-AAAA-MM-DD.csv.gz.
"""
import datetime as dt, gzip, json, math, os, statistics as st, sys
from collections import defaultdict

UMBRALES = (0.01, 0.05, 0.1, 0.5)
PERCENTILES = (0.90, 0.95, 0.99)
VENTANA = 90  # días tras la foto en los que se mira si entra en KEV

def fecha(s): return dt.date.fromisoformat(s[:10])

def wilson(k, n, z=1.96):
    """Intervalo de Wilson al 95 % para una proporción."""
    if not n:
        return None
    p = k / n; d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(c - h, 3), round(c + h, 3)]

def leer_kev(ruta):
    d = json.load(open(ruta))
    kev = {v["cveID"]: v for v in d["vulnerabilities"]}
    return d["catalogVersion"], kev

def fotos(dir_):
    for n in sorted(os.listdir(dir_)):
        if n.startswith("epss-") and n.endswith(".csv.gz"):
            yield fecha(n[5:15]), os.path.join(dir_, n)

def vispera(dir_, alta, inicio):
    """Puntuación del día anterior a la entrada en KEV (foto diaria)."""
    por_dia = defaultdict(set)
    for c, a in alta.items():
        if a > inicio:
            por_dia[a - dt.timedelta(days=1)].add(c)
    out = {}
    for f, ruta in fotos(dir_):
        quiero = por_dia.get(f)
        if not quiero:
            continue
        with gzip.open(ruta, "rt") as fh:
            modelo = fh.readline().split(",")[0].split(":")[1]
            fh.readline()
            for linea in fh:
                c, resto = linea.split(",", 1)
                if c in quiero:
                    e, p = resto.rstrip().split(",")
                    out[c] = (float(e), float(p), modelo)
    return out, {d for d in por_dia}, {f for f, _ in fotos(dir_)}

def main(kev_ruta, dir_, dir_v, salida):
    version_kev, kev = leer_kev(kev_ruta)
    alta = {c: fecha(v["dateAdded"]) for c, v in kev.items()}
    corte = max(alta.values())
    serie = defaultdict(list)          # cve KEV -> [(foto, epss, pct)]
    carga = []                         # por foto: cuántas no-KEV superan cada umbral
    primera = {}                       # cve KEV -> primera foto en que aparece
    modelos = {}
    for f, ruta in fotos(dir_):
        with gzip.open(ruta, "rt") as fh:
            cab = fh.readline()
            modelos[f.isoformat()] = cab.split(",")[0].split(":")[1]
            fh.readline()
            cu = [0] * len(UMBRALES); cp = [0] * len(PERCENTILES); total = 0
            for linea in fh:
                c, e, p = linea.rstrip().split(",")
                e = float(e); p = float(p)
                a = alta.get(c)
                if a is not None:
                    serie[c].append((f, e, p)); primera.setdefault(c, f)
                    if a <= f:
                        continue      # ya está en KEV: no cuenta como candidata
                total += 1
                for i, t in enumerate(UMBRALES):
                    if e >= t: cu[i] += 1
                for i, t in enumerate(PERCENTILES):
                    if p >= t: cp[i] += 1
            carga.append({"foto": f.isoformat(), "modelo": modelos[f.isoformat()],
                          "candidatas": total, "por_umbral": cu, "por_percentil": cp})
    fotos_ord = [dt.date.fromisoformat(x["foto"]) for x in carga]
    inicio = fotos_ord[0]

    # --- P1: ¿estaba señalada en la última foto ANTES de entrar en KEV? ---
    filas = []
    for c, a in alta.items():
        if a <= inicio:
            continue
        previas = [x for x in serie.get(c, []) if x[0] < a]
        despues = [x for x in serie.get(c, []) if x[0] >= a]
        fila = {"cve": c, "alta": a.isoformat(), "vendor": kev[c]["vendorProject"],
                "ransomware": kev[c].get("knownRansomwareCampaignUse") == "Known",
                "anio_cve": int(c.split("-")[1])}
        if not previas:
            fila["sin_foto_previa"] = True
        else:
            f, e, p = previas[-1]
            fila.update(previa=f.isoformat(), epss=e, pct=p, modelo=modelos[f.isoformat()],
                        nacida_en_ventana=primera[c] > inicio,
                        semanas_visible=(a - primera[c]).days / 7)
            # reciente: la vimos nacer en la ventana y llevaba <= 26 semanas puntuada
            fila["edad"] = "reciente" if fila["nacida_en_ventana"] and fila["semanas_visible"] <= 26 else "veterana"
            # antelación: primera foto previa en que supera cada umbral
            ant = {}
            for t in UMBRALES:
                pr = next((x[0] for x in previas if x[1] >= t), None)
                ant[str(t)] = None if pr is None else (a - pr).days
            fila["antelacion_dias"] = ant
        if despues:
            fila["epss_despues"] = despues[0][1]
            fila["epss_ultima"] = serie[c][-1][1]
        filas.append(fila)

    con = [r for r in filas if "epss" in r]
    def frac(rs, t, campo="epss"): return round(sum(r[campo] >= t for r in rs) / len(rs), 4) if rs else None
    def resumen(rs):
        out = {"n": len(rs)}
        for t in UMBRALES:
            out[f">={t}"] = frac(rs, t)
        for t in PERCENTILES:
            out[f"pct>={t}"] = frac(rs, t, "pct")
        if rs:
            out["ic95_>=0.1"] = wilson(sum(r["epss"] >= 0.1 for r in rs), len(rs))
            out["ic95_pct>=0.99"] = wilson(sum(r["pct"] >= 0.99 for r in rs), len(rs))
        out["mediana_epss"] = round(st.median(r["epss"] for r in rs), 5) if rs else None
        return out
    p1 = {"total_altas": len(filas),
          "sin_foto_previa": sum("sin_foto_previa" in r for r in filas),
          "todas": resumen(con),
          "por_modelo": {m: resumen([r for r in con if r["modelo"] == m]) for m in sorted(set(modelos.values()))},
          "modelo_x_edad": {m: {e: resumen([r for r in con if r["modelo"] == m and r["edad"] == e])
                                for e in ("reciente", "veterana")} for m in sorted(set(modelos.values()))},
          "nacidas_en_ventana": resumen([r for r in con if r["nacida_en_ventana"]]),
          "antiguas": resumen([r for r in con if not r["nacida_en_ventana"]]),
          "ransomware": resumen([r for r in con if r["ransomware"]])}
    # P1b: mismo cálculo con la puntuación DESPUÉS de entrar (efecto de leer EPSS hoy)
    tras = [r for r in con if "epss_despues" in r]
    p1["fuga"] = {"n": len(tras),
                  "antes": {str(t): frac(tras, t) for t in UMBRALES},
                  "foto_siguiente": {str(t): frac(tras, t, "epss_despues") for t in UMBRALES},
                  "ultima_foto": {str(t): frac(tras, t, "epss_ultima") for t in UMBRALES}}

    # P1 diario: la víspera de la entrada (sin el redondeo semanal)
    vis, dias_pedidos, dias_leidos = vispera(dir_v, alta, inicio)
    falta = dias_pedidos - dias_leidos
    en_ventana = [c for c, a in alta.items() if a > inicio and a - dt.timedelta(days=1) not in falta]
    rv = [{"epss": vis[c][0], "pct": vis[c][1], "modelo": vis[c][2]} for c in en_ventana if c in vis]
    p1["vispera"] = {"altas": len(en_ventana), "sin_puntuacion": len(en_ventana) - len(rv),
                     "dias_sin_fichero": len(falta), "todas": resumen(rv),
                     "por_modelo": {m: resumen([r for r in rv if r["modelo"] == m]) for m in sorted({r["modelo"] for r in rv})}}

    # --- P2: antelación entre las señaladas ---
    p2 = {}
    for t in UMBRALES:
        for grupo, rs in (("nacidas_en_ventana", [r for r in con if r["nacida_en_ventana"]]),
                          ("todas", con)):
            d = sorted(r["antelacion_dias"][str(t)] for r in rs if r["antelacion_dias"][str(t)] is not None)
            if d:
                p2.setdefault(str(t), {})[grupo] = {
                    "n": len(d), "de": len(rs),
                    "p25": d[len(d) // 4], "mediana": d[len(d) // 2], "p75": d[3 * len(d) // 4],
                    "menos_de_8_dias": round(sum(x < 8 for x in d) / len(d), 4)}

    # --- P3: carga y precisión a 90 días por foto ---
    validas = [x for x in carga if dt.date.fromisoformat(x["foto"]) + dt.timedelta(days=VENTANA) <= corte]
    por_foto = []
    for x in validas:
        f = dt.date.fromisoformat(x["foto"])
        entran = [c for c, a in alta.items() if f < a <= f + dt.timedelta(days=VENTANA)]
        sc = {c: next((s for s in serie[c] if s[0] == f), None) for c in entran}
        r = {"foto": x["foto"], "modelo": x["modelo"], "candidatas": x["candidatas"],
             "entran_90d": len(entran), "entran_con_puntuacion": sum(v is not None for v in sc.values())}
        for i, t in enumerate(UMBRALES):
            acierto = sum(1 for v in sc.values() if v and v[1] >= t)
            r[f"u{t}"] = {"marcadas": x["por_umbral"][i], "aciertos": acierto}
        for i, t in enumerate(PERCENTILES):
            acierto = sum(1 for v in sc.values() if v and v[2] >= t)
            r[f"p{t}"] = {"marcadas": x["por_percentil"][i], "aciertos": acierto}
        por_foto.append(r)
    p3 = {}
    for m in sorted(set(modelos.values())):
        rs = [r for r in por_foto if r["modelo"] == m]
        if not rs:
            continue
        out = {"fotos": len(rs), "candidatas_media": round(st.mean(r["candidatas"] for r in rs)),
               "entran_90d_media": round(st.mean(r["entran_90d"] for r in rs), 1),
               "entran_con_puntuacion_media": round(st.mean(r["entran_con_puntuacion"] for r in rs), 1)}
        for k in [f"u{t}" for t in UMBRALES] + [f"p{t}" for t in PERCENTILES]:
            marc = sum(r[k]["marcadas"] for r in rs); ac = sum(r[k]["aciertos"] for r in rs)
            ent = sum(r["entran_90d"] for r in rs)
            entp = sum(r["entran_con_puntuacion"] for r in rs)
            base = entp / sum(r["candidatas"] for r in rs)
            prec = ac / marc if marc else None
            out[k] = {"marcadas_media": round(marc / len(rs)), "precision": round(prec, 5) if marc else None,
                      "cobertura": round(ac / ent, 4) if ent else None,
                      "cobertura_puntuadas": round(ac / entp, 4) if entp else None,
                      "tasa_base": round(base, 6),
                      "veces_la_base": round(prec / base, 1) if marc and base else None}
        p3[m] = out

    # --- P4: las que EPSS no veía (<0.01 justo antes de entrar) ---
    bajas = [r for r in con if r["epss"] < 0.01]
    altas = [r for r in con if r["epss"] >= 0.1]
    def top(rs, k, n=8):
        cnt = defaultdict(int)
        for r in rs: cnt[r[k]] += 1
        return sorted(cnt.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
    p4 = {"n_bajas": len(bajas), "n_altas": len(altas),
          "anio_cve_mediano": {"bajas": st.median(r["anio_cve"] for r in bajas) if bajas else None,
                               "altas": st.median(r["anio_cve"] for r in altas) if altas else None},
          "semanas_visible_mediana": {"bajas": st.median(r["semanas_visible"] for r in bajas) if bajas else None,
                                      "altas": st.median(r["semanas_visible"] for r in altas) if altas else None},
          "ransomware": {"bajas": frac(bajas, 1, "ransomware") if False else round(sum(r["ransomware"] for r in bajas)/max(1,len(bajas)),4),
                         "altas": round(sum(r["ransomware"] for r in altas)/max(1,len(altas)),4)},
          "fabricantes_bajas": top(bajas, "vendor"), "fabricantes_altas": top(altas, "vendor")}

    res = {"kev_version": version_kev, "fotos": len(carga), "primera_foto": carga[0]["foto"],
           "ultima_foto": carga[-1]["foto"], "modelos": {m: sum(v == m for v in modelos.values()) for m in sorted(set(modelos.values()))},
           "corte_kev": corte.isoformat(), "ventana_dias": VENTANA,
           "P1_senal_previa": p1, "P2_antelacion": p2, "P3_carga_precision": p3, "P4_no_vistas": p4}
    json.dump(res, open(salida, "w"), indent=1, ensure_ascii=False)
    json.dump(filas, open(salida.replace(".json", "-altas.json"), "w"), indent=0, ensure_ascii=False)

if __name__ == "__main__":
    main(*sys.argv[1:5])
