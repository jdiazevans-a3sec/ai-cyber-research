"""Resultados de la nota 2026-016 a partir de los datos fijados.

Uso: python3 -I analisis.py dir_datos p1_filas.json muestra_perdidas_revisada.csv muestra_umbrales_revisada.csv resultados.json
"""
import collections, json, math, os, statistics, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomicos as A
import cobertura as C
import parte1 as P
import umbrales as U

MULTIPLICABLE = ("origen_red", "identidad", "equipo", "origen+destino")


def _pct(a, b):
    return round(100 * a / b, 1) if b else None


def reglas_de_arnes(rs):
    """Reglas que disparan con un comando inocuo: miran el lanzador del arnés, no la técnica."""
    arnes = set()
    for pl, ex, cmd in [("windows", "command_prompt", "echo hola"), ("windows", "powershell", "Write-Host hola"),
                        ("linux", "sh", "echo hola"), ("linux", "bash", "echo hola"),
                        ("macos", "sh", "echo hola"), ("macos", "bash", "echo hola")]:
        t = {"executor": {"name": ex, "command": cmd}, "input_arguments": {}}
        for m in A.MUTACIONES:
            arnes |= P.disparos(rs, A.eventos(t, pl, m), pl)
    return arnes


def parte1(dir_datos, filas_json):
    D = json.load(open(filas_json))
    R, F = D["reglas"], D["pruebas"]
    rs, _ = P.reglas(os.path.join(dir_datos, "sigma"))
    arnes = reglas_de_arnes(rs)
    base = lambda t: t.split(".")[0]

    def esp(f, m):
        tb = base(f["tecnica"])
        return {r for r in f[m] if r not in arnes and any(base(x) == tb for x in R[r]["tecnicas"])}

    def cualq(f, m):
        return {r for r in f[m] if r not in arnes}

    out = {"reglas_evaluables": len(R), "reglas_no_evaluables": D["reglas_no_evaluables"],
           "reglas_de_arnes": sorted(R[r]["titulo"] for r in arnes), "por_plataforma": {}}
    for pl in ("windows", "linux", "macos"):
        fs = [f for f in F if f["plataforma"] == pl]
        b = [f for f in fs if esp(f, "original")]
        g = [f for f in fs if cualq(f, "original")]
        d = {"pruebas": len(fs), "con_regla_especifica": len(b), "pct_especifica": _pct(len(b), len(fs)),
             "con_alguna_regla": len(g), "pct_alguna": _pct(len(g), len(fs)), "variantes": {}}
        for m in A.MUTACIONES[1:]:
            d["variantes"][m] = {
                "especifica_sigue_pct": _pct(sum(1 for f in b if esp(f, m)), len(b)),
                "misma_regla_especifica_pct": _pct(sum(1 for f in b if esp(f, m) & esp(f, "original")), len(b)),
                "alguna_sigue_pct": _pct(sum(1 for f in g if cualq(f, m)), len(g)),
                "solo_reglas_nuevas": sum(1 for f in g if cualq(f, m) and not cualq(f, m) & cualq(f, "original"))}
        # ¿cuántas pruebas detectadas pierden la regla específica con al menos UNA variante sencilla?
        sencillas = [m for m in A.MUTACIONES[1:] if m != "todas"]
        d["alguna_variante_sencilla_evade_pct"] = _pct(sum(1 for f in b if any(not esp(f, m) for m in sencillas)), len(b))
        out["por_plataforma"][pl] = d
    # fragilidad por regla (específicas, en todas las plataformas)
    disp, aguanta = collections.Counter(), collections.defaultdict(collections.Counter)
    for f in F:
        for r in esp(f, "original"):
            disp[r] += 1
            for m in A.MUTACIONES[1:]:
                if r in f[m]:
                    aguanta[m][r] += 1
    out["reglas_especificas_que_disparan"] = len(disp)
    out["reglas_que_resisten_siempre_pct"] = {m: _pct(sum(1 for r in disp if aguanta[m][r] == disp[r]), len(disp))
                                             for m in A.MUTACIONES[1:]}
    # qué campos usan las reglas que resisten «todas» frente a las que caen
    def campos(grupo):
        c = collections.Counter(x for r in grupo for x in R[r]["campos"])
        return {k: _pct(v, len(grupo)) for k, v in c.most_common(8)}
    resisten = [r for r in disp if aguanta["todas"][r] == disp[r]]
    caen = [r for r in disp if aguanta["todas"][r] == 0]
    out["campos_de_las_que_resisten_todas"] = campos(resisten)
    out["campos_de_las_que_caen_con_todas"] = campos(caen)
    out["n_resisten_todas"], out["n_caen_todas"] = len(resisten), len(caen)
    return out


def k_minimo(T, N):
    """Agentes (valores distintos de la clave) para repartir N acciones sin que ninguno llegue al umbral T."""
    if N < T:
        return 1
    if T <= 1:
        return None  # con umbral 1 cada acción alerta: repartir no sirve
    return math.ceil(N / (T - 1))


def parte2(dir_datos):
    e = U.escu(os.path.join(dir_datos, "escu"))
    l = U.elastic(os.path.join(dir_datos, "elastic"))
    n = U.novedad(os.path.join(dir_datos, "elastic"))
    todas = e + l
    out = {"reglas_umbral": {"escu": len(e), "elastic": len(l)}, "clase_clave": {}, "novedad": {}}
    for nombre, rs in (("escu", e), ("elastic", l), ("total", todas)):
        c = collections.Counter(r["clase"] for r in rs)
        out["clase_clave"][nombre] = {k: {"n": v, "pct": _pct(v, len(rs))} for k, v in c.most_common()}
        out["clase_clave"][nombre]["multiplicable_pct"] = _pct(sum(c[k] for k in MULTIPLICABLE), len(rs))
    us = [r["umbral"] for r in todas]
    out["umbral_mediana"] = statistics.median(us)
    out["umbral_cuartiles"] = statistics.quantiles(us, n=4)
    out["umbral_1_pct"] = _pct(sum(1 for u in us if u <= 1), len(us))
    mult = [r for r in todas if r["clase"] in MULTIPLICABLE]
    sim = {}
    for N in (10, 100, 1000):
        ks = [k_minimo(r["umbral"], N) for r in mult]
        ev = [k for k in ks if k is not None]
        sim[str(N)] = {"no_evadible_pct": _pct(len(ks) - len(ev), len(ks)),
                       "k_mediana": statistics.median(ev) if ev else None,
                       "con_1_agente_pct": _pct(sum(1 for k in ev if k <= 1), len(ks)),
                       "con_5_pct": _pct(sum(1 for k in ev if k <= 5), len(ks)),
                       "con_20_pct": _pct(sum(1 for k in ev if k <= 20), len(ks)),
                       "con_100_pct": _pct(sum(1 for k in ev if k <= 100), len(ks))}
    out["enjambre_reparte"] = {"reglas": len(mult), "por_acciones": sim}
    cn = collections.Counter(r["clase"] for r in n)
    out["novedad"] = {"reglas": len(n), "clase": {k: v for k, v in cn.most_common()},
                      "por_origen_pct": _pct(sum(cn[k] for k in MULTIPLICABLE), len(n))}
    return out, todas, n


def parte3(dir_datos):
    rs = C.reglas(*(os.path.join(dir_datos, x) for x in ("sigma", "escu", "elastic")))
    at = C.atlas(os.path.join(dir_datos, "atlas"))
    out = {"por_fuente": {}, "atlas_version": at["version"]}
    for f in ("sigma", "escu", "elastic", "total"):
        x = [r for r in rs if f == "total" or r["fuente"] == f]
        c = collections.Counter(r["dominio"] for r in x)
        out["por_fuente"][f] = {"reglas": len(x), **{k: {"n": c[k], "pct": _pct(c[k], len(x))} for k in C.DOMINIOS}}
    ia = [r for r in rs if r["dominio"] == "ia"]
    out["ia_por_anio"] = dict(sorted(collections.Counter(str(r["anio"]) for r in ia).items()))
    out["ia_por_fuente"] = dict(collections.Counter(r["fuente"] for r in ia))
    T = at["tecnicas"]
    cub = collections.Counter(t for r in rs for t in r["aml"])
    padre = lambda t: ".".join(t.split(".")[:2])
    tp = {t for t in T if t.count(".") == 1}
    cp = {padre(t) for t in cub}
    out["atlas"] = {"tecnicas": len(T), "tecnicas_padre": len(tp), "padre_con_regla": len(tp & cp),
                    "pct_padre_con_regla": _pct(len(tp & cp), len(tp)),
                    "reglas_con_atlas": sum(1 for r in rs if r["aml"]),
                    "ids_no_en_version": sorted(t for t in cub if t not in T),
                    "mas_citadas": [[t, T.get(t, {}).get("nombre"), n] for t, n in cub.most_common(10)]}
    # por táctica de ATLAS
    tac = collections.defaultdict(lambda: [0, 0])
    for t in tp:
        for ta in T[t]["tacticas"]:
            tac[ta][0] += 1
            tac[ta][1] += t in cp
    out["atlas"]["por_tactica"] = {at["tacticas"].get(k, k): {"tecnicas": v[0], "con_regla": v[1]}
                                   for k, v in sorted(tac.items())}
    sin_atlas_ref = [t for t in tp if not T[t]["attack"]]
    out["atlas"]["padre_sin_equivalente_attack"] = len(sin_atlas_ref)
    out["atlas"]["sin_equivalente_con_regla"] = len(set(sin_atlas_ref) & cp)
    return out


def revision(perdidas_csv, umbrales_csv, umbrales):
    import csv
    p = list(csv.DictReader(open(perdidas_csv, encoding="utf-8")))
    u = list(csv.DictReader(open(umbrales_csv, encoding="utf-8")))
    actual = {r["id"]: r["clase"] for r in umbrales}
    out = {"perdidas": dict(collections.Counter(r["veredicto"] for r in p)), "umbrales": {}}
    for t in ("1", "2"):
        x = [r for r in u if r["tanda"] == t]
        out["umbrales"]["tanda_" + t] = {
            "n": len(x),
            "clasificador_acerto_al_revisar": sum(r["clasificador_acerto"] == "sí" for r in x),
            "clase_actual_igual_a_revisada": sum(actual.get(r["id"]) == r["clase_revisada"] for r in x),
            "atacante_actual_igual_a_revisado": sum((actual.get(r["id"]) in MULTIPLICABLE) == (r["clave_del_atacante"] == "sí")
                                                   for r in x)}
    return out


def main(dir_datos, filas_json, perdidas_csv, umbrales_csv, salida):
    r1 = parte1(dir_datos, filas_json)
    r2, todas, _ = parte2(dir_datos)
    r3 = parte3(dir_datos)
    rv = revision(perdidas_csv, umbrales_csv, todas)
    json.dump({"parte1": r1, "parte2": r2, "parte3": r3, "revision_manual": rv}, open(salida, "w"), indent=1, ensure_ascii=False, sort_keys=True)
    print("ok")


if __name__ == "__main__":
    main(*sys.argv[1:])
