"""Cobertura de reglas públicas sobre las técnicas que usan los grupos de cada sector (ATT&CK Enterprise)."""
import json, sys, re, math
from collections import defaultdict, Counter

FUERA = {"reconnaissance", "resource-development"}  # tácticas que no deja ver la telemetría propia

def vivos(O, t):
    return {o["id"]: o for o in O if o["type"] == t and not o.get("revoked") and not o.get("x_mitre_deprecated")}

def ext(o):
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack": return r["external_id"]

def cargar(attack):
    O = json.load(open(attack))["objects"]
    G, T, C = vivos(O, "intrusion-set"), vivos(O, "attack-pattern"), vivos(O, "campaign")
    S = {**vivos(O, "malware"), **vivos(O, "tool")}
    tid = {k: ext(v) for k, v in T.items()}
    tac = {tid[k]: sorted(p["phase_name"] for p in v.get("kill_chain_phases", []) if p["kill_chain_name"] == "mitre-attack") for k, v in T.items()}
    plat = {tid[k]: v.get("x_mitre_platforms", []) for k, v in T.items()}
    usa, atrib = defaultdict(set), defaultdict(set)
    for r in O:
        if r["type"] != "relationship" or r.get("revoked") or r.get("x_mitre_deprecated"): continue
        a, b, rt = r["source_ref"], r["target_ref"], r["relationship_type"]
        if rt == "uses" and b in T: usa[a].add(tid[b])
        elif rt == "uses" and b in S and a in G: usa[("sw", a)].add(b)
        elif rt == "attributed-to" and a in C and b in G: atrib[b].add(a)
    directas = {g: set(usa[g]) for g in G}
    ampliadas = {}
    for g in G:
        t = set(usa[g])
        for c in atrib[g]: t |= usa[c]
        for s in usa[("sw", g)]: t |= usa[s]
        ampliadas[g] = t
    allT = {o["id"]: o for o in O if o["type"] == "attack-pattern"}
    sustituta = {}
    for r in O:
        if r["type"] == "relationship" and r["relationship_type"] == "revoked-by" and r["source_ref"] in allT and r["target_ref"] in allT:
            sustituta[ext(allT[r["source_ref"]])] = ext(allT[r["target_ref"]])
    alta = {tid[k]: v["created"][:10] for k, v in T.items()}
    return G, tac, plat, directas, ampliadas, sustituta, alta

SUST = {}
def indice_reglas(reglas, validas, solo_madura, plataforma=None, resolver=True):
    exacta = defaultdict(set)
    for r in reglas:
        if solo_madura and not r["madura"]: continue
        if plataforma and plataforma not in r["plataformas"]: continue
        for t in r["tecnicas"]:
            t = t.upper()
            if resolver: t = SUST.get(t, t)
            if t in validas: exacta[t].add(r["fuente"])
    return exacta

def cubierta(t, exacta, modo):
    if exacta.get(t): return True
    if modo == "exacta": return False
    padre = t.split(".")[0]
    if exacta.get(padre): return True
    return any(k.startswith(padre + ".") and v for k, v in exacta.items())

def wilson(k, n, z=1.96):
    if n == 0: return (0, 0)
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - m) / d, (c + m) / d)

def main(attack, sect, reglas_f, out):
    G, tac, plat, directas, ampliadas, sust, alta = cargar(attack)
    SUST.update(sust)
    sectores = json.load(open(sect)); reglas = json.load(open(reglas_f))
    validas = set(tac)
    fuera_attack = Counter(t.upper() for r in reglas for t in r["tecnicas"] if t.upper() not in validas)
    sin_res = indice_reglas(reglas, validas, True, resolver=False)
    res = {"sustituciones_attack": {k: v for k, v in sorted(sust.items()) if any(k == x.upper() for r in reglas for x in r["tecnicas"])},
           "grupos": len(G), "tecnicas_enterprise": len(validas),
           "etiquetas_fuera_de_attack_20_1": sum(fuera_attack.values()), "tecnicas_distintas_fuera": len(fuera_attack)}
    por_sector = defaultdict(list)
    for g in G:
        for s in sectores[ext(G[g])]["sectores"]: por_sector[s].append(g)
        por_sector["todos"].append(g)
    idx = {(m, f): indice_reglas([r for r in reglas if f == "todas" or r["fuente"] == f], validas, m)
           for m in (False, True) for f in ("todas", "sigma", "escu", "elastic")}
    salida = {}
    for rel_nombre, rel in (("directas", directas), ("ampliadas", ampliadas)):
        for s, gs in sorted(por_sector.items()):
            peso = Counter(t for g in gs for t in rel[g] if t in validas)
            visibles = {t: n for t, n in peso.items() if not set(tac[t]) <= FUERA}
            fila = {"grupos": len(gs), "tecnicas": len(peso), "tecnicas_visibles": len(visibles)}
            for (madura, fuente), ex in idx.items():
                for modo in ("exacta", "familia"):
                    cub = [t for t in visibles if cubierta(t, ex, modo)]
                    k = f"{'madura' if madura else 'cualquiera'}|{fuente}|{modo}"
                    fila[k] = {"tecnicas": round(len(cub) / max(1, len(visibles)), 4),
                               "ponderada": round(sum(visibles[t] for t in cub) / max(1, sum(visibles.values())), 4),
                               "ic95_tecnicas": [round(x, 4) for x in wilson(len(cub), len(visibles))]}
            ex = idx[(True, "todas")]
            huecos = sorted(((n, t) for t, n in visibles.items() if not cubierta(t, ex, "exacta")), key=lambda x: (-x[0], x[1]))
            fila["huecos_top"] = [{"tecnica": t, "grupos": n, "tacticas": tac[t],
                                   "familia_cubierta": cubierta(t, ex, "familia"),
                                   "plataformas": plat[t]} for n, t in huecos[:15]]
            tac_h = Counter(); tac_t = Counter()
            for t, n in visibles.items():
                for a in tac[t]:
                    tac_t[a] += n
                    if not cubierta(t, ex, "exacta"): tac_h[a] += n
            fila["hueco_por_tactica"] = {a: round(tac_h[a] / tac_t[a], 4) for a in sorted(tac_t)}
            salida.setdefault(rel_nombre, {})[s] = fila
    res["sectores"] = salida
    # Profundidad, plataformas y antigüedad: sobre las técnicas visibles de todos los grupos (relaciones directas)
    peso = Counter(t for g in G for t in directas[g] if t in validas and not set(tac[t]) <= FUERA)
    ex = idx[(True, "todas")]
    prof = Counter(len(ex.get(t, ())) for t in peso)
    res["profundidad_fuentes"] = {str(k): prof[k] for k in sorted(prof)}
    res["sin_resolver_revocadas"] = {"tecnicas": round(sum(1 for t in peso if cubierta(t, sin_res, "exacta")) / len(peso), 4)}
    plats = {}
    for P in ("Windows", "Linux", "macOS", "ESXi", "IaaS", "SaaS", "Office Suite", "Identity Provider", "Containers", "Network Devices"):
        exP = indice_reglas(reglas, validas, True, plataforma=P)
        ts = [t for t in peso if P in plat[t]]
        cub = [t for t in ts if cubierta(t, exP, "exacta")]
        fam = [t for t in ts if cubierta(t, exP, "familia")]
        plats[P] = {"tecnicas": len(ts), "cubiertas": len(cub), "frac": round(len(cub) / max(1, len(ts)), 4),
                    "ic95": [round(x, 4) for x in wilson(len(cub), len(ts))], "familia": round(len(fam) / max(1, len(ts)), 4),
                    "ponderada": round(sum(peso[t] for t in cub) / max(1, sum(peso[t] for t in ts)), 4),
                    "huecos_top": [t for n, t in sorted(((peso[t], t) for t in ts if t not in cub), key=lambda x: (-x[0], x[1]))[:8]]}
    res["por_plataforma"] = plats
    edad = defaultdict(lambda: [0, 0])
    for t in peso:
        a = alta[t][:4]; b = "<=2020" if a <= "2020" else a
        edad[b][0] += 1; edad[b][1] += cubierta(t, ex, "exacta")
    res["por_año_de_alta"] = {k: {"tecnicas": v[0], "frac": round(v[1] / v[0], 4)} for k, v in sorted(edad.items())}
    # ¿El sector importa? Cobertura ponderada de cada sector frente a 2.000 conjuntos aleatorios de grupos del mismo tamaño,
    # global y por plataforma. Semilla fija.
    import random
    rnd = random.Random(20261216)
    def pond(gs, exP, P=None):
        w = Counter(t for g in gs for t in directas[g] if t in validas and not set(tac[t]) <= FUERA and (P is None or P in plat[t]))
        tot = sum(w.values())
        return sum(n for t, n in w.items() if cubierta(t, exP, "exacta")) / tot if tot else None
    exP = {P: indice_reglas(reglas, validas, True, plataforma=P) for P in ("Windows", "Linux", "macOS", "ESXi")}
    exP[None] = ex
    perm = {}
    for s, gs in sorted(por_sector.items()):
        if s == "todos": continue
        fila = {}
        for P, e in exP.items():
            v = pond(gs, e, P)
            if v is None: continue
            nulos = [x for x in (pond(rnd.sample(list(G), len(gs)), e, P) for _ in range(2000)) if x is not None]
            fila[P or "todas"] = {"ponderada": round(v, 4), "percentil": round(sum(x <= v for x in nulos) / len(nulos), 3)}
        perm[s] = fila
    res["sector_frente_a_azar"] = perm

    # Técnicas propias de un sector: las que sus grupos usan más que el resto (Fisher unilateral, ≥3 grupos del sector,
    # corrección de Benjamini-Hochberg al 5 % dentro de cada sector). Sensibilidad: quitar el grupo del sector con más técnicas.
    from math import comb
    def fisher(a, b, c, d):
        n, r1, c1 = a + b + c + d, a + b, a + c
        return sum(comb(c1, x) * comb(n - c1, r1 - x) for x in range(a, min(r1, c1) + 1)) / comb(n, r1)
    tot = Counter(t for g in G for t in directas[g])
    def propias(gs):
        n, cnt, filas = len(gs), Counter(t for g in gs for t in directas[g]), []
        for t, a in cnt.items():
            if a < 3: continue
            c = tot[t] - a
            filas.append((fisher(a, n - a, c, len(G) - n - c), t, a, round((a / n) / (tot[t] / len(G)), 2)))
        filas.sort(); m = len(filas); k = 0
        for i, f in enumerate(filas):
            if f[0] * m / (i + 1) <= 0.05: k = i + 1
        return m, filas[:k]
    prop = {}
    for s, gs in sorted(por_sector.items()):
        if s == "todos": continue
        m, sig = propias(gs)
        mayor = max(gs, key=lambda g: len(directas[g]))
        m2, sig2 = propias([g for g in gs if g != mayor])
        prop[s] = {"probadas": m, "propias": len(sig),
                   "top": [{"tecnica": t, "grupos": a, "veces_mas": l, "p": round(p, 5)} for p, t, a, l in sig[:10]],
                   "sin_grupo_mayor": {"grupo": G[mayor]["name"], "propias": len(sig2)}}
    res["tecnicas_propias_por_sector"] = prop
    json.dump(res, open(out, "w"), indent=1, ensure_ascii=False)

if __name__ == "__main__": main(*sys.argv[1:5])
