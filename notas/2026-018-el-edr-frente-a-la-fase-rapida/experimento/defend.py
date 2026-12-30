"""Nota 2026-018 (parte A): reglas de comportamiento públicas de Elastic Defend (protections-artifacts).

Mide qué hacen al saltar (matar el proceso o solo alertar), en qué sistemas, qué tácticas cubren y
cuánto tiempo recuerdan: la ventana (`maxspan`) de las reglas de secuencia.
Uso: python3 -I defend.py <dir_protections_artifacts> <salida.json>
"""
import collections, glob, json, os, re, statistics, sys, tomllib

_SEG = {"s": 1, "m": 60, "h": 3600, "d": 86400}
RUPTURA = ("Discovery", "Credential Access", "Lateral Movement")  # lo que hace el atacante para salir del primer equipo


def main(d, salida):
    n = 0
    con_accion = rollback = 0
    so = collections.Counter()
    tac = collections.Counter()
    ventanas = []
    secuencias = 0
    for f in sorted(glob.glob(os.path.join(d, "behavior", "rules", "**", "*.toml"), recursive=True)):
        r = tomllib.load(open(f, "rb"))
        n += 1
        if any(a.get("action") == "kill_process" for a in r.get("actions", [])):
            con_accion += 1
        if any(a.get("action") == "rollback" for a in r.get("optional_actions", [])):
            rollback += 1
        for o in r["rule"].get("os_list", []):
            so[o] += 1
        tacs = {t["tactic"]["name"] for t in r.get("threat", [])}
        for t in tacs:
            tac[t] += 1
        q = r["rule"].get("query", "")
        if re.match(r"\s*sequence\b", q):
            secuencias += 1
            m = re.search(r"maxspan\s*=\s*(\d+)\s*([smhd])", q)
            if m:
                ventanas.append(int(m.group(1)) * _SEG[m.group(2)])
    pct = lambda a, b: round(100 * a / b, 1)
    res = {
        "reglas": n,
        "matan_el_proceso_pct": pct(con_accion, n),
        "con_vuelta_atras_opcional_pct": pct(rollback, n),
        "sistemas": dict(so),
        "tacticas_pct": {k: pct(v, n) for k, v in tac.most_common()},
        "ruptura_pct": {t: pct(tac[t], n) for t in RUPTURA},
        "secuencias": {"reglas": secuencias, "con_maxspan": len(ventanas),
                       "maxspan_s_mediana": statistics.median(ventanas), "maxspan_s_max": max(ventanas),
                       "<=10s_pct": pct(sum(1 for w in ventanas if w <= 10), len(ventanas)),
                       "<=1min_pct": pct(sum(1 for w in ventanas if w <= 60), len(ventanas))},
    }
    json.dump(res, open(salida, "w", encoding="utf-8"), ensure_ascii=False, indent=1, sort_keys=True)
    open(salida, "a").write("\n")


if __name__ == "__main__":
    main(*sys.argv[1:3])
