"""Parte 1: ¿siguen disparando las reglas Sigma cuando la misma prueba de Atomic Red Team se varía?

Uso: python3 -I parte1.py dir_sigma dir_atomic salida.json
"""
import collections, glob, json, os, sys
import yaml
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import atomicos as A
import sigma_eval as S

CATS = ("process_creation", "ps_script")


def reglas(dir_sigma):
    out, no_eval, dets = [], collections.Counter(), []
    for p in sorted(glob.glob(os.path.join(dir_sigma, "rules", "**", "*.yml"), recursive=True)):
        for d in yaml.safe_load_all(open(p, encoding="utf-8")):
            if not d or "detection" not in d:
                continue
            dets.append(d["detection"])
            ls = d.get("logsource", {})
            if ls.get("category") not in CATS or ls.get("product") not in ("windows", "linux", "macos"):
                continue
            try:
                f = S.compilar(d["detection"])
            except S.NoEvaluable as e:
                no_eval[str(e)] += 1
                continue
            tags = d.get("tags") or []
            out.append({"id": d.get("id"), "titulo": d.get("title"), "nivel": d.get("level"), "estado": d.get("status"),
                        "producto": ls["product"], "cat": ls["category"], "f": f,
                        "tecnicas": sorted({t[7:].upper() for t in tags if t.lower().startswith("attack.t")}),
                        "campos": sorted(campos_usados(d["detection"]))})
    A.cargar_ofn(dets)
    return out, no_eval


def campos_usados(det):
    cs = set()
    for k, v in det.items():
        if k == "condition":
            continue
        for m in (v if isinstance(v, list) else [v]):
            if isinstance(m, dict):
                cs |= {x.split("|")[0] for x in m}
            else:
                cs.add("(palabras clave)")
    return cs


def pruebas(dir_atomic):
    out = []
    for p in sorted(glob.glob(os.path.join(dir_atomic, "atomics", "T*", "T*.yaml"))):
        d = yaml.safe_load(open(p, encoding="utf-8"))
        for t in d.get("atomic_tests", []):
            e = t.get("executor", {})
            for pl in t.get("supported_platforms", []):
                if pl == "windows" and e.get("name") in ("command_prompt", "powershell") or \
                   pl in ("linux", "macos") and e.get("name") in ("sh", "bash"):
                    out.append({"tecnica": d["attack_technique"], "guid": t["auto_generated_guid"], "nombre": t["name"],
                                "plataforma": pl, "ejecutor": e["name"], "t": t})
    return out


def disparos(rs, evs, plataforma):
    out = set()
    for r in rs:
        if r["producto"] != plataforma:
            continue
        for cat, ev in evs:
            if cat != r["cat"]:
                continue
            try:
                if r["f"](ev):
                    out.add(r["id"]); break
            except S.NoEvaluable:
                break
            except re_error:
                break
    return out


import re
re_error = re.error


def main(dir_sigma, dir_atomic, salida):
    rs, no_eval = reglas(dir_sigma)
    ps = pruebas(dir_atomic)
    filas = []
    for p in ps:
        fila = {k: p[k] for k in ("tecnica", "guid", "plataforma", "ejecutor")}
        for m in A.MUTACIONES:
            fila[m] = sorted(disparos(rs, A.eventos(p["t"], p["plataforma"], m), p["plataforma"]))
        filas.append(fila)
    meta = {r["id"]: {k: r[k] for k in ("titulo", "nivel", "estado", "producto", "cat", "tecnicas", "campos")} for r in rs}
    json.dump({"reglas": meta, "reglas_no_evaluables": dict(no_eval), "pruebas": filas},
              open(salida, "w"), indent=0, ensure_ascii=False, sort_keys=True)
    print(len(rs), "reglas;", len(filas), "pruebas")


if __name__ == "__main__":
    main(*sys.argv[1:])
