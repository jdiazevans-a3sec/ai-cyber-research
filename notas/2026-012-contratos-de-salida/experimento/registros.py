"""¿Cuánto texto legítimo de registros parece un error? Loghub (muestras de 2.000 líneas).

Uso: python3 -I registros.py <dir_loghub> <salida.json>
Mide, por conjunto, la proporción de líneas que casan con dos detectores de «esto es un fallo
de la herramienta» y la proporción de páginas de resultados (10 líneas seguidas) con al menos una.
No se publica ninguna línea, solo recuentos.
"""
import json, os, re, sys

AMPLIO = re.compile(r"\b(errors?|fail(s|ed|ure|ures)?|denied|forbidden|unauthori[sz]ed|refused|"
                    r"time[d ]?out|timed out|exceptions?|invalid)\b", re.I)
AL_INICIO = re.compile(r"^\s*(error|failed|failure|exception)\b", re.I)   # como empieza un error de herramienta
PAGINA = 10

def medir(lineas, rx, por_mensaje=False):
    m = [bool(rx.search(l)) for l in lineas]
    pags = [any(m[i:i + PAGINA]) for i in range(0, len(m) - PAGINA + 1, PAGINA)]
    return {"lineas": round(sum(m) / len(m), 4), "paginas_10": round(sum(pags) / len(pags), 4)}

def mensaje(l):
    # quita la cabecera (fecha, máquina, proceso) de forma aproximada: lo que sigue al primer ': '
    return l.split(": ", 1)[1] if ": " in l else l

def main(dir_, salida):
    res = {}
    for f in sorted(os.listdir(dir_)):
        if not f.endswith("_2k.log"):
            continue
        L = open(os.path.join(dir_, f), encoding="utf-8", errors="replace").read().splitlines()
        res[f[:-7]] = {"n": len(L), "amplio": medir(L, AMPLIO),
                       "al_inicio_del_mensaje": medir([mensaje(l) for l in L], AL_INICIO)}
    json.dump(res, open(salida, "w"), indent=1)
    for k, v in res.items():
        print(f"{k:12} {v['amplio']['lineas']:.3f} {v['amplio']['paginas_10']:.3f}  {v['al_inicio_del_mensaje']['lineas']:.3f} {v['al_inicio_del_mensaje']['paginas_10']:.3f}")

if __name__ == "__main__":
    main(*sys.argv[1:3])
