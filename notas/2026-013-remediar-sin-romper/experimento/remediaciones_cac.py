"""¿Cuánto molesta, según sus propios autores, corregir automáticamente una configuración?

Uso: python3 -I remediaciones_cac.py <ComplianceAsCode/content> <salida.json>
Cada regla de linux_os/ con remediación automática (Ansible, o Bash si no hay Ansible; propia o de
su plantilla) declara en la cabecera: reboot, strategy, complexity y disruption. Contamos por regla.
Se excluyen las plantillas que no son configuración en ejecución (kernel_build_config) y se dan las
cifras con y sin los booleanos de SELinux (sebool), que son casi 300 reglas casi idénticas.
"""
import glob, json, os, re, sys
from collections import Counter, defaultdict

CAMPOS = ("reboot", "strategy", "complexity", "disruption")
CAB = re.compile(r"^#\s*(reboot|strategy|complexity|disruption)\s*=\s*(\S+)", re.M)

def cabecera(ruta):
    try:
        return dict(CAB.findall(open(ruta, encoding="utf-8").read(4000)))
    except OSError:
        return {}

def plantilla(rule):
    m = re.search(r"^template:\s*\n\s+name:\s*(\S+)", open(rule, encoding="utf-8").read(), re.M)
    return m.group(1) if m else None

def main(raiz, salida):
    reglas = []
    for rule in glob.glob(os.path.join(raiz, "linux_os", "**", "rule.yml"), recursive=True):
        d = os.path.dirname(rule); tpl = plantilla(rule)
        fuentes = sorted(glob.glob(os.path.join(d, "ansible", "*.yml"))) or sorted(glob.glob(os.path.join(d, "bash", "*.sh")))
        meta = cabecera(fuentes[0]) if fuentes else {}
        if not meta and tpl:
            for f in ("ansible.template", "bash.template"):
                meta = cabecera(os.path.join(raiz, "shared", "templates", tpl, f))
                if meta:
                    break
        reglas.append({"plantilla": tpl, **{c: meta.get(c) for c in CAMPOS}})
    reglas = [r for r in reglas if r["plantilla"] != "kernel_build_config"]

    def resumen(rs):
        con = [r for r in rs if r["disruption"]]
        out = {"reglas": len(rs), "con_remediacion_automatica": len(con),
               "sin_remediacion_automatica_pct": round(1 - len(con) / len(rs), 3)}
        for c in CAMPOS:
            cnt = Counter(r[c] for r in con)
            out[c] = {k: round(v / len(con), 3) for k, v in cnt.most_common()}
        out["disrupcion_media_o_alta_o_reinicio_pct"] = round(
            sum(r["disruption"] in ("medium", "high") or r["reboot"] == "true" for r in con) / len(con), 3)
        cruz = defaultdict(Counter)
        for r in con:
            cruz[r["strategy"]][r["disruption"]] += 1
        out["disrupcion_por_estrategia"] = {s: dict(c) for s, c in sorted(cruz.items(), key=lambda x: -sum(x[1].values()))}
        return out

    res = {"todas": resumen(reglas), "sin_sebool": resumen([r for r in reglas if r["plantilla"] != "sebool"])}
    json.dump(res, open(salida, "w"), indent=1, ensure_ascii=False)
    print(json.dumps(res, indent=1, ensure_ascii=False))

if __name__ == "__main__":
    main(*sys.argv[1:3])
