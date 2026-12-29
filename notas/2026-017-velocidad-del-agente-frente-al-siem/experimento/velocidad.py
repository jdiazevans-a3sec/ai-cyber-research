"""Nota 2026-017: velocidad del atacante frente al ciclo de las reglas del SIEM.

Lee las reglas públicas de Splunk ESCU y de Elastic (mismos commits que la nota 2026-016) y mide:
  1) Latencia: cuánto tarda una regla, por cómo está programada, en convertir un evento en alerta.
  2) Lentitud: a qué ritmo puede ir un atacante sin que una regla de umbral o de secuencia junte
     en una misma ventana los eventos que necesita.
No ejecuta ninguna regla ni ningún ataque: es aritmética sobre la programación publicada.

Uso: python3 -I velocidad.py <dir_datos> <muestra_umbrales_revisada.csv> <muestra_secuencias_revisada.csv> <salida.json>
"""
import csv, glob, json, random, math, os, re, statistics, sys, tomllib
import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import umbrales  # noqa: E402  (copiado de la nota 2026-016)

# Cifras públicas de velocidad del atacante (fuentes en la nota)
RUPTURA_MEDIA_MIN = 29        # CrowdStrike 2026: tiempo medio de ruptura (breakout) en 2025
RUPTURA_MAS_RAPIDA_S = 27     # CrowdStrike 2026: la más rápida observada
EXFIL_MAS_RAPIDA_MIN = 72     # Unit 42 2026: del acceso a la exfiltración, casos más rápidos

_DUR = re.compile(r"^(?:now-)?(\d+)\s*([smhd])", re.I)
_SEG = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def segundos(txt):
    m = _DUR.match(str(txt).strip().replace("hr", "h").replace("min", "m"))
    return int(m.group(1)) * _SEG[m.group(2).lower()] if m else None


def splunk_rel(txt):
    """'-70m@m' → 4200 s."""
    m = re.match(r"-(\d+)([smhd])", txt)
    return int(m.group(1)) * _SEG[m.group(2)]


def cron_cada(cron):
    """Periodo en segundos de un cron sencillo (minuto fijo cada hora, o */N)."""
    mi, ho = cron.split()[:2]
    if mi.startswith("*/"):
        return int(mi[2:]) * 60
    if ho == "*":
        return 3600
    if ho.startswith("*/"):
        return int(ho[2:]) * 3600
    return 86400


def pct(a, b):
    return round(100 * a / b, 1) if b else None


def med(xs):
    return round(statistics.median(xs), 2) if xs else None


# ---------- 1) latencia ----------

def latencia_escu(d):
    sch = yaml.safe_load(open(os.path.join(d, "schedules", "default_eventbaseddetection.yml")))
    periodo = cron_cada(sch["cron_schedule"])
    ini, fin = splunk_rel(sch["earliest_time"]), splunk_rel(sch["latest_time"])
    tipos = {}
    for p in glob.glob(os.path.join(d, "detections", "**", "*.yml"), recursive=True):
        if "/deprecated/" in p:
            continue
        r = yaml.safe_load(open(p, encoding="utf-8"))
        if not r or r.get("status") != "production" or r.get("type") == "Hunting":
            continue
        if "finding" in r:
            k = "hallazgo"            # crea un hallazgo (notable) para el analista
        elif "intermediate_findings" in r:
            k = "solo_riesgo"          # solo suma riesgo: llega al analista si otra búsqueda lo correlaciona
        else:
            k = "sin_salida"
        tipos[k] = tipos.get(k, 0) + 1
    # Un evento cae en una fase uniforme del ciclo; la búsqueda lo ve en la primera pasada cuya ventana
    # lo cubre: demora entre `fin` y `fin + periodo`.
    lo, hi = fin / 60, (fin + periodo) / 60
    p_antes = lambda t: max(0.0, min(1.0, (t - lo) / (hi - lo)))
    return {
        "programacion": {"cron": sch["cron_schedule"], "earliest": sch["earliest_time"],
                         "latest": sch["latest_time"], "periodo_min": periodo / 60, "ventana_min": (ini - fin) / 60},
        "reglas": tipos,
        "demora_min": {"minima": lo, "media": (lo + hi) / 2, "maxima": hi},
        "demora_dos_saltos_min": {"minima": 2 * lo, "media": lo + hi, "maxima": 2 * hi},
        "p_alerta_antes_de_ruptura_media_pct": round(100 * p_antes(RUPTURA_MEDIA_MIN), 1),
        "p_alerta_antes_de_ruptura_mas_rapida_pct": round(100 * p_antes(RUPTURA_MAS_RAPIDA_S / 60), 1),
        "p_alerta_antes_de_exfil_mas_rapida_pct": round(100 * p_antes(EXFIL_MAS_RAPIDA_MIN), 1),
        "p_dos_saltos_antes_de_exfil_mas_rapida_pct": round(100 * _p_suma(lo, hi, EXFIL_MAS_RAPIDA_MIN), 1),
        "p_dos_saltos_antes_de_ruptura_media_pct": round(100 * _p_suma(lo, hi, RUPTURA_MEDIA_MIN), 1),
    }


def _p_suma(lo, hi, t):
    """P(U1+U2 <= t) con U1, U2 ~ Uniforme(lo, hi) independientes."""
    a, w = t - 2 * lo, hi - lo
    if a <= 0:
        return 0.0
    if a >= 2 * w:
        return 1.0
    return (a * a / 2) / (w * w) if a <= w else 1 - ((2 * w - a) ** 2 / 2) / (w * w)


def reglas_elastic(d):
    out = []
    for p in sorted(glob.glob(os.path.join(d, "rules", "**", "*.toml"), recursive=True)):
        if "/_deprecated/" in p:
            continue
        r = tomllib.load(open(p, "rb"))
        if r.get("metadata", {}).get("maturity") != "production":
            continue
        out.append((p, r["rule"]))
    return out


def latencia_elastic(d):
    filas = []
    for p, r in reglas_elastic(d):
        iv = segundos(r.get("interval", "5m"))
        lb = segundos(r.get("from", "now-6m"))
        filas.append((r.get("type"), iv, lb))
    ivs = [iv / 60 for _, iv, _ in filas]
    medias = [iv / 120 for _, iv, _ in filas]  # demora media = medio periodo (sin contar la ingesta)
    p_ruptura = [min(1.0, RUPTURA_MEDIA_MIN * 60 / iv) for _, iv, _ in filas]
    p_rapida = [min(1.0, RUPTURA_MAS_RAPIDA_S / iv) for _, iv, _ in filas]
    p_exfil = [min(1.0, EXFIL_MAS_RAPIDA_MIN * 60 / iv) for _, iv, _ in filas]
    hueco = sum(1 for _, iv, lb in filas if lb < iv)
    return {
        "reglas": len(filas),
        "periodo_min": {"mediana": med(ivs), "<=5": pct(sum(1 for x in ivs if x <= 5), len(ivs)),
                        ">=60": pct(sum(1 for x in ivs if x >= 60), len(ivs))},
        "demora_media_min": {"mediana": med(medias), "media": round(statistics.mean(medias), 2)},
        "p_alerta_antes_de_ruptura_media_pct": round(100 * statistics.mean(p_ruptura), 1),
        "p_alerta_antes_de_ruptura_mas_rapida_pct": round(100 * statistics.mean(p_rapida), 1),
        "p_alerta_antes_de_exfil_mas_rapida_pct": round(100 * statistics.mean(p_exfil), 1),
        "ventana_menor_que_periodo": hueco,
        "ml": sum(1 for t, _, _ in filas if t == "machine_learning"),
    }


# ---------- 2) lentitud ----------

_BUCKET = re.compile(r"(?:bucket|date_trunc)\s*\(\s*(?:@timestamp\s*,\s*)?(\d+\s*\w+)", re.I)


def _ventana_esql(p):
    q = tomllib.load(open(p, "rb"))["rule"].get("query", "")
    m = _BUCKET.search(q)
    if not m:
        return None
    t = m.group(1).replace(" ", "").lower()
    t = re.sub(r"(minutes?|mins?)$", "m", t)
    t = re.sub(r"(hours?)$", "h", t)
    t = re.sub(r"(seconds?)$", "s", t)
    t = re.sub(r"(days?)$", "d", t)
    return segundos(t)


_SPANS = re.compile(r"span\s*=\s*(\d+)\s*(s|sec|m|min|h|hr|d)\b", re.I)


def ventanas_escu(d_escu):
    """Ventana de cada regla de umbral de ESCU: el mayor `span` de la búsqueda (el agrupamiento de
    tiempo más grueso que cuenta), o ninguno si no agrupa por tiempo (entonces manda la ventana de la
    pasada programada)."""
    out = []
    for r in umbrales.escu(d_escu):
        s = yaml.safe_load(open(os.path.join(d_escu, r["ruta"]), encoding="utf-8"))["search"]
        ws = [int(n) * _SEG[u[0].lower()] for n, u in _SPANS.findall(s)]
        out.append({**r, "w": max(ws) if ws else None})
    return out


def lentitud_umbral(d_escu, d_el, periodo_escu, acciones=100):
    """Reglas que necesitan N eventos de la misma clave dentro de una ventana W. Para no llegar a N,
    basta con no meter más de N-1 en ninguna ventana; con ventanas que se solapan, espaciar los eventos
    W/(N-1) lo garantiza. Tiempo para A acciones con k claves: ceil(A / (k·(N-1))) · W."""
    filas = []
    for r in ventanas_escu(d_escu):
        filas.append(("escu", r["clase"], r["umbral"], min(r["w"] or periodo_escu, periodo_escu)))
    for r in umbrales.elastic(d_el):
        w = None
        if r["tipo"] == "esql":
            w = _ventana_esql(os.path.join(d_el, r["ruta"]))
        lb = segundos(r["ventana"] or "now-6m")
        w = min(w, lb) if w else lb
        filas.append(("elastic", r["clase"], r["umbral"], w))
    filas = [f for f in filas if f[2] >= 2 and f[3]]
    def horas(n, w, k):
        return math.ceil(acciones / (k * (n - 1))) * w / 3600
    res = {"reglas": len(filas), "acciones": acciones,
           "ventana_min": {"mediana": med([w / 60 for *_, w in filas]),
                           "<=10": pct(sum(1 for *_, w in filas if w <= 600), len(filas)),
                           "<=60": pct(sum(1 for *_, w in filas if w <= 3600), len(filas))},
           "ritmo_max_por_hora": {"mediana": med([(n - 1) * 3600 / w for _, _, n, w in filas])}}
    for k in (1, 5, 20):
        hs = [horas(n, w, k) for _, _, n, w in filas]
        res[f"con_{k}_claves"] = {"horas_mediana": med(hs), "en_1h_pct": pct(sum(1 for h in hs if h <= 1), len(hs)),
                                  "en_8h_pct": pct(sum(1 for h in hs if h <= 8), len(hs)),
                                  "en_24h_pct": pct(sum(1 for h in hs if h <= 24), len(hs))}
    # sin multiplicar claves (la clave no la controla el atacante): solo le queda ir despacio
    fijas = [f for f in filas if f[1] in ("destino", "global", "objeto_de_riesgo")]
    hs = [horas(n, w, 1) for _, _, n, w in fijas]
    res["clave_no_multiplicable"] = {"reglas": len(fijas), "horas_mediana": med(hs),
                                     "en_24h_pct": pct(sum(1 for h in hs if h <= 24), len(hs))}
    return res


_MAXSPAN = re.compile(r"maxspan\s*=\s*(\d+\s*[smhd])", re.I)


def lentitud_secuencias(d_el):
    """Secuencias EQL: los pasos tienen que caer dentro de maxspan (o, si no hay, de la ventana de la
    regla). Esperar algo más que eso entre dos pasos rompe la secuencia."""
    ws = []
    con = 0
    for p, r in reglas_elastic(d_el):
        q = r.get("query", "")
        if r.get("type") != "eql" or not re.match(r"\s*sequence\b", q, re.I):
            continue
        m = _MAXSPAN.search(q)
        if m:
            con += 1
            ws.append(segundos(m.group(1).replace(" ", "")))
        else:
            ws.append(segundos(r.get("from", "now-6m")))
    return {"reglas": len(ws), "con_maxspan": con, "espera_s": {"mediana": med(ws)},
            "<=10s_pct": pct(sum(1 for w in ws if w <= 10), len(ws)),
            "<=1min_pct": pct(sum(1 for w in ws if w <= 60), len(ws)),
            "<=10min_pct": pct(sum(1 for w in ws if w <= 600), len(ws))}


def correlaciones_escu(d_escu, ventana_min):
    """Búsquedas de correlación de ESCU: juntan riesgo de varias detecciones en UNA ventana de la
    programación por defecto. Pasos repartidos en más tiempo que esa ventana no se juntan."""
    n = 0
    umbral = []
    for p in glob.glob(os.path.join(d_escu, "detections", "**", "*.yml"), recursive=True):
        r = yaml.safe_load(open(p, encoding="utf-8"))
        if r and r.get("status") == "production" and r.get("type") == "Correlation":
            n += 1
            for m in re.finditer(r"(?:where|search)\s+\w*count\w*\s*(>=|>)\s*(\d+)", r.get("search", "")):
                umbral.append(int(m.group(2)) + (1 if m.group(1) == ">" else 0))
    return {"reglas": n, "ventana_min": ventana_min, "umbral_mediana": med(umbral), "con_umbral": len(umbral)}


def novedad(d_el):
    """new_terms: un valor ya visto en la ventana de historia no es nuevo. Un atacante paciente que
    lo siembra antes de esa ventana… sigue siendo «nuevo»; uno que lo siembra DENTRO deja de serlo."""
    hs = []
    for r in umbrales.novedad(d_el):
        h = r["historia"]
        h = h[0]["value"] if isinstance(h, list) else (h["value"] if isinstance(h, dict) else h)
        hs.append(segundos(h) / 86400)
    return {"reglas": len(hs), "historia_dias": {"mediana": med(hs), "min": min(hs), "max": max(hs)}}


def filas_umbral(d_escu, d_el, periodo_escu):
    filas = []
    for r in ventanas_escu(d_escu):
        filas.append(("escu", r["ruta"], r["umbral"], min(r["w"] or periodo_escu, periodo_escu)))
    for r in umbrales.elastic(d_el):
        w = _ventana_esql(os.path.join(d_el, r["ruta"])) if r["tipo"] == "esql" else None
        lb = segundos(r["ventana"] or "now-6m")
        filas.append(("elastic", r["ruta"], r["umbral"], min(w, lb) if w else lb))
    return sorted(f for f in filas if f[2] >= 2)


def revision(d_escu, d_el, periodo, csv_u, csv_s):
    """Comprueba que las muestras revisadas a mano son las que salen de la semilla y cuenta veredictos."""
    random.seed(17)
    mu = [f[1] for f in random.sample(filas_umbral(d_escu, d_el, periodo), 20)]
    sec = sorted(os.path.relpath(p, os.path.join(d_el, "rules")) for p, r in reglas_elastic(d_el)
                 if r.get("type") == "eql" and re.match(r"\s*sequence\b", r.get("query", ""), re.I))
    random.seed(17)
    ms = random.sample(sec, 10)
    out = {}
    for nombre, esperado, f in (("umbrales", mu, csv_u), ("secuencias", ms, csv_s)):
        filas = list(csv.DictReader(open(f, encoding="utf-8")))
        if [x["ruta"] for x in filas] != esperado:
            raise SystemExit(f"la muestra {nombre} no coincide con la revisada")
        c = {}
        for x in filas:
            c[x["veredicto"]] = c.get(x["veredicto"], 0) + 1
        out[nombre] = c
    return out


def main(dd, csv_u, csv_s, salida):
    escu_d, el_d = os.path.join(dd, "escu"), os.path.join(dd, "elastic")
    le = latencia_escu(escu_d)
    periodo = int(le["programacion"]["ventana_min"] * 60)
    res = {
        "fuentes_velocidad_atacante": {"ruptura_media_min": RUPTURA_MEDIA_MIN,
                                       "ruptura_mas_rapida_s": RUPTURA_MAS_RAPIDA_S,
                                       "exfil_mas_rapida_min": EXFIL_MAS_RAPIDA_MIN},
        "latencia": {"escu": le, "elastic": latencia_elastic(el_d)},
        "lentitud": {"umbral": lentitud_umbral(escu_d, el_d, periodo),
                     "secuencias": lentitud_secuencias(el_d),
                     "correlaciones_escu": correlaciones_escu(escu_d, le["programacion"]["ventana_min"]),
                     "novedad": novedad(el_d)},
        "revision_manual": revision(escu_d, el_d, periodo, csv_u, csv_s),
    }
    json.dump(res, open(salida, "w", encoding="utf-8"), ensure_ascii=False, indent=1, sort_keys=True)
    open(salida, "a").write("\n")
    print(json.dumps(res, ensure_ascii=False, indent=1, sort_keys=True))


if __name__ == "__main__":
    main(*sys.argv[1:5])
