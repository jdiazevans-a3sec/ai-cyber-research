"""Reglas para conceder (y retirar) autonomía a un agente con un error acotado. Solo biblioteca estándar.

Pregunta: con decisiones que se revisan una a una (acierto/error), ¿cuándo se puede afirmar con 95 % de
confianza que la tasa de error grave p está por debajo del objetivo p0, mirando los datos cada semana?
"""
import json, math, random, sys

ALFA = 0.05
SEMILLA = 20261217

def lbinom_cdf(k, n, p):
    """P(X <= k), X ~ Bin(n, p)."""
    if p <= 0: return 1.0
    if p >= 1: return 1.0 if k >= n else 0.0
    lp, lq = math.log(p), math.log1p(-p)
    s = 0.0
    for i in range(k + 1):
        s += math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq)
    return min(1.0, s)

def cp_superior(k, n, alfa=ALFA):
    """Cota superior unilateral exacta de Clopper-Pearson (1-alfa) para p con k errores en n."""
    if k >= n: return 1.0
    lo, hi = k / n, 1.0
    for _ in range(50):
        m = (lo + hi) / 2
        if lbinom_cdf(k, n, m) > alfa: lo = m
        else: hi = m
    return hi

_CACHE_CP = {}
def cp_ok(k, n, p0):
    key = (k, n, p0)
    if key not in _CACHE_CP:
        _CACHE_CP[key] = lbinom_cdf(k, n, p0) <= ALFA   # equivale a cota superior < p0
    return _CACHE_CP[key]

def n_fijo(p0, p_real, potencia=0.8):
    """Tamaño de muestra fijo mínimo para que CP demuestre p<p0 con la potencia pedida si p=p_real."""
    n = 1
    while True:
        kmax = -1
        while lbinom_cdf(kmax + 1, n, p0) <= ALFA: kmax += 1
        if kmax >= 0 and lbinom_cdf(kmax, n, p_real) >= potencia: return n, kmax
        n += max(1, n // 50)

class Mixtura:
    """Martingala de mixtura (prior uniforme sobre q en (0, p0)) contra H0: p >= p0. Válida al mirar siempre
    (desigualdad de Ville): se concede cuando M >= 1/alfa. Integral por cuadratura en log."""
    def __init__(self, p0, puntos=200):
        self.qs = [p0 * (i + .5) / puntos for i in range(puntos)]
        self.lq = [(math.log(q), math.log1p(-q)) for q in self.qs]
        self.l0 = (math.log(p0), math.log1p(-p0))
    def logM(self, k, n):
        a = [k * lq + (n - k) * l1q for lq, l1q in self.lq]
        m = max(a)
        return m + math.log(sum(math.exp(x - m) for x in a) / len(a)) - (k * self.l0[0] + (n - k) * self.l0[1])

def sprt(p0, p1):
    """SPRT de Wald H0: p=p0 frente a H1: p=p1<p0; concede al cruzar la cota inferior del log-cociente de H0."""
    a, b = math.log(p1 / p0), math.log((1 - p1) / (1 - p0))
    return a, b, math.log(1 / ALFA), math.log(.2)   # cota de concesión, cota de rechazo (beta=0,2)

def secuencia(p_real, n_max, rnd):
    return [rnd.random() < p_real for _ in range(n_max)]

_UMBRAL = {}
def kmax_concede(metodo, p0, n, mix=None):
    """Máximo número de errores en n casos con el que el método concede (−1 si ninguno). Monótono en k."""
    key = (metodo, p0, n)
    if key not in _UMBRAL:
        k = -1
        if metodo == "mirar_cp":
            while lbinom_cdf(k + 1, n, p0) <= ALFA: k += 1
        else:
            while k + 1 <= n and mix.logM(k + 1, n) >= math.log(1 / ALFA): k += 1
        _UMBRAL[key] = k
    return _UMBRAL[key]

def ejecutar(p0, p_real, metodo, n_max, lote, rnd, mix=None, n_fijo_=None):
    """Devuelve el número de casos al conceder, o None si no concede antes de n_max.
    Los errores de cada lote se sortean de una binomial; el SPRT avanza caso a caso."""
    if metodo == "fijo":
        n, kmax = n_fijo_
        return n if rnd.binomialvariate(n, p_real) <= kmax else None
    if metodo == "sprt":
        a, b, A, B = sprt(p0, p0 / 2); llr = 0.0
        for i in range(1, n_max + 1):
            llr += a if rnd.random() < p_real else b
            if llr >= A: return i
            if llr <= B: return None   # el SPRT para: rechaza conceder
        return None
    k = 0
    for i in range(lote, n_max + 1, lote):
        k += rnd.binomialvariate(lote, p_real)
        if k <= kmax_concede(metodo, p0, i, mix): return i
    return None

def exp_concesion(reps=2000):
    """Para cada objetivo p0 y error real p: fracción que concede y mediana de casos."""
    rnd = random.Random(SEMILLA); out = {}
    for p0 in (0.05, 0.02, 0.01):
        mix = Mixtura(p0); nf = n_fijo(p0, p0 / 2)
        n_max = 10 * nf[0]; fila = {"n_fijo_potencia80_si_p0_medios": {"n": nf[0], "errores_max": nf[1]}}
        for frac in (0.25, 0.5, 0.8, 1.0, 1.5):
            pr = p0 * frac; fila[str(frac)] = {}
            for metodo in ("fijo", "mirar_cp", "mixtura", "sprt"):
                ns = [ejecutar(p0, pr, metodo, n_max, 50, rnd, mix, nf) for _ in range(reps)]
                c = sorted(n for n in ns if n is not None)
                fila[str(frac)][metodo] = {"concede": round(len(c) / reps, 4),
                                           "mediana_casos": c[len(c) // 2] if c else None}
        out[str(p0)] = fila
    return out

def exp_mirar_frecuencia(reps=2000):
    """Falsa concesión de CP repetido según cada cuánto se mira, con p real = p0 (5 %) y 5.000 casos."""
    rnd = random.Random(SEMILLA + 1); out = {}
    for lote in (1000, 500, 200, 100, 50, 10):
        out[str(lote)] = round(sum(ejecutar(.05, .05, "mirar_cp", 5000, lote, rnd) is not None for _ in range(reps)) / reps, 4)
    return out

def exp_estratos(reps=2000):
    """Tres tipos de alerta (60/30/10 %); el raro tiene error 3·p0. Puerta global frente a puerta por tipo (mixtura)."""
    rnd = random.Random(SEMILLA + 2); p0 = .05; mix = Mixtura(p0)
    mezcla = [(.6, .01), (.3, .015), (.1, .15)]
    glob = tipo_raro = 0; error_global = sum(w * p for w, p in mezcla)
    for _ in range(reps):
        k = [0, 0, 0]; n = [0, 0, 0]; concedio = False; concede_tipo = [False] * 3
        for i in range(1, 4001):
            u = rnd.random(); t = 0 if u < .6 else 1 if u < .9 else 2
            n[t] += 1; k[t] += rnd.random() < mezcla[t][1]
            if i % 50 == 0:
                if not concedio and mix.logM(sum(k), sum(n)) >= math.log(1 / ALFA): concedio = True
                for j in range(3):
                    if not concede_tipo[j] and n[j] and mix.logM(k[j], n[j]) >= math.log(1 / ALFA): concede_tipo[j] = True
        glob += concedio; tipo_raro += concede_tipo[2]
    return {"error_global": round(error_global, 4), "error_tipo_raro": .15,
            "puerta_global_concede": round(glob / reps, 4), "puerta_por_tipo_concede_raro": round(tipo_raro / reps, 4)}

def exp_auditoria(reps=400):
    """Tras conceder solo se revisa una parte de las decisiones. ¿Qué error se estima según qué se revisa?
    Dos agentes con el mismo error real (4,5 %): uno calibrado (se equivoca más cuando duda) y uno mal calibrado
    (se equivoca más cuando está seguro). Revisión al azar del 10 % frente a revisar solo el 30 % de menor confianza."""
    rnd = random.Random(SEMILLA + 3); out = {}
    agentes = {"calibrado": (.08, .03), "mal_calibrado": (.02, .0557)}   # error con confianza baja / alta
    for nombre, (pb, pa) in agentes.items():
        real = .3 * pb + .7 * pa; fila = {"error_real": round(real, 4),
                                          "errores_con_confianza_alta": round(.7 * pa / real, 3)}
        for modo in ("azar_10", "baja_confianza_30"):
            est = []
            for _ in range(reps):
                rev = []
                for _ in range(2000):
                    c = rnd.random(); e = rnd.random() < (pb if c < .3 else pa)
                    if (modo == "azar_10" and rnd.random() < .10) or (modo == "baja_confianza_30" and c < .3): rev.append(e)
                est.append(sum(rev) / len(rev))
            est.sort(); fila[modo] = {"mediana": round(est[len(est) // 2], 4), "p5": round(est[len(est) // 20], 4), "p95": round(est[len(est) * 19 // 20], 4)}
        out[nombre] = fila
    return out

def exp_deriva(reps=1000):
    """El agente concedido con p=1 % pasa a p=10 % (umbral 5 %). Casos hasta retirar la autonomía: CUSUM de Bernoulli
    frente a revisión mensual fija (CP sobre los últimos 1.000) y frente a ventana deslizante de 200 casos."""
    rnd = random.Random(SEMILLA + 4); p_bien, p_mal, p0 = .01, .10, .05
    # CUSUM: log-cociente p_mal' = p0 frente a p_bien; umbral h elegido para ~1 falsa alarma cada 20.000 casos
    a, b = math.log(p0 / p_bien), math.log((1 - p0) / (1 - p_bien))
    def fa_cusum(h, reps=200):
        al = 0
        for _ in range(reps):
            s = 0
            for _ in range(20000):
                s = max(0, s + (a if rnd.random() < p_bien else b))
                if s >= h: al += 1; break
        return al / reps
    lo_, hi_ = 3.0, 15.0   # umbral h con ≤5 % de falsa alarma en 20.000 casos buenos (búsqueda binaria)
    for _ in range(7):
        m = (lo_ + hi_) / 2
        if fa_cusum(m) > .05: lo_ = m
        else: hi_ = m
    h = round(hi_, 2)
    def cusum(xs):
        s = 0
        for i, x in enumerate(xs, 1):
            s = max(0, s + (a if x else b))
            if s >= h: return i
        return None
    def retraso_cusum():
        pre = 3000
        xs = [rnd.random() < p_bien for _ in range(pre)] + [rnd.random() < p_mal for _ in range(5000)]
        s = 0
        for i, x in enumerate(xs, 1):
            s = max(0, s + (a if x else b))
            if s >= h and i > pre: return i - pre
            if s >= h: s = 0
        return None
    def kmin_alarma(n):
        k = 0
        while lbinom_cdf(k - 1, n, p0) < 1 - ALFA: k += 1   # P(X >= k | p0) <= alfa
        return k
    KM, KV = kmin_alarma(1000), kmin_alarma(200)
    def flujo(pre):
        i = 0
        while True:
            i += 1
            yield rnd.random() < (p_bien if i <= pre else p_mal)
    def retraso_mensual(mes=1000):
        pre = 3000 + rnd.randrange(mes); k = 0
        for i, x in enumerate(flujo(pre), 1):
            k += x
            if i % mes == 0:
                if k >= KM and i > pre: return i - pre
                k = 0
            if i > pre + 20000: return None
    def retraso_ventana(w=200):
        pre = 3000; hist = []; k = 0
        for i, x in enumerate(flujo(pre), 1):
            hist.append(x); k += x
            if len(hist) > w: k -= hist.pop(0)
            if len(hist) == w and k >= KV and i > pre: return i - pre
            if i > pre + 20000: return None
    res = {}
    for nombre, f in (("cusum", retraso_cusum), ("mensual_1000", retraso_mensual), ("ventana_200", retraso_ventana)):
        r = sorted(x for x in (f() for _ in range(reps)) if x is not None)
        res[nombre] = {"mediana": r[len(r) // 2], "p90": r[int(len(r) * .9)], "errores_graves_esperados_mediana": round(r[len(r) // 2] * p_mal, 1)}
    res["cusum_umbral_h"] = h
    res["cusum_falsa_alarma_en_20000_casos_buenos"] = fa_cusum(h, 400)
    def falsa(w, km, paso):
        al = 0
        for _ in range(200):
            hist = []; k = 0; hit = False
            for i in range(1, 20001):
                x = rnd.random() < p_bien; hist.append(x); k += x
                if len(hist) > w: k -= hist.pop(0)
                if len(hist) == w and (paso == 1 or i % paso == 0) and k >= km: hit = True; break
            al += hit
        return round(al / 200, 3)
    res["ventana_falsa_alarma_en_20000_casos_buenos"] = falsa(200, KV, 1)
    res["mensual_falsa_alarma_en_20000_casos_buenos"] = falsa(1000, KM, 1000)
    return res

if __name__ == "__main__":
    R = {"semilla": SEMILLA, "alfa": ALFA}
    R["mirar_frecuencia"] = exp_mirar_frecuencia()
    R["concesion"] = exp_concesion(int(sys.argv[2]) if len(sys.argv) > 2 else 2000)
    R["minimo_sin_errores"] = {str(p0): {"clopper_pearson": next(n for n in range(1, 10**5) if cp_ok(0, n, p0)),
                                         "mixtura": next(n for n in range(1, 10**5) if Mixtura(p0).logM(0, n) >= math.log(1 / ALFA))}
                               for p0 in (0.05, 0.02, 0.01)}
    R["estratos"] = exp_estratos()
    R["auditoria"] = exp_auditoria()
    R["deriva"] = exp_deriva()
    json.dump(R, open(sys.argv[1] if len(sys.argv) > 1 else "resultados.json", "w"), indent=1)
