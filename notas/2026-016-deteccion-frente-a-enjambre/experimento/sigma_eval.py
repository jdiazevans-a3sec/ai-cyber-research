"""Evaluador mínimo de reglas Sigma para eventos sintéticos (diccionarios campo → texto).

Cubre lo que usan las reglas de process_creation y ps_script de SigmaHQ: listas y mapas de
selección, modificadores contains/startswith/endswith/all/re/windash/base64offset/cased/exists,
comodines * y ?, y condiciones con and/or/not, paréntesis, «1 of patrón*», «all of patrón*» y «them».
No cubre correlaciones, agregaciones antiguas (| count) ni fieldref/cidr (se marcan como no evaluables).
"""
import base64, fnmatch, re

NO_EVALUABLE = {"cidr", "fieldref", "expand", "lt", "lte", "gt", "gte", "utf16le", "utf16be", "wide", "utf16"}


class NoEvaluable(Exception):
    pass


def _windash(v):
    # variantes de guion de Windows que Sigma reconoce: - / – — ―
    out = {v}
    for a in ("-", "/", "\u2013", "\u2014", "\u2015"):
        if v.startswith(("-", "/")) or " -" in v or " /" in v:
            out.add(re.sub(r"(^|\s)[-/\u2013\u2014\u2015]", lambda m: m.group(1) + a, v))
    return out


def _b64offsets(v):
    b = v.encode()
    out = set()
    for i in range(3):
        e = base64.b64encode(b"\0" * i + b).decode()
        start = (0, 2, 3)[i]
        end = -((len(b) + i) % 3 and (3 - (len(b) + i) % 3) + 1 or 0) or None
        out.add(e[start:end] if end else e[start:])
    return {x.rstrip("=") for x in out if x}


def _patron(v, mods):
    """Convierte un valor Sigma en una función de comparación."""
    cased = "cased" in mods
    if "re" in mods:
        flags = 0 if not ("i" in mods) else re.I
        rx = re.compile(str(v), flags)
        return lambda x: rx.search(x) is not None
    s = "" if v is None else str(v)
    vals = {s}
    if "windash" in mods:
        vals = set().union(*(_windash(x) for x in vals))
    if "base64offset" in mods:
        vals = set().union(*(_b64offsets(x) for x in vals))
    fns = []
    for x in vals:
        # comodines: * y ? salvo escapados
        if "contains" in mods:
            x = "*" + x + "*"
        elif "startswith" in mods:
            x = x + "*"
        elif "endswith" in mods:
            x = "*" + x
        rx = re.compile("^" + "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in x) + "$",
                        0 if cased else re.I | re.S)
        fns.append(rx)
    return lambda t: any(r.match(t) for r in fns)


def _campo_c(clave, valores):
    """Compila una condición de campo en una función evento → bool."""
    partes = clave.split("|")
    campo, mods = partes[0], set(partes[1:])
    if mods & NO_EVALUABLE:
        raise NoEvaluable(clave)
    if "exists" in mods:
        return lambda ev: (campo in ev) == bool(valores)
    if not isinstance(valores, list):
        valores = [valores]
    nulo = any(v is None for v in valores) and "all" not in mods
    tests = [_patron(v, mods) for v in valores if v is not None]
    todos = "all" in mods

    def f(ev):
        t = ev.get(campo)
        if t is None:
            return nulo
        if not tests:
            return False
        return all(g(t) for g in tests) if todos else any(g(t) for g in tests)
    return f


def _seleccion_c(sel):
    if isinstance(sel, list):  # lista de mapas (OR) o de palabras clave
        if all(isinstance(x, dict) for x in sel):
            fs = [_seleccion_c(x) for x in sel]
            return lambda ev: any(f(ev) for f in fs)
        ps = [_patron(x, {"contains"}) for x in sel]
        return lambda ev: any(p(" ".join(ev.values())) for p in ps)
    if isinstance(sel, dict):
        fs = [_campo_c(k, v) for k, v in sel.items()]
        return lambda ev: all(f(ev) for f in fs)
    raise NoEvaluable("selección rara")


_TOK = re.compile(r"\(|\)|\bnot\b|\band\b|\bor\b|\b1 of\b|\ball of\b|[\w*.\-]+", re.I)


def compilar(det):
    """Devuelve una función evento → bool a partir del bloque detection de una regla."""
    if "timeframe" in det:
        raise NoEvaluable("timeframe")
    cond = det.get("condition")
    if isinstance(cond, list):
        cond = " or ".join(f"({c})" for c in cond)
    if not isinstance(cond, str) or "|" in cond:
        raise NoEvaluable("condición con agregación")
    sels = {k: _seleccion_c(v) for k, v in det.items() if k != "condition"}
    toks = _TOK.findall(cond)
    pos = 0

    def ver():
        return toks[pos].lower() if pos < len(toks) else None

    def tomar():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def nombres(pat):
        pat = "*" if pat.lower() == "them" else pat
        ns = [k for k in sels if fnmatch.fnmatchcase(k, pat)]
        if not ns:
            raise NoEvaluable("patrón sin selecciones " + pat)
        return ns

    def primario():
        t = ver()
        if t == "(":
            tomar(); f = o(); tomar(); return f
        if t == "not":
            tomar(); g = primario(); return lambda ev: not g(ev)
        if t in ("1 of", "all of"):
            tomar(); ns = nombres(tomar())
            if t == "1 of":
                fs = [sels[n] for n in ns]; return lambda ev: any(f(ev) for f in fs)
            fs = [sels[n] for n in ns]; return lambda ev: all(f(ev) for f in fs)
        n = tomar()
        if n not in sels:
            raise NoEvaluable("selección inexistente " + n)
        return sels[n]

    def y():
        f = primario()
        while ver() == "and":
            tomar(); g = primario(); f = (lambda a, b: lambda ev: a(ev) and b(ev))(f, g)
        return f

    def o():
        f = y()
        while ver() == "or":
            tomar(); g = y(); f = (lambda a, b: lambda ev: a(ev) or b(ev))(f, g)
        return f

    f = o()
    if pos != len(toks):
        raise NoEvaluable("condición sin consumir")
    return f
