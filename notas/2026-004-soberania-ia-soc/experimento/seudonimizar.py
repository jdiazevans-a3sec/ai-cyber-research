"""¿Cuánto identificador lleva un prompt de triaje construido con eventos de
seguridad, y cuánto queda tras distintas estrategias de seudonimización?

Datos públicos: OTRF Security-Datasets (Mordor), licencia MIT.
Uso: python -I seudonimizar.py <fichero.json> [<fichero.json> ...]
Cada fichero es JSON por líneas (un evento por línea).
"""
import hashlib
import hmac
import json
import re
import sys
from collections import defaultdict

CAMPOS_ID = {
    "equipo": ["Hostname", "Computer", "host", "Workstation", "WorkstationName", "SourceHostname", "DestinationHostname"],
    "usuario": ["AccountName", "SubjectUserName", "TargetUserName", "User", "SamAccountName"],
    "dominio": ["Domain", "SubjectDomainName", "TargetDomainName"],
    "sid": ["UserID", "SubjectUserSid", "TargetUserSid", "TargetSid"],
    "ip": ["IpAddress", "SourceIp", "DestinationIp", "SourceAddress", "DestAddress", "DestinationAddress"],
}
TRIVIALES = {"-", "", "system", "nt authority", "local service", "network service", "127.0.0.1", "::1",
             "0.0.0.0", "s-1-5-18", "s-1-5-19", "s-1-5-20", "s-1-0-0", "localhost", "anonymous logon"}
REGEX = {
    "ip": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "sid": re.compile(r"\bS-1-5-21(?:-\d+){3,4}\b"),
    "fqdn": re.compile(r"\b(?:[A-Za-z0-9-]+\.)+(?:local|internal|corp|lan|com|net|org)\b"),
    "dom_usuario": re.compile(r"\b[A-Za-z0-9-]{2,15}\\[A-Za-z0-9._$-]{2,}\b"),
    "hash": re.compile(r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b"),
}
CLAVE = b"clave-de-ejemplo-no-secreta"


def cargar(rutas):
    ev = []
    for r in rutas:
        with open(r, encoding="utf-8") as f:
            for linea in f:
                linea = linea.strip()
                if linea:
                    try:
                        ev.append(json.loads(linea))
                    except ValueError:
                        pass
    return ev


def valores_id(e):
    for tipo, campos in CAMPOS_ID.items():
        for c in campos:
            v = e.get(c)
            if isinstance(v, str) and v.strip().lower() not in TRIVIALES and len(v.strip()) >= 3:
                yield tipo, c, v.strip()


def vocabulario(eventos):
    voc = set()
    for e in eventos:
        for _, _, v in valores_id(e):
            voc.add(v.lower())
            if "." in v and not REGEX["ip"].fullmatch(v):
                corto = v.split(".")[0].lower()
                if len(corto) >= 4:
                    voc.add(corto)  # nombre corto de un FQDN
    return voc


def seud(tipo, v):
    return f"<{tipo}:{hmac.new(CLAVE, v.lower().encode(), hashlib.sha256).hexdigest()[:8]}>"


def patron_vocab(voc):
    if not voc:
        return None
    alts = sorted((re.escape(x) for x in voc), key=len, reverse=True)
    return re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(alts) + r")(?![A-Za-z0-9])", re.IGNORECASE)


def transformar(e, estrategia, dic=None):
    out = dict(e)
    ids = {c for campos in CAMPOS_ID.values() for c in campos}
    for tipo, c, v in valores_id(e):
        if estrategia == "redaccion":
            out[c] = "[REDACTADO]"
        else:
            out[c] = seud(tipo, v)
    if estrategia in ("campo+regex", "campo+regex+diccionario"):
        for k, v in out.items():
            if k in ids or not isinstance(v, str):
                continue
            for t, rx in REGEX.items():
                v = rx.sub(lambda m, t=t: seud(t, m.group(0)), v)
            if estrategia == "campo+regex+diccionario" and dic is not None:
                v = dic.sub(lambda m: seud("dic", m.group(0)), v)
            out[k] = v
    return out


def fugas(eventos, patron):
    con, total = 0, 0
    for e in eventos:
        n = sum(len(patron.findall(v)) for v in e.values() if isinstance(v, str))
        total += n
        con += n > 0
    return con, total


def main(rutas):
    ev = cargar(rutas)
    ev.sort(key=lambda e: str(e.get("@timestamp", "")))
    n = len(ev)
    voc_total = vocabulario(ev)
    patron_total = patron_vocab(voc_total)
    # Diccionario construido SOLO con la primera mitad (inventario previo); se evalúa en la segunda.
    mitad = n // 2
    dic = patron_vocab(vocabulario(ev[:mitad]))
    prueba = ev[mitad:]
    res = {"eventos": n, "eventos_de_prueba": len(prueba), "identificadores_distintos": len(voc_total)}

    # Peso de los identificadores en el texto
    chars_total = chars_id = 0
    for e in prueba:
        for v in e.values():
            if isinstance(v, str):
                chars_total += len(v)
                chars_id += sum(len(m.group(0)) for m in patron_total.finditer(v))
    con, tot = fugas(prueba, patron_total)
    res["sin_tratar"] = {"eventos_con_identificador": round(con / len(prueba), 3), "apariciones": tot,
                         "fraccion_de_caracteres_que_son_identificador": round(chars_id / chars_total, 4)}

    for est in ("campo", "campo+regex", "campo+regex+diccionario"):
        t = [transformar(e, est, dic) for e in prueba]
        con, tot2 = fugas(t, patron_total)
        res[est] = {"eventos_con_fuga": round(con / len(t), 3), "apariciones_residuales": tot2,
                    "reduccion": round(1 - tot2 / tot, 3) if tot else None}

    # Utilidad: ¿se conservan las relaciones equipo-usuario?
    def pares(evs):
        s = set()
        for e in evs:
            h = next((e.get(c) for c in CAMPOS_ID["equipo"] if isinstance(e.get(c), str)), None)
            u = next((e.get(c) for c in CAMPOS_ID["usuario"] if isinstance(e.get(c), str)), None)
            if h and u:
                s.add((h.lower(), u.lower()))
        return s
    base = pares(prueba)
    red = pares([transformar(e, "redaccion") for e in prueba])
    hm = pares([transformar(e, "campo") for e in prueba])
    res["utilidad_pares_equipo_usuario"] = {"original": len(base), "redaccion": len(red), "seudonimo_hmac": len(hm)}
    print(json.dumps(res, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main(sys.argv[1:])
