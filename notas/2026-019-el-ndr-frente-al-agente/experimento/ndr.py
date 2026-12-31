"""Nota 2026-019: qué mira el NDR. Mide las reglas de ET Open para Suricata.

Uso: python3 -I ndr.py <carpeta_rules> <salida.json> [<carpeta_scripts_de_zeek>]
Solo lee las reglas; no ejecuta Suricata ni captura tráfico.
"""
import collections
import glob
import json
import os
import re
import statistics
import sys

# Buferes que solo llevan un indicador de red (nombre, dirección o huella).
INDICADOR = {"dns.query", "tls.sni", "http.host", "quic.sni", "ja3.hash", "ja3s.hash", "ja4.hash",
             "tls.cert_subject", "tls.cert_issuer", "tls.cert_serial", "tls.cert_fingerprint",
             "http.host.raw"}
# Protocolos que se ven sin descifrar (metadatos) frente a los que exigen la carga en claro.
SIN_DESCIFRAR = {"dns", "tls", "quic", "ssh", "ip", "icmp", "ike"}
LATERAL = {"smb", "dcerpc", "rdp", "krb5", "ldap", "ntlm", "nfs", "telnet", "snmp", "ssh"}
IA = re.compile(r"openai|anthropic|chatgpt|claude\.ai|gemini|deepseek|huggingface|ollama|mistral\.ai|"
                r"perplexity|groq\.com|together\.ai|openrouter", re.I)


def opciones(cuerpo):
    """Parte las opciones de una regla por ';' respetando comillas y escapes."""
    out, cur, q, esc = [], [], False, False
    for ch in cuerpo:
        if esc:
            cur.append(ch); esc = False; continue
        if ch == "\\":
            cur.append(ch); esc = True; continue
        if ch == '"':
            q = not q
        if ch == ";" and not q:
            s = "".join(cur).strip()
            if s:
                k, _, v = s.partition(":")
                out.append((k.strip(), v.strip()))
            cur = []
            continue
        cur.append(ch)
    return out


def leer(carpeta):
    for f in sorted(glob.glob(os.path.join(carpeta, "*.rules"))):
        for linea in open(f, encoding="utf-8", errors="replace"):
            linea = linea.strip()
            activa = not linea.startswith("#")
            l = linea.lstrip("#").strip()
            if not re.match(r"^(alert|drop|reject|pass)\s", l) or "(" not in l:
                continue
            cab, _, cuerpo = l.partition("(")
            yield os.path.basename(f), activa, cab.split(), opciones(cuerpo.rstrip(")").rstrip())


def clasificar(cab, ops):
    proto = cab[1] if len(cab) > 1 else ""
    buf, contenidos, por_buf = None, 0, collections.Counter()
    claves = [k for k, _ in ops]
    sticky = {"dns.query", "tls.sni", "http.host", "http.uri", "http.header", "http.user_agent", "file.data",
              "http.request_body", "http.response_body", "http.method", "http.cookie", "http.stat_code",
              "http.server", "http.content_type", "http.location", "http.referer", "http.header_names",
              "http.uri.raw", "http.host.raw", "http.request_line", "http.start", "http.accept",
              "http.connection", "http.protocol", "http.content_len", "http.accept_enc", "http.accept_lang",
              "tls.cert_subject", "tls.cert_issuer", "tls.cert_serial", "tls.cert_fingerprint", "ja3.hash",
              "ja3s.hash", "ja4.hash", "ja3.string", "ja3s.string", "quic.sni", "smb.named_pipe", "smb.share",
              "dns.answer.name", "tls.certs", "dce.stub_data", "krb5.cname", "krb5.sname", "ssh.software",
              "ssh.proto", "smtp.helo", "pkt_data", "base64_data", "http.response_line", "http.stat_msg",
              "tls.version", "dns.queries.rrname"}
    for k, v in ops:
        if k in sticky:
            buf = k
        elif k in ("ja3_hash", "ja3.hash", "ja4.hash"):
            por_buf["ja3.hash"] += 1
        elif k == "content":
            contenidos += 1
            por_buf[buf or ("raw" if proto not in ("http", "http1", "http2") else "http.otro")] += 1
        elif k in ("pcre",):
            por_buf[buf or "raw"] += 1
    ips = any(re.search(r"\d+\.\d+\.\d+\.\d+", c) for c in (cab[2:3] + cab[5:6]))
    meta = dict(ops).get("metadata", "")
    tacticas = re.findall(r"mitre_tactic_name ([A-Za-z_]+)", meta)
    usados = set(por_buf)
    if (ips and not usados) or (usados and usados <= INDICADOR):
        anclaje = "indicador"
    elif not usados:
        anclaje = "sin_contenido"
    else:
        anclaje = "contenido"
    # Visible sin descifrar: protocolo de metadatos o reglas sin contenido, o solo buferes de indicador
    cifrable = {"tls.sni", "quic.sni", "ja3.hash", "ja3s.hash", "ja4.hash", "tls.cert_subject", "tls.cert_issuer",
                "tls.cert_serial", "tls.cert_fingerprint", "tls.certs", "tls.version", "dns.query",
                "dns.answer.name", "dns.queries.rrname"}
    # Sigue viendo el tráfico si va cifrado (TLS/QUIC) sin descifrarlo: metadatos, DNS o solo cabeceras IP.
    visible = proto in SIN_DESCIFRAR or (proto in ("tcp", "udp", "tcp-pkt") and not usados) or bool(usados and usados <= cifrable)
    src, dst = (cab[2], cab[5]) if len(cab) > 5 else ("", "")
    interno = "$HOME_NET" in src and "$HOME_NET" in dst and "!" not in src + dst
    ritmo = None
    for k, v in ops:
        if k in ("threshold", "detection_filter"):
            d = dict(x.strip().split(None, 1) for x in v.replace(",", ",").split(",") if len(x.strip().split(None, 1)) == 2)
            if k == "threshold" and d.get("type") == "limit":
                continue
            try:
                ritmo = (int(d["count"]), int(d["seconds"]), d.get("track", ""))
            except (KeyError, ValueError):
                pass
    return {"proto": proto, "anclaje": anclaje, "visible": visible, "interno": interno,
            "tacticas": tacticas, "familia": "malware_family" in meta, "ritmo": ritmo,
            "ia": bool(IA.search(dict(ops).get("msg", "")) or any(IA.search(v) for k, v in ops if k == "content")),
            "categoria": " ".join(dict(ops).get("msg", '""').strip('"').split()[:2])}


def zeek(carpeta):
    """Umbrales de las detecciones de comportamiento que trae Zeek en su distribución."""
    def const(f, nombre):
        m = re.search(nombre + r"[^=]*=\s*([0-9.]+)\s*(mins?|secs?|hrs?)?", open(os.path.join(carpeta, f)).read())
        if not m:
            return None
        v = float(m.group(1))
        return v * {"min": 60, "mins": 60, "sec": 1, "secs": 1, "hr": 3600, "hrs": 3600}.get(m.group(2) or "", 1)
    det = {
        "ssh_fuerza_bruta": ("policy/protocols/ssh/detect-bruteforcing.zeek", "password_guesses_limit", "guessing_timeout"),
        "ftp_fuerza_bruta": ("policy/protocols/ftp/detect-bruteforcing.zeek", "bruteforce_threshold", "bruteforce_measurement_interval"),
        "http_inyeccion_sql": ("policy/protocols/http/detect-sql-injection.zeek", "sqli_requests_threshold", "sqli_requests_interval"),
    }
    out = {}
    for k, (f, c, i) in det.items():
        n, s = const(f, c), const(f, i)
        out[k] = {"umbral": n, "ventana_s": s, "acciones_hora_sin_alerta": round(3600 * (n - 1) / s, 1)}
    todos = [os.path.relpath(os.path.join(r, f), carpeta) for r, _, fs in os.walk(carpeta) for f in fs if f.endswith(".zeek")]
    out["scripts"] = len(todos)
    out["con_scan_en_el_nombre"] = sorted(f for f in todos if "scan" in os.path.basename(f))
    out["mencionan_beacon"] = sorted(f for f in todos if "beacon" in open(os.path.join(carpeta, f), errors="replace").read().lower())
    return out


def pct(a, b):
    return round(100 * a / b, 1) if b else 0.0


def main(carpeta, salida, carpeta_zeek=None):
    reglas = [(f, a, clasificar(c, o)) for f, a, c, o in leer(carpeta)]
    ia_uso = [r for _, a, r in reglas if a and r["ia"] and r["categoria"] == "ET INFO"]
    act = [r for _, a, r in reglas if a]
    n = len(act)
    tac = collections.Counter(t for r in act for t in r["tacticas"])
    con_tac = sum(1 for r in act if r["tacticas"])
    ritmos = [r["ritmo"] for r in act if r["ritmo"]]
    por_hora = [3600 * (c - 1) / s for c, s, _ in ritmos if s > 0]
    ventanas = [s for _, s, _ in ritmos]
    ia = [r for r in act if r["ia"]]
    res = {
        "reglas_activas": n, "reglas_comentadas": len(reglas) - n,
        "protocolos": dict(collections.Counter(r["proto"] for r in act).most_common(12)),
        "anclaje_pct": {k: pct(v, n) for k, v in collections.Counter(r["anclaje"] for r in act).items()},
        "familia_de_malware_pct": pct(sum(r["familia"] for r in act), n),
        "visible_sin_descifrar_pct": pct(sum(r["visible"] for r in act), n),
        "contenido_en_claro_pct": pct(sum(1 for r in act if not r["visible"]), n),
        "interno_a_interno": sum(r["interno"] for r in act),
        "protocolos_laterales": sum(1 for r in act if r["proto"] in LATERAL),
        "con_tactica": con_tac,
        "tacticas_pct_de_las_que_la_traen": {k: pct(v, con_tac) for k, v in tac.most_common()},
        "ritmo": {"reglas": len(ritmos),
                  "ventana_s_mediana": statistics.median(ventanas) if ventanas else None,
                  "ventana_max_s": max(ventanas) if ventanas else None,
                  "acciones_hora_sin_alerta_mediana": round(statistics.median(por_hora), 1) if por_hora else None,
                  "ventana_le_60s_pct": pct(sum(1 for v in ventanas if v <= 60), len(ventanas))},
        "ia": {"reglas": len(ia), "categorias": dict(collections.Counter(r["categoria"] for r in ia))},
        "ia_servicio_legitimo": len(ia_uso),
        "categorias": dict(collections.Counter(r["categoria"] for r in act).most_common(12)),
    }
    if carpeta_zeek:
        res["zeek"] = zeek(carpeta_zeek)
    with open(salida, "w", encoding="utf-8") as o:
        json.dump(res, o, ensure_ascii=False, indent=1, sort_keys=True)
        o.write("\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
