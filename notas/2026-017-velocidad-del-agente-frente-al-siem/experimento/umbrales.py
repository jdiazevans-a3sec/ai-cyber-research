"""Parte 2: reglas que solo alertan al superar un umbral, y por qué entidad cuentan.

Extrae de ESCU (Splunk) y de las reglas de Elastic el umbral, la clave de agrupación y la ventana,
y clasifica la clave según quién la controla: el atacante (origen de red, identidad que actúa,
equipo donde actúa) o el objetivo (destino).
"""
import glob, os, re, tomllib
import yaml

ORIGEN_RED = {"src", "src_ip", "source.ip", "source.address", "client_ip", "clientip", "ipaddress", "callerip",
              "sourceipaddress", "src_ip_address", "source_ip", "remote_ip", "ip", "client.ip", "callersourceip",
              "source.geo.country_iso_code", "src_country", "source.as.organization.name", "c_ip", "src_host"}
IDENTIDAD = {"user", "user.name", "src_user", "user_id", "user.id", "userprincipalname", "user_name", "username",
             "actor", "identity", "principal", "useridentity.arn", "aws.cloudtrail.user_identity.arn",
             "azure.signinlogs.properties.user_principal_name", "o365.audit.userid", "subjectusername",
             "user.email", "actor.alternateid", "okta.actor.alternate_id", "accountname", "account",
             "gcp.audit.authentication_info.principal_email", "user_arn", "caller", "initiatedby", "src_user_name",
             "user.target.name", "github.actor", "userid", "client.user.name", "user.domain", "src_user_id",
             "app_id", "appid", "service_principal", "user_agent", "user_agent.original", "useragent", "http_user_agent"}
EQUIPO = {"dest", "host", "host.id", "host.name", "host.hostname", "computer", "computername", "dvc", "agent.id",
          "process_name", "process", "process.executable", "process.name", "parent_process_name", "parent_process",
          "process_guid", "process_id", "process.entity_id", "parent_process_id", "process.parent.name",
          "process.parent.executable", "process_path", "image", "parentimage", "vendor_product", "orig_host"}
DESTINO = {"dest_ip", "destination.ip", "dest_user", "targetusername", "target_user", "dest_port", "destination.port",
           "url", "uri_path", "url_domain", "query", "dns.question.name", "destination.domain", "dest_host",
           "object", "object_name", "bucketname", "resource", "resourceid", "share_name", "file_name", "file_path",
           "repository", "dest_user_name", "objectid", "target", "recipient", "registry_path", "service_name",
           "destination.address", "server.address", "server.domain"}
TIEMPO = {"_time", "span", "@timestamp", "date", "time", "firsttime", "lasttime", "day", "hour"}


def clase(campo):
    c = campo.strip().strip('"\'`').lower()
    for pre in ("all_traffic.", "authentication.", "processes.", "all_changes.", "web.", "network_traffic.",
                "filesystem.", "registry.", "dns.", "all_risk.", "change.", "endpoint.", "certificates.",
                "network_resolution.", "intrusion_detection.", "all_email.", "risk.", "updates.",
                "network_sessions.", "vulnerabilities.", "data_access.", "all_data_access."):
        if c.startswith(pre) and c[len(pre):]:
            c = c[len(pre):]
            break
    c = c.removeprefix("esql.")
    if c in TIEMPO or c.startswith(("_time", "time_", "esql.time")):
        return "tiempo"
    for nombre, s in (("origen_red", ORIGEN_RED), ("identidad", IDENTIDAD), ("equipo", EQUIPO), ("destino", DESTINO)):
        if c in s:
            return nombre
    # campos de nube y SaaS, por su terminación
    if c.endswith(("source_ip", "client_ip", "sourceips{}", "source.as.number", ".country", ".city", "callerip",
                   "ipaddress", ".asn", "client.ip", "sourceips", "source.geo.country_name")) or c in ("country", "city", "src_country"):
        return "origen_red"
    if c.endswith(("principal_email", "userprincipalname", "user_principal_name", "user_identity.arn",
                   "session_issuer.arn", "initiated_by.user.id", "subjectusername", "user.email", "identity",
                   "principal_id", "principal_object_id", "user.uid", "app_id", "service_principal_id", "claim.upn",
                   "claims_initiated_by_user.name", "invoked_by", "accountname", "user.name", ".actor", "upn",
                   "user_email", "useremail", "session_id", "_user_name", "access_key_id", ".username")):
        return "identidad"
    if c.endswith(("risk_object",)):
        return "objeto_de_riesgo"
    if c.endswith(("workstation", "workstationname", "hostname", "device.id", "device_id")):
        return "equipo"
    if c.endswith(("resource.name", "resource.id", "resource.group", "resources.arn", "account.id", "tenant_id",
                   "organization.id", "org_id", ".repo", "display_name", "mcp_server_name", "resource_id",
                   "bucket", "bucket_name", "event.provider")):
        return "destino"
    return "otro"


_FALLO = re.compile(r"authenticat|logon|login|sign-?in|password|brute|spray|lockout|kerberos|ntlm|guess", re.I)


def resumen_clave(campos, nombre="", dest_es_objetivo=False):
    """Clase de la clave. En reglas de fallos de autenticación la cuenta es el objetivo, no quien actúa;
    y fuera del endpoint, «dest» es el equipo atacado, no el equipo donde actúa el atacante."""
    cs = set()
    for c in campos:
        k = clase(c)
        if dest_es_objetivo and k == "equipo" and c.split(".")[-1].lower() in ("dest", "host", "dvc"):
            k = "destino"
        if k == "identidad" and _FALLO.search(nombre or "") and not re.search(r"src_user|actor|initiated|caller|subject",
                                                                               c, re.I):
            k = "destino"
        cs.add(k)
    cs -= {"tiempo"}
    if "objeto_de_riesgo" in cs:
        return "objeto_de_riesgo"
    if not cs:
        return "global"
    atac = cs & {"origen_red", "identidad", "equipo"}
    if atac and "destino" in cs:
        return "origen+destino"
    if atac:
        # la entidad de origen más barata de multiplicar para un enjambre
        for k in ("origen_red", "identidad", "equipo"):
            if k in cs:
                return k
    if "destino" in cs:
        return "destino"
    return "otro"


_STATS = re.compile(r"\|\s*(?:tstats|stats|eventstats|streamstats|transaction)\b(.*?)(?=\||$)", re.S | re.I)
_WHERE = re.compile(r"\|\s*(?:where|search)\s+([^|]*)", re.I)
_CMP = re.compile(r"\b([A-Za-z_][\w.]*)\s*(>=|>)\s*(\d+(?:\.\d+)?)\b")
_SPAN = re.compile(r"span\s*=\s*(\d+[smhd])", re.I)
_AGG = re.compile(r"\b(?:count|dc|distinct_count|sum|values)\s*\(([^)]*)\)\s*(?:as\s+([\w.]+))?", re.I)


def _by(seg):
    m = re.search(r"\bby\s+(.*)$", seg, re.S | re.I)
    if not m:
        # transaction campo1 campo2 opción=valor ...
        t = [x for x in seg.split() if "=" not in x and re.match(r"^[\w.]+$", x)]
        return t if seg.strip() and not re.search(r"\(", seg) else []
    txt = re.sub(r"\b(?:span|limit)\s*=\s*\S+", " ", m.group(1))
    txt = re.split(r"\b(?:where|eval|sort|keep|rename|limit)\b", txt, flags=re.I)[0]
    out = []
    for x in (re.split(r",", txt) if "=" in txt else re.split(r"[\s,]+", txt)):
        x = x.strip()
        if "=" in x:  # esql: clave = expresión
            x = x.split("=")[0].strip()
        x = x.split()[0] if x.split() else ""
        if x and not x.startswith("`") and re.match(r"^[\w.{}@]+$", x):
            out.append(x)
    return out


def escu(dir_escu):
    out = []
    for p in sorted(glob.glob(os.path.join(dir_escu, "detections", "**", "*.yml"), recursive=True)):
        if "/deprecated/" in p:
            continue
        d = yaml.safe_load(open(p, encoding="utf-8"))
        if not d or d.get("status") != "production":
            continue
        s = d.get("search") or ""
        tipo = d.get("type")
        # alias de agregados: nombre → (función, campo)
        alias = {}
        stats = list(_STATS.finditer(s))
        for st in stats:
            for a in _AGG.finditer(st.group(1)):
                nombre = a.group(2) or ("count" if "count" in a.group(0).lower() and not a.group(1) else a.group(0))
                alias[nombre.lower()] = a.group(0).split("(")[0].lower()
        alias.setdefault("count", "count")
        umbral = None
        for w in _WHERE.finditer(s):
            for c in _CMP.finditer(w.group(1)):
                campo, op, val = c.group(1).lower(), c.group(2), float(c.group(3))
                if campo in alias or campo.startswith(("count", "dc", "distinct", "total", "num", "unique", "failed",
                                                       "attempt", "event", "user_count", "src_count", "dest_count")):
                    v = val + (1 if op == ">" else 0)
                    if umbral is None or v > umbral[0]:
                        umbral = (v, campo, w.start())
        if not umbral or not stats:
            continue
        # clave = el by del último stats antes del where del umbral
        previos = [st for st in stats if st.start() < umbral[2]]
        if not previos:
            continue
        seg = previos[-1].group(1)
        claves = _by(seg)
        span = _SPAN.search(s)
        out.append({"fuente": "escu", "id": d.get("id"), "nombre": d.get("name"), "tipo": tipo,
                    "umbral": umbral[0], "medida": umbral[1], "clave": claves, "clase": resumen_clave(claves, d.get("name"), "/endpoint/" not in p),
                    "ventana": span.group(1) if span else None,
                    "data_source": d.get("data_source") or [], "ruta": os.path.relpath(p, dir_escu)})
    return out


def elastic(dir_el):
    out = []
    for p in sorted(glob.glob(os.path.join(dir_el, "rules", "**", "*.toml"), recursive=True)):
        if "/_deprecated/" in p:
            continue
        d = tomllib.load(open(p, "rb"))
        r, m = d.get("rule", {}), d.get("metadata", {})
        if m.get("maturity") != "production":
            continue
        base = {"fuente": "elastic", "id": r.get("rule_id"), "nombre": r.get("name"), "tipo": r.get("type"),
                "ventana": r.get("from"), "data_source": r.get("index") or [], "ruta": os.path.relpath(p, dir_el)}
        if r.get("type") == "threshold":
            t = r["threshold"]
            card = t.get("cardinality") or []
            u = card[0]["value"] if card else t["value"]
            claves = list(t.get("field") or [])
            out.append({**base, "umbral": float(u if card else t["value"]),
                        "medida": ("dc(" + card[0]["field"] + ")") if card else "count", "clave": claves,
                        "clase": resumen_clave(claves, r.get("name"))})
        elif r.get("type") == "esql":
            q = re.sub(r"//[^\n]*", "", r.get("query", ""))
            ms = list(re.finditer(r"\|\s*stats\b(.*?)(?=\||$)", q, re.S | re.I))
            mw = list(re.finditer(r"\|\s*where\s+([^|]*)", q, re.I))
            if not ms:
                continue
            al = {}
            for st in ms:
                for a in re.finditer(r"([\w.]+)\s*=\s*(count|count_distinct|sum)\s*\(", st.group(1), re.I):
                    al[a.group(1).lower()] = a.group(2).lower()
            umbral = None
            for w in mw:
                if w.start() < ms[0].start():
                    continue
                for c in _CMP.finditer(w.group(1)):
                    if c.group(1).lower() in al:
                        v = float(c.group(3)) + (1 if c.group(2) == ">" else 0)
                        if umbral is None or v > umbral[0]:
                            umbral = (v, c.group(1).lower(), w.start())
            if not umbral:
                continue
            previos = [st for st in ms if st.start() < umbral[2]]
            claves = _by(previos[-1].group(1))
            out.append({**base, "umbral": umbral[0], "medida": umbral[1], "clave": claves,
                        "clase": resumen_clave(claves, r.get("name"))})
    return out


def novedad(dir_el):
    """Reglas new_terms de Elastic: alertan la primera vez que aparece un valor."""
    out = []
    for p in sorted(glob.glob(os.path.join(dir_el, "rules", "**", "*.toml"), recursive=True)):
        if "/_deprecated/" in p:
            continue
        d = tomllib.load(open(p, "rb"))
        r, m = d.get("rule", {}), d.get("metadata", {})
        if m.get("maturity") != "production" or r.get("type") != "new_terms":
            continue
        campos = r["new_terms"]["value"]
        out.append({"id": r["rule_id"], "nombre": r["name"], "clave": campos, "clase": resumen_clave(campos, r["name"]),
                    "historia": r["new_terms"].get("history_window_start")})
    return out
