"""Parte 3: ¿qué telemetría miran las reglas públicas y cuánto cubren de IA y de ATLAS?"""
import collections, glob, os, re, tomllib
import yaml

IA = re.compile(r"\b(llm|llms|large language model|prompt injection|jailbreak|mcp|model context protocol|copilot|openai|"
                r"chatgpt|bedrock|anthropic|claude|gemini|vertex ?ai|ollama|langchain|hugging ?face|ai agent|agentic|"
                r"genai|generative ai|ai assistant|ai model|ai service|ml model|sagemaker|azure openai|cursor ide)\b", re.I)
AML = re.compile(r"AML\.T\d{4}(?:\.\d{3})?")

DOMINIOS = ("equipo", "red", "web", "nube", "identidad", "saas", "ia", "otro")


def dominio_sigma(ls):
    p, s, c = ((ls.get(k, "") or "").lower() for k in ("product", "service", "category"))
    if p in ("aws", "azure", "gcp", "kubernetes", "m365") and s in ("signinlogs", "auditlogs", "riskdetection"):
        return "identidad"
    if p in ("okta", "onelogin") or s in ("signinlogs", "okta", "google_workspace.login", "auditlogs"):
        return "identidad"
    if p in ("aws", "azure", "gcp", "kubernetes", "cloud"):
        return "nube"
    if p in ("m365", "github", "google_workspace", "bitbucket", "salesforce", "jira") or s in ("office365", "threat_management"):
        return "saas"
    if c in ("webserver",) or s in ("apache", "nginx", "iis"):
        return "web"
    if c in ("proxy", "firewall", "dns", "network_connection") and p not in ("windows", "linux", "macos") \
            or p in ("zeek", "cisco", "fortinet", "paloalto", "juniper", "huawei", "checkpoint"):
        return "red"
    if p in ("windows", "linux", "macos") or c in ("process_creation", "file_event", "registry_set", "image_load"):
        return "equipo"
    if p in ("rpc_firewall",):
        return "red"
    return "otro"


def dominio_ruta(ruta):
    r = ruta.lower()
    if re.search(r"/(windows|linux|macos|endpoint|cross-platform)/", r):
        return "equipo"
    if re.search(r"(okta|azure.*signin|entra|active_directory|identity|auth0|onelogin|ping|duo|cyberark)", r):
        return "identidad"
    if re.search(r"/(aws|azure|gcp|google_cloud|kubernetes|cloud|eks|aks|gke)", r):
        return "nube"
    if re.search(r"(o365|office|m365|github|google_workspace|gsuite|slack|salesforce|zoom|atlassian|box|dropbox|"
                 r"application/)", r):
        return "saas"
    if re.search(r"/web/", r):
        return "web"
    if re.search(r"/(network|zeek|suricata|fortinet|paloalto|cisco|dns|threat_intel)", r):
        return "red"
    return "otro"


def _anio(v):
    m = re.search(r"(20\d\d)", str(v or ""))
    return int(m.group(1)) if m else None


def reglas(dir_sigma, dir_escu, dir_el):
    out = []
    for p in sorted(glob.glob(os.path.join(dir_sigma, "rules*", "**", "*.yml"), recursive=True)):
        for d in yaml.safe_load_all(open(p, encoding="utf-8")):
            if not d or "detection" not in d or d.get("status") == "deprecated":
                continue
            texto = " ".join(str(d.get(k, "")) for k in ("title", "description", "detection", "logsource"))
            out.append({"fuente": "sigma", "id": d.get("id"), "dominio": dominio_sigma(d.get("logsource", {})),
                        "ia": bool(IA.search(texto)), "aml": sorted(set(AML.findall(str(d)))),
                        "ia_nombre": bool(IA.search(str(d.get("title", "")) + " " + str(d.get("logsource")))),
                        "anio": _anio(d.get("date")), "nombre": d.get("title")})
    for p in sorted(glob.glob(os.path.join(dir_escu, "detections", "**", "*.yml"), recursive=True)):
        if "/deprecated/" in p:
            continue
        d = yaml.safe_load(open(p, encoding="utf-8"))
        if not d or d.get("status") != "production":
            continue
        rel = os.path.relpath(p, dir_escu)
        ds = " ".join(d.get("data_source") or []).lower()
        dom = dominio_ruta("/" + rel)
        if dom in ("saas", "nube", "otro") and re.search(r"azure active directory|okta|entra|signin|4624|4625|4768|4771|"
                                                          r"duo|google workspace login|authentication", ds + " " + d.get("name", "").lower()):
            dom = "identidad"
        if dom == "otro" and "application" in rel:
            dom = "saas"
        texto = " ".join(str(d.get(k, "")) for k in ("name", "description", "search", "data_source"))
        out.append({"fuente": "escu", "id": d.get("id"), "dominio": dom, "ia": bool(IA.search(texto)),
                    "aml": sorted(set(AML.findall(str(d)))), "anio": _anio(d.get("creation_date") or d.get("date")),
                    "ia_nombre": bool(IA.search(d.get("name", "") + " " + ds)),
                    "nombre": d.get("name")})
    for p in sorted(glob.glob(os.path.join(dir_el, "rules", "**", "*.toml"), recursive=True)):
        if "/_deprecated/" in p:
            continue
        d = tomllib.load(open(p, "rb"))
        r, m = d.get("rule", {}), d.get("metadata", {})
        if m.get("maturity") != "production":
            continue
        rel = os.path.relpath(p, dir_el)
        idx = " ".join(r.get("index") or []).lower()
        dom = dominio_ruta("/" + rel + " " + idx)
        if re.search(r"signinlogs|okta|entra|identity|auth0", idx + " " + rel):
            dom = "identidad"
        texto = " ".join(str(r.get(k, "")) for k in ("name", "description", "query", "index"))
        out.append({"fuente": "elastic", "id": r.get("rule_id"), "dominio": dom, "ia": bool(IA.search(texto)),
                    "aml": sorted(set(AML.findall(str(d)))),
                    "ia_nombre": bool(IA.search(r.get("name", "") + " " + rel + " " + idx)),
                    "anio": _anio(m.get("creation_date")), "nombre": r.get("name")})
    for x in out:
        # «ia» = la regla trata de un servicio o agente de IA (nombre o fuente), no solo lo menciona
        if x["ia_nombre"] or x["aml"]:
            x["dominio"] = "ia"
    return out


def atlas(dir_atlas):
    d = yaml.safe_load(open(os.path.join(dir_atlas, "dist", "ATLAS.yaml"), encoding="utf-8"))
    ts = d["matrices"][0]["techniques"]
    return {"version": d.get("version"), "tecnicas": {t["id"]: {"nombre": t["name"],
                                                                "attack": (t.get("ATT&CK-reference") or {}).get("id"),
                                                                "tacticas": t.get("tactics", [])} for t in ts},
            "tacticas": {t["id"]: t["name"] for t in d["matrices"][0]["tactics"]}}
