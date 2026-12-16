"""Extrae de SigmaHQ, Splunk ESCU y Elastic detection-rules las técnicas ATT&CK que declara cada regla.

Salida: lista de reglas {fuente, id, tecnicas[], calidad, plataforma, tipo}. Solo lee ficheros.
calidad = «madura» si la fuente la declara lista para producción:
  Sigma status stable o test (no experimental); ESCU status production y tipo distinto de Hunting;
  Elastic maturity production. Las retiradas o en carpetas de obsoletas no se cuentan.
"""
import glob, json, os, re, sys, tomllib
import yaml

RAIZ = sys.argv[1]; SALIDA = sys.argv[2]
TEC = re.compile(r"^t\d{4}(\.\d{3})?$", re.I)
reglas = []

# Plataforma ATT&CK (x_mitre_platforms) a partir de lo que la regla declara leer: logsource de Sigma,
# data_source de ESCU, etiquetas OS:/Data Source:/Domain: de Elastic. Una regla puede tener varias o ninguna.
SUSTITUIR = [(r"sysmon for linux", "linux"), (r"azure active directory", "entra"), (r"cisco (endpoint|network) visibility[a-z ]*", " "),
             (r"cisco secure endpoint[a-z ]*", " "), (r"cisco duo", "duo"), (r"cisco isovalent", "isovalent")]
PLAT = {
    "Windows": r"windows|sysmon|powershell|ntlm|active directory|wineventlog",
    "Linux": r"linux|auditd",
    "macOS": r"macos",
    "ESXi": r"esxi|vsphere|vmware",
    "IaaS": r"\baws\b|amazon web services|cloudtrail|\bgcp\b|google cloud|\bazure\b",
    "SaaS": r"github|bitbucket|google workspace|openai|anthropic|slack|\bsaas\b",
    "Office Suite": r"o365|office 365|microsoft 365|\bm365\b|google workspace|exchange",
    "Identity Provider": r"okta|onelogin|entra|\bduo\b|domain: identity",
    "Containers": r"kubernetes|container|isovalent",
    "Network Devices": r"cisco|fortinet|fortigate|fortios|pan-os|palo ?alto|paloalto|juniper|huawei|secure firewall",
}
def plataformas(texto):
    b = texto.lower()
    for p, r in SUSTITUIR: b = re.sub(p, r, b)
    return sorted(k for k, p in PLAT.items() if re.search(p, b))

for d in ("rules", "rules-emerging-threats", "rules-threat-hunting"):
    for f in glob.glob(f"{RAIZ}/sigma/{d}/**/*.yml", recursive=True):
        try:
            y = yaml.safe_load(open(f, encoding="utf-8"))
        except yaml.YAMLError:
            continue
        if not isinstance(y, dict):
            continue
        tags = [t.split(".", 1)[1].upper() for t in (y.get("tags") or []) if isinstance(t, str) and t.startswith("attack.") and TEC.match(t.split(".", 1)[1])]
        st = y.get("status", "")
        if st in ("deprecated", "unsupported"):
            continue
        ls = y.get("logsource") or {}
        reglas.append({"fuente": "sigma", "conjunto": d, "id": y.get("id"), "tecnicas": sorted(set(tags)),
                       "estado": st, "madura": st in ("stable", "test") and d != "rules-threat-hunting",
                       "plataforma": ls.get("product") or ls.get("service") or ls.get("category") or "",
                       "plataformas": plataformas(" ".join(str(ls.get(k, "")) for k in ("product", "service")))})

for f in glob.glob(f"{RAIZ}/escu/detections/**/*.yml", recursive=True):
    if "/deprecated/" in f:
        continue
    y = yaml.safe_load(open(f, encoding="utf-8"))
    if not isinstance(y, dict):
        continue
    tags = y.get("tags") or {}
    tec = y.get("mitre_attack_id") or tags.get("mitre_attack_id") or []
    st = y.get("status", "")
    if st == "deprecated":
        continue
    reglas.append({"fuente": "escu", "conjunto": f.split("/detections/")[1].split("/")[0], "id": y.get("id"),
                   "tecnicas": sorted({t.upper() for t in tec if isinstance(t, str) and TEC.match(t)}),
                   "estado": f"{st}/{y.get('type','')}", "madura": st == "production" and y.get("type") != "Hunting",
                   "plataforma": y.get("security_domain") or y.get("category") or "",
                   "plataformas": plataformas(" | ".join(map(str, y.get("data_source") or [])))})

for f in glob.glob(f"{RAIZ}/elastic/rules/**/*.toml", recursive=True):
    if "/_deprecated/" in f:
        continue
    t = tomllib.load(open(f, "rb"))
    r = t.get("rule", {}); m = t.get("metadata", {})
    tec = set()
    for th in r.get("threat", []) or []:
        for te in th.get("technique", []) or []:
            tec.add(te.get("id", "").upper())
            for s in te.get("subtechnique", []) or []:
                tec.add(s.get("id", "").upper())
    tec = {x for x in tec if TEC.match(x)}
    if "building_block" in (r.get("building_block_type") or ""):
        conj = "building_block"
    else:
        conj = f.split("/rules/")[1].split("/")[0]
    reglas.append({"fuente": "elastic", "conjunto": conj, "id": r.get("rule_id"), "tecnicas": sorted(tec),
                   "estado": m.get("maturity", ""), "madura": m.get("maturity") == "production" and conj != "building_block",
                   "plataforma": conj,
                   "plataformas": plataformas(" | ".join(x for x in r.get("tags", []) if x.startswith(("OS:", "Data Source:", "Domain:"))) + " | " + conj)})

json.dump(reglas, open(SALIDA, "w"), ensure_ascii=False)
from collections import Counter
c = Counter((r["fuente"], bool(r["tecnicas"]), r["madura"]) for r in reglas)
for k in sorted(c): print(k, c[k])
