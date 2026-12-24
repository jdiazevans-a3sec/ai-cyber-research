"""¿Cuántos avisos de seguridad de Debian necesitan después una corrección por regresión?

Uso: python3 -I regresiones_debian.py <security-tracker/data> <salida.json>
Lee data/DSA/list (equipo de seguridad, versión estable) y data/DLA/list (LTS).
Un aviso base es la revisión -1 con título «security update». Una regresión es una revisión
posterior del mismo número con «regression» en el título; «incomplete fix» se cuenta aparte.
"""
import datetime as dt, json, re, statistics as st, sys
from collections import Counter, defaultdict

CAB = re.compile(r"^\[(\d{2} \w{3} \d{4})\] (D[SL]A)-(\d+)-(\d+) (\S+) - (.*)$")
DESDE, HASTA = 2016, 2026
FAMILIAS = {   # agrupación por función, para ver dónde se concentran
    "navegador": ("firefox", "chromium", "thunderbird", "webkit", "wpewebkit"),
    "nucleo": ("linux", "intel-microcode", "amd64-microcode", "xen", "qemu"),
    "criptografia_tls": ("openssl", "gnutls", "nss", "openssh", "libssh", "strongswan", "openvpn"),
    "servidor_red": ("apache2", "nginx", "bind9", "samba", "postfix", "exim4", "dovecot", "haproxy", "squid", "unbound", "isc-dhcp"),
    "sistema_base": ("glibc", "systemd", "sudo", "openjdk", "python", "perl", "curl", "libxml2", "polkit", "shadow", "util-linux"),
}

def familia(p):
    for f, pre in FAMILIAS.items():
        if any(p.startswith(x) for x in pre):
            return f
    return "otros"

def leer(ruta, prog):
    out = []
    for l in open(ruta, encoding="utf-8"):
        m = CAB.match(l.rstrip())
        if m and m.group(2) == prog:
            f = dt.datetime.strptime(m.group(1), "%d %b %Y").date()
            out.append({"fecha": f, "num": int(m.group(3)), "rev": int(m.group(4)),
                        "pkg": m.group(5), "titulo": m.group(6).lower()})
    return out

def analizar(avisos):
    base = {a["num"]: a for a in avisos if a["rev"] == 1 and "security" in a["titulo"]
            and DESDE <= a["fecha"].year <= HASTA}
    regr, incompl = defaultdict(list), defaultdict(list)
    for a in avisos:
        if a["rev"] > 1 and a["num"] in base:
            if "regression" in a["titulo"]:
                regr[a["num"]].append(a)
            elif "incomplete" in a["titulo"]:
                incompl[a["num"]].append(a)
    dias = sorted((min(x["fecha"] for x in regr[n]) - base[n]["fecha"]).days for n in regr)
    por_fam = defaultdict(lambda: [0, 0])
    for n, a in base.items():
        por_fam[familia(a["pkg"])][0] += 1
        por_fam[familia(a["pkg"])][1] += n in regr
    por_anio = defaultdict(lambda: [0, 0])
    for n, a in base.items():
        por_anio[a["fecha"].year][0] += 1
        por_anio[a["fecha"].year][1] += n in regr
    q = lambda p: dias[min(len(dias) - 1, int(p * len(dias)))]
    return {"dias_lista": dias, "avisos": len(base), "con_regresion": len(regr),
            "tasa_regresion": round(len(regr) / len(base), 4),
            "con_arreglo_incompleto": len(incompl),
            "tasa_incompleto": round(len(incompl) / len(base), 4),
            "dias_hasta_regresion": {"p25": q(.25), "mediana": st.median(dias), "p75": q(.75), "p90": q(.9),
                                     "en_7_dias": round(sum(d <= 7 for d in dias) / len(dias), 3),
                                     "en_30_dias": round(sum(d <= 30 for d in dias) / len(dias), 3)},
            "por_familia": {f: {"avisos": v[0], "regresiones": v[1], "tasa": round(v[1] / v[0], 4)}
                            for f, v in sorted(por_fam.items())},
            "por_anio": {str(y): {"avisos": v[0], "regresiones": v[1], "tasa": round(v[1] / v[0], 4)}
                         for y, v in sorted(por_anio.items())},
            "paquetes_con_mas_regresiones": Counter(base[n]["pkg"] for n in regr).most_common(10)}

def main(data, salida):
    res = {"ventana": [DESDE, HASTA],
           "DSA": analizar(leer(f"{data}/DSA/list", "DSA")),
           "DLA": analizar(leer(f"{data}/DLA/list", "DLA"))}
    json.dump(res, open(salida, "w"), indent=1, ensure_ascii=False)
    for k in ("DSA", "DLA"):
        r = res[k]; print(k, r["avisos"], r["con_regresion"], r["tasa_regresion"], r["tasa_incompleto"], r["dias_hasta_regresion"])
        print(" ", r["por_familia"]); print(" ", r["paquetes_con_mas_regresiones"])

if __name__ == "__main__":
    main(*sys.argv[1:3])
