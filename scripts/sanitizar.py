"""Filtro automático de sanitización.

Uso: python -I scripts/sanitizar.py [raiz]
Lee los términos prohibidos de la variable de entorno TERMINOS_PROHIBIDOS
o, si no existe, de sanitizacion/terminos-prohibidos.txt. Sale con código 1
si encuentra algo.
"""
import ipaddress
import os
import pathlib
import re
import sys

TEXTO = {".md", ".tex", ".txt", ".yaml", ".yml", ".json", ".cff", ".py", ".sh", ".csv", ".bib"}
IGNORAR = {".git", "datos-descargados", "__pycache__"}
NO_ESCANEAR = {"LICENSE", "LICENSE-CODE", "sanitizacion/permitidos.txt"}

GENERICOS = {
    "correo": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "uuid": re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    "hex_largo": re.compile(r"\b[0-9a-fA-F]{32,}\b"),
    "clave_api": re.compile(r"\b(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[0-9A-Za-z]{36,}|sk-[A-Za-z0-9]{20,}|xox[abpr]-[0-9A-Za-z-]{10,})\b"),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
CORREOS_OK = {"noreply@anthropic.com"}


def terminos(raiz):
    crudo = os.environ.get("TERMINOS_PROHIBIDOS")
    if crudo is None:
        p = raiz / "sanitizacion" / "terminos-prohibidos.txt"
        crudo = p.read_text(encoding="utf-8") if p.exists() else ""
    out = []
    for linea in crudo.splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#"):
            continue
        if linea.startswith("re:"):
            out.append(re.compile(linea[3:], re.IGNORECASE))
        else:
            out.append(re.compile(r"(?<![A-Za-z0-9])" + re.escape(linea) + r"(?![A-Za-z0-9])", re.IGNORECASE))
    return out


def permitidos(raiz):
    p = raiz / "sanitizacion" / "permitidos.txt"
    if not p.exists():
        return set()
    return {l.strip() for l in p.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")}


def ip_sospechosa(txt):
    try:
        ip = ipaddress.ip_address(txt)
    except ValueError:
        return False  # números de versión como 1.2.3.4000
    return not any(ip in n for n in DOC_NETS) and not ip.is_unspecified and not ip.is_loopback


def main():
    raiz = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    prohibidos, ok = terminos(raiz), permitidos(raiz)
    hallazgos = []
    for f in sorted(raiz.rglob("*")):
        rel = f.relative_to(raiz).as_posix()
        if not f.is_file() or set(f.relative_to(raiz).parts) & IGNORAR or rel in NO_ESCANEAR:
            continue
        if f.suffix.lower() not in TEXTO and f.name not in {"README", "LICENSE"}:
            continue
        for n, linea in enumerate(f.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            for rx in prohibidos:
                if rx.search(linea):
                    hallazgos.append((rel, n, "término prohibido"))  # sin imprimir el término
            for tipo, rx in GENERICOS.items():
                for m in rx.finditer(linea):
                    v = m.group(0)
                    if v in ok or (tipo == "correo" and v in CORREOS_OK):
                        continue
                    if tipo == "ipv4" and not ip_sospechosa(v):
                        continue
                    hallazgos.append((rel, n, f"{tipo}: {v[:12]}…"))
    for rel, n, que in hallazgos:
        print(f"{rel}:{n}: {que}")
    print(f"{len(hallazgos)} hallazgo(s); {len(prohibidos)} término(s) prohibido(s) cargados.")
    if not prohibidos:
        print("AVISO: no hay lista de términos prohibidos; solo se comprobaron patrones genéricos.")
    sys.exit(1 if hallazgos else 0)


if __name__ == "__main__":
    main()
