"""Fe de erratas de la nota 2026-013: repite su recuento de productos ICS sin parche con la
expresión que reconoce «updating», «upgrading», «migrating» y «has released … version».

Uso: python3 -I fe_de_erratas_013.py <dir csaf_files/OT/white> <salida.json>
La expresión original buscaba «update|upgrade|…» seguido de \\w*\\b, que no casa con «updating»;
esos productos se contaban como sin parche. Se importa el análisis de la 2026-013 tal cual y solo
se sustituye la expresión.
"""
import importlib.util, json, os, re, sys

AQUI = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "avisos_ot", os.path.join(AQUI, "..", "..", "2026-013-remediar-sin-romper", "experimento", "avisos_ot.py"))
ot = importlib.util.module_from_spec(spec); spec.loader.exec_module(ot)
sys.path.insert(0, AQUI)
from compensatorios import PIDE_VERSION
ot.PIDE_VERSION = PIDE_VERSION
ot.main(sys.argv[1], sys.argv[2])
