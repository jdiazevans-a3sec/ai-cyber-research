# Filtro de sanitización

Dos capas, las dos obligatorias antes de fusionar.

## 1. Filtro automático (CI)

`scripts/sanitizar.py` busca en todos los ficheros de texto:

- **Términos prohibidos**: nombres de organizaciones, dominios, prefijos de proyectos cloud, nombres internos de sistemas. La lista **no está en el repositorio**, porque publicarla ya revelaría esos nombres. El CI la recibe como secreto `TERMINOS_PROHIBIDOS` (un término por línea; las líneas que empiezan por `re:` son expresiones regulares). En local se pone en `sanitizacion/terminos-prohibidos.txt`, que está en `.gitignore`.
- **Patrones genéricos**: direcciones IPv4 que no sean de documentación (RFC 5737), correos electrónicos, UUID, claves de API con formato conocido y cadenas hexadecimales largas que parezcan huellas.

Además el workflow pasa `gitleaks` sobre todo el historial.

Las excepciones legítimas (un hash público de un paper, una IP de ejemplo) se declaran en `sanitizacion/permitidos.txt` con un comentario que explique por qué.

## 2. Revisión humana

[`checklist.md`](checklist.md), firmada en el PR.
