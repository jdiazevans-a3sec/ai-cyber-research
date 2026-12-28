---
title: "¿Cortan el vector o solo lo aparentan? Los controles compensatorios que se recomiendan cuando un sistema industrial no tiene parche"
author: "Javier Díaz Evans"
date: "2026-12-28"
lang: es
abstract: |
  Cuando una vulnerabilidad no tiene parche, la recomendación habitual es un control compensatorio: segmentar, filtrar un puerto, deshabilitar una función. La nota 2026-013 propuso que, en OT, la protección rápida y autónoma venga de esos controles. Esta nota comprueba si los que se publican sirven para eso. Usamos los 2.862 avisos de sistemas industriales de CISA de 2020 a 2026 (CSAF) y nos quedamos con las vulnerabilidades que tienen algún producto sin parche: 993 casos en 764 avisos de 259 fabricantes. Separamos el texto del fabricante de las recomendaciones generales de CISA, descartamos las frases que se repiten de aviso en aviso y, para cada caso, comprobamos si lo que queda corta el vector de ataque que declara su propio CVSS. Solo el 41 % de los casos trae un control que lo haga: el 13 % deshabilita la función o el puerto vulnerable y el 28 % restringe el acceso por el camino del vector. Otro 12 % recomienda controles concretos, pero de otro vector, como un cortafuegos para una vulnerabilidad que se explota en local. El 44 % no trae ningún control concreto: el fabricante no respondió y solo queda contactarle (18 %), el texto remite a otro documento o da consejos generales (17 %), no hay texto (8 %) o el producto está al final de su vida (2 %). Solo el 14 % de los casos trae un control que corta el vector y además nombra el puerto o el protocolo, que es lo mínimo para escribir la regla sin interpretar el texto. Y lo temporal dura: en la fecha del corte, la mediana de los casos lleva 919 días sin parche, y el 43 %, más de tres años. De las vulnerabilidades explotadas (catálogo KEV) que aparecen sin parche, solo 5 de 14 casos traen un control que corte el vector. Concluimos que un producto que aplique controles compensatorios de forma autónoma no puede leerlos de los avisos: tiene que mantener su propio catálogo por vector, con la prueba de que el control corta, su caducidad y su reversión. Incluimos una fe de erratas de la nota 2026-013.
---

# 1. Introducción y preguntas

Un control compensatorio es lo que se pone en lugar del parche cuando el parche no existe, no se puede instalar todavía o es demasiado arriesgado. En TI es un recurso para unos días. En sistemas industriales (OT) es la norma: la nota 2026-013 midió que el 28 % de los productos de los avisos industriales de CISA no tiene parche para todas sus vulnerabilidades, que la proporción sube cada año, y que las ventanas de mantenimiento mensuales hacen que incluso un parche que existe tarde meses en llegar. Su conclusión fue que, en OT, la autonomía razonable está en los controles de la frontera de red, no en el parche.

Esa conclusión da por hecho que el control que se aplica sirve. Un control compensatorio que no corta el vector por el que se explota la vulnerabilidad da una sensación de cierre sin cerrar nada. PCI DSS lo exige de forma explícita: un control compensatorio tiene que cumplir «la intención y el rigor» del requisito original y cubrir el riesgo que este cubría (PCI SSC, 2022, apéndice B). Si el control se elige de forma automática, la exigencia es mayor, porque nadie lo mira antes de aplicarlo.

Las preguntas son cuatro:

- **P1.** Cuando un aviso industrial no tiene parche, ¿qué control recomienda el fabricante, y es concreto o genérico?
- **P2.** ¿Corta ese control el vector de ataque que declara el propio aviso?
- **P3.** ¿Se puede aplicar sin interpretar el texto, es decir, nombra el puerto, el protocolo o la función?
- **P4.** ¿Cuánto tiempo tiene que durar el control, y qué pasa con las vulnerabilidades que ya se explotan?

# 2. Contexto

Los avisos de CISA en formato CSAF 2.0 (OASIS, 2022) clasifican cada remediación en una categoría: `vendor_fix` (parche), `mitigation` y `workaround` (medidas sin parche), `none_available` y `no_fix_planned`. Además, cada aviso lleva una sección de prácticas recomendadas de CISA (minimizar la exposición a Internet, poner los sistemas de control detrás de cortafuegos, usar VPN para el acceso remoto), que es casi idéntica en todos. Cada vulnerabilidad lleva su vector CVSS v3.1 (FIRST, 2019), que dice por dónde llega el atacante: por la red (`AV:N`), por la red adyacente (`AV:A`), en local (`AV:L`) o con acceso físico (`AV:P`), y si hace falta que un usuario haga algo (`UI:R`), como abrir un archivo.

NIST SP 800-40 Rev. 4 (Souppaya y Scarfone, 2022) y SP 800-82 Rev. 3 (Stouffer et al., 2023) admiten mitigar cuando no se puede parchear, y la IEC 62443-3-3 contempla contramedidas compensatorias cuando un componente no cumple un requisito de seguridad. Ninguno de esos documentos dice cómo comprobar que la mitigación corta el vector. No conocemos un estudio que mida, sobre el corpus de avisos, si las mitigaciones publicadas lo hacen.

# 3. Método

## 3.1 Datos y unidad

Usamos los 2.862 avisos TLP:WHITE de 2020 a 2026 del repositorio CSAF de CISA, en el mismo commit que la nota 2026-013 (e3f8515), y el catálogo KEV de CISA del 18-12-2026 (commit b1ef003 de cisagov/kev-data, el de la nota 2026-011). Una vulnerabilidad entra si algún producto afectado no tiene `vendor_fix` ni una mitigación que pida instalar una versión concreta.

Algunos fabricantes agrupan en un aviso decenas o cientos de CVE de componentes de terceros (núcleo, bibliotecas) y les ponen el mismo texto de mitigación. Para que no pesen cientos de veces, la unidad es el **caso**: un aviso, un vector (AV y UI) y un conjunto de textos de mitigación. Quedan 993 casos en 764 avisos de 259 fabricantes.

## 3.2 Qué texto cuenta

Tomamos el texto del fabricante: las remediaciones `mitigation` y `workaround` de la vulnerabilidad y las notas del documento tituladas «Workarounds» o «Mitigating factors», donde algunos fabricantes ponen sus medidas. Las prácticas generales de CISA no entran. Partimos el texto en frases y marcamos como **genérica** una frase que aparece en avisos de tres o más fabricantes, o en diez o más avisos sin nombrar un puerto ni un protocolo. Así se descartan las fórmulas que cada fabricante repite en todos sus avisos («apply defense-in-depth», «do not click web links in emails»), pero no «Limit access to port 102/tcp to trusted users», que se repite porque muchos productos hablan el mismo protocolo. De 9.224 frases distintas, 58 son genéricas, pero aparecen en muchos casos.

## 3.3 Niveles

Buscamos en las frases no genéricas siete familias de control con expresiones regulares (red, archivos de confianza, acceso local, credenciales, físico, vigilancia y deshabilitar). Cada caso queda en un nivel, en este orden:

| Nivel | Criterio |
| --- | --- |
| **elimina** | deshabilita o quita la función, el servicio, el puerto o la interfaz vulnerable |
| **corta el vector** | control de la familia que corresponde a su vector: `AV:N` o `AV:A`, control de red (segmentar, filtrar, restringir por IP, VPN); `AV:L` con `UI:R`, archivos o entradas de confianza; `AV:L` sin interacción, acceso local, privilegios o credenciales; `AV:P`, acceso físico |
| **otro vector** | controles concretos, pero de otra familia |
| sin texto | el fabricante no da ninguna medida |
| parche parcial | el texto habla de una versión o una actualización ya publicada (residuo de la selección) |
| sustituir | fin de vida o sustituir el producto |
| solo contactar | solo remite al fabricante, o dice que no respondió a CISA |
| sin control concreto | el resto: remite a otro documento, consejos generales |

Los dos primeros niveles son los que **cierran**: quitan la superficie o cortan el camino del atacante. Marcamos también si el texto del control nombra un puerto o un protocolo (`102/tcp`, `Modbus`, `HTTP`…), que es lo mínimo para escribir una regla sin interpretar.

## 3.4 Revisión a mano

Ajustamos las expresiones con una primera muestra de 40 casos al azar. Con una segunda muestra de 40 (semilla 14), etiquetada a mano por el autor antes de ver el nivel automático, el nivel exacto coincide en 27 de 40 casos. Agrupado en cierra, otro vector, ningún control concreto y parche, coincide en 32 de 40, y las proporciones se parecen: 18 casos cierran según la máquina y 18 según la persona, y 16 frente a 15 no traen control concreto. Las cifras de esta nota se leen, por tanto, como proporciones del corpus, no como el nivel de un aviso concreto. Las etiquetas están en `experimento/muestra_revisada.csv`.

# 4. Resultados

## 4.1 Qué se recomienda cuando no hay parche (P1)

| Nivel | Casos | % |
| --- | --- | --- |
| elimina | 126 | 12,7 |
| corta el vector | 282 | 28,4 |
| otro vector | 115 | 11,6 |
| solo contactar | 174 | 17,5 |
| sin control concreto | 170 | 17,1 |
| sin texto | 76 | 7,7 |
| parche parcial | 28 | 2,8 |
| sustituir | 22 | 2,2 |
| **total** | **993** | |

Cuatro de cada diez casos cierran. Algo más de cuatro de cada diez no traen ningún control concreto. En el 17,5 % de los casos, todo lo que dice el aviso es que el fabricante no respondió a CISA o que hay que contactarle. Entre los casos que eliminan, el 41 % habla del servidor web, que en muchos controladores y pasarelas es opcional y se puede apagar sin afectar al proceso.

## 4.2 ¿Corta el vector? (P2)

| Vector | Casos | Cierra | Otro vector | Ningún control concreto | Parche parcial |
| --- | --- | --- | --- | --- | --- |
| red (`AV:N`) | 624 | 44,1 % | 9,5 % | 44,4 % | 2,1 % |
| red adyacente (`AV:A`) | 106 | 27,4 % | 8,5 % | 56,6 % | 7,5 % |
| local (`AV:L`) | 215 | 41,9 % | 16,7 % | 39,1 % | 2,3 % |
| · con interacción (`UI:R`) | 99 | 40,4 % | 14,1 % | 41,4 % | 4,0 % |
| · sin interacción (`UI:N`) | 116 | 43,1 % | 19,0 % | 37,1 % | 0,9 % |
| físico (`AV:P`) | 48 | 29,2 % | 22,9 % | 43,8 % | 4,2 % |
| **total** | 993 | 41,1 % | 11,6 % | 44,5 % | 2,8 % |

Las vulnerabilidades por la red adyacente (Bluetooth, Wi-Fi, el mismo segmento) son las peor cubiertas: solo el 27 % trae un control que cierre. En las locales, el 21,5 % de los casos recomienda un control de red. Ese control reduce quién puede llegar al equipo, pero no impide la explotación de quien ya tiene una sesión o abre un archivo preparado. La interacción del usuario, que en OT suele ser abrir un proyecto en la estación de ingeniería, tiene su control propio («abra solo proyectos de origen confiable») en el 40 % de los casos. Es un control que depende de una persona y que ninguna herramienta puede aplicar.

## 4.3 ¿Se puede aplicar sin interpretar? (P3)

De los 314 casos con un control de red, el 39,5 % nombra el puerto o el protocolo. El resto dice «restrinja el acceso a redes de confianza» sin decir a qué. Sobre el total, solo el 14,4 % de los casos (143 de 993) trae un control que cierra y además nombra el puerto o el protocolo. Ese es el techo de lo que una herramienta podría traducir a una regla leyendo el aviso. En el 86 % restante, alguien tiene que decidir qué puerto cerrar, qué función quitar o si existe alguna medida.

## 4.4 Lo temporal se queda (P4)

| | p25 | Mediana | p75 | p90 | > 1 año | > 3 años |
| --- | --- | --- | --- | --- | --- | --- |
| Días sin parche en la fecha del corte | 434 | 919 | 1.585 | 2.047 | 78 % | 43 % |

Contamos la edad desde la primera publicación del aviso hasta el 18-12-2026. Es una cota superior de la espera real, porque un fabricante puede haber publicado el parche sin que CISA actualice el aviso. Aun así, la mediana pasa de dos años y medio. Un control compensatorio en OT no es un puente de días: es, con frecuencia, la protección para el resto de la vida del equipo. Los casos que cierran no son más recientes que los que no (mediana de 996 y 831 días).

Por año de publicación, la proporción que cierra se mantiene entre el 40 y el 51 % de 2020 a 2025 y baja al 28 % en 2026. Parte de esa bajada son avisos recientes que aún no tienen texto de mitigación, y no sabemos cuántos lo tendrán.

## 4.5 Las explotadas

Nueve CVE del catálogo KEV aparecen en 14 casos sin parche. Doce de los 14 son por la red. Solo 5 traen un control que cierra, como una lista de acceso a la interfaz web o deshabilitar la función vulnerable y bloquearla en el cortafuegos. De los otros nueve, ocho remiten al fabricante, a otro documento o a consejos generales, o no traen texto, y uno recomienda un control de otro vector. Una vulnerabilidad que ya se explota, en un equipo que no se va a parchear, es justo donde un control compensatorio debería estar mejor definido, y no lo está.

# 5. Qué implica para la remediación autónoma

Si la protección rápida en OT tiene que venir de un control compensatorio aplicado de forma autónoma, el aviso no basta como fuente. Lo que se publica cierra en cuatro de cada diez casos y se puede traducir a una regla sin interpretar en uno de cada siete. Proponemos que cada control de un catálogo de remediación autónoma declare seis cosas antes de poder aplicarse solo:

1. **El vector que corta.** El control se enlaza con el `AV` y el `UI` de la vulnerabilidad. Un control de red no vale para una vulnerabilidad local, aunque reduzca la exposición.
2. **Su objeto concreto.** Puerto, protocolo, servicio o parámetro de configuración, con el producto y la versión en los que aplica. Sin objeto, el control no es aplicable sin una persona.
3. **La prueba de que corta.** Una comprobación después de aplicarlo: el puerto no responde desde fuera de la zona, la función devuelve deshabilitada. Es el equivalente, para un control compensatorio, del reescaneo que confirma un parche (nota 2026-013, §5).
4. **El modo observación.** Una regla de red se aplica primero en modo registro, para ver qué tráfico legítimo habría cortado.
5. **La reversión.** Cómo se deshace y en cuánto tiempo, y qué señal la dispara.
6. **La caducidad y su revisión.** Con medianas de dos años y medio sin parche, caducar no puede significar retirar el control. Significa revisarlo: comprobar que sigue aplicado, que sigue cortando y que no ha aparecido el parche.

Lo que quede fuera del catálogo se propone a una persona, con la evidencia, y se declara «sin control» en lugar de darse por mitigado. Es la misma distinción entre «vacío» y «no medible» de la nota 2026-012, aplicada al cierre: una exposición sin control conocido no está cerrada aunque tenga un ticket.

# 6. Fe de erratas de la nota 2026-013

Al revisar la selección de esta nota encontramos un error en la expresión que la 2026-013 usó para reconocer una mitigación que pide instalar una versión. Buscaba «update», «upgrade» o «migrate» seguidos de una frontera de palabra, y por eso no reconocía «updating», «upgrading» ni «migrating». Tampoco reconocía «has released … version». Esos productos se contaron como sin parche. Con la expresión corregida (`fe_de_erratas_013.py`, que ejecuta el análisis original cambiando solo la expresión):

| Cifra de la 2026-013 | Publicada | Corregida |
| --- | --- | --- |
| Productos sin parche, 2020–2026 | 28 % (28,3) | 28 % (27,5) |
| Sin parche en 2020–2022 | 13–17 % | 11–16 % |
| Sin parche en 2026 | 46 % | 45 % |
| Avisos con algún producto sin parche | 29,2 % | 26,7 % |

Las conclusiones de la 2026-013 no cambian: la proporción sin parche sigue en torno a un 28 % y se multiplica por cuatro de 2021 a 2026.

# 7. Limitaciones

- **Clasificación por palabras.** El nivel exacto acierta en 27 de 40 casos revisados, y el agrupado en 32 de 40. Las proporciones agregadas coinciden con las manuales, pero el nivel de un aviso concreto no es fiable. Las etiquetas manuales son del autor, sin un segundo revisor.
- **«Corta el vector» es una regla, no una prueba.** Un control de red se acepta para una vulnerabilidad por la red aunque deje dentro al atacante que ya está en la zona permitida. Medimos si el control apunta al camino correcto, no si lo cierra del todo.
- **El vector de los componentes de terceros.** El CVSS de una CVE del núcleo describe el núcleo, no el equipo. En un controlador, una vulnerabilidad del núcleo «por la red» puede ser local en la práctica. Agrupar por caso reduce su peso, pero no corrige el vector.
- **Edad como cota superior.** Contamos desde la primera publicación del aviso. Un parche publicado por el fabricante sin actualización del aviso no se ve.
- **Solo avisos industriales de CISA.** Los avisos de TI tienen otra estructura y no se miden aquí. Lo que mide esta nota es lo que recibe quien opera OT a partir de la fuente pública más completa, no lo que cada fabricante documenta en sus propios manuales.

# 8. Conclusiones

Cuando un sistema industrial no tiene parche, el aviso recomienda un control que corta el vector de ataque en cuatro de cada diez casos, y uno que se pueda aplicar sin interpretar en uno de cada siete. En el resto, el control o no existe, o es una fórmula general, o protege por otro camino. Y como el parche tarda años en llegar, si llega, ese control es la protección real del equipo. Para que un producto aplique controles compensatorios por su cuenta, tiene que llevar su propio catálogo: cada control con el vector que corta, su objeto, la prueba de que corta, el modo observación, la reversión y una revisión periódica. Lo que no esté en el catálogo no se da por mitigado.

# Reproducibilidad

`experimento/reproducir.sh` descarga los avisos CSAF de CISA en su commit fijado y el catálogo KEV con su sha256 (`descargar.sh`, unos 120 MB), y ejecuta `compensatorios.py` y `fe_de_erratas_013.py`. Solo usa la biblioteca estándar de Python 3.12, git y curl, y tarda menos de un minuto. Los resultados están en `resultados.json` y `erratas_013.json`. La segunda muestra revisada a mano está en `muestra_revisada.csv`.

# Uso de IA

El código del experimento y el borrador de la nota se escribieron con ayuda de un asistente de IA (Claude). El autor revisó el método, las etiquetas, las cifras y el texto, y es responsable del contenido.

# Referencias

- CISA (2026). *CSAF advisories* (avisos ICS, TLP:WHITE). https://github.com/cisagov/CSAF
- CISA (2026). *Known Exploited Vulnerabilities Catalog*. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Díaz Evans, J. (2026). EPSS frente a KEV (nota 2026-011). https://doi.org/10.5281/zenodo.25528782
- Díaz Evans, J. (2026). Cuando el fallo parece un «no hay nada» (nota 2026-012). https://doi.org/10.5281/zenodo.25576078
- Díaz Evans, J. (2026). Cerrar sin romper (nota 2026-013). https://doi.org/10.5281/zenodo.25596383
- FIRST (2019). *Common Vulnerability Scoring System v3.1: Specification Document*.
- IEC (2013). *IEC 62443-3-3: Industrial communication networks — Network and system security — Part 3-3: System security requirements and security levels*.
- OASIS (2022). *Common Security Advisory Framework Version 2.0*. OASIS Standard.
- PCI Security Standards Council (2022). *PCI DSS v4.0*. Apéndice B, «Compensating Controls».
- Souppaya, M. y Scarfone, K. (2022). *Guide to Enterprise Patch Management Planning: Preventive Maintenance for Technology*. NIST SP 800-40 Rev. 4.
- Stouffer, K., Pease, M., Tang, C., Zimmerman, T., Pillitteri, V., Lightman, S., Hahn, A., Saravia, S., Sherule, A. y Thompson, M. (2023). *Guide to Operational Technology (OT) Security*. NIST SP 800-82 Rev. 3.
