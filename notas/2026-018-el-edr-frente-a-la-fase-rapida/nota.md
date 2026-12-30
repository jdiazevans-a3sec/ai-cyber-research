---
title: "¿Para el EDR la fase rápida? Lo que bloquean Elastic Defend, CrowdStrike y SentinelOne según sus reglas públicas y las evaluaciones ATT&CK"
author: "Javier Díaz Evans"
date: "2026-12-30"
lang: es
abstract: |
  La nota 2026-017 concluyó que una búsqueda programada en el SIEM no llega a tiempo a la fase rápida de un ataque, y que esa fase la tiene que parar el EDR en el propio equipo. Esta nota comprueba qué para el EDR, con dos fuentes públicas y sin ejecutar nada. La primera son las 1.341 reglas de comportamiento que Elastic publica para su EDR, Defend. El 99 % mata el proceso al saltar, así que actúan en el momento. Pero recuerdan poco: las 472 reglas de secuencia con ventana exigen que los pasos ocurran en 60 segundos de mediana y nunca en más de 5 minutos. Además, solo el 3 % cubre descubrimiento, el 8,5 % acceso a credenciales y el 2,4 % movimiento lateral, que son los pasos con los que el atacante sale del primer equipo. La segunda fuente son los resultados públicos de las evaluaciones ATT&CK de MITRE. En la ronda de Turla (2023), 23 productos, entre ellos CrowdStrike, SentinelOne y Elastic, se sometieron a 13 pruebas de protección cada uno y bloquearon el 85 % de ellas. Pero el 76 % de los bloqueos fue en el primer paso de la prueba, y casi la mitad (el 49 %) fue al llegar al equipo la herramienta del atacante. En una revisión a mano de 20 bloqueos, 19 fueron sobre un fichero que trajo el atacante. Solo el 9 % de los bloqueos fue en acceso a credenciales o movimiento lateral, y ninguno en descubrimiento. CrowdStrike y SentinelOne bloquearon las 13 pruebas, y Elastic 11. En detección, el 16 % de los pasos de CrowdStrike en esa ronda tuvo una alerta retrasada por un procesamiento posterior, mientras que SentinelOne y Elastic no tuvieron ninguna. En las rondas de 2024 (SentinelOne) y 2025 (CrowdStrike), cada uno detectó al nivel de técnica todos los pasos del ataque, frente a una mediana del 73 % y el 68 % del resto. Concluimos que el EDR sí actúa a la velocidad de la fase rápida, pero sobre todo contra el binario del atacante: un agente que trabaja con las herramientas del propio sistema y espera más de unos minutos entre pasos queda fuera de lo que el EDR suele parar.
---

# 1. Introducción y preguntas

La nota 2026-017 midió que la programación por lotes del SIEM llega tarde a la ruptura (el paso del primer equipo a los demás), que en 2025 tardó 29 minutos de media y 27 segundos en el caso más rápido (CrowdStrike, 2026). Su conclusión fue que la fase rápida la tiene que parar el EDR, que actúa en el propio equipo y en el momento. Esta nota pone a prueba esa conclusión. Un atacante que usa agentes no tiene por qué traer su propio binario, porque puede trabajar con las herramientas del sistema, y puede esperar entre pasos sin coste. Hacemos tres preguntas:

- **P1.** En las reglas públicas de un EDR, ¿cuántas actúan en el momento, cuánto tiempo recuerdan y qué fases del ataque cubren?
- **P2.** En las evaluaciones públicas de MITRE, ¿en qué punto del ataque bloquean los EDR, y en qué tipo de paso?
- **P3.** ¿Llegan sus alertas en el momento o con retraso, y cuánto del ataque detectan al nivel de técnica?

El usuario pidió incluir CrowdStrike y SentinelOne además de Elastic. Ninguno de los dos publica sus reglas, así que para ellos usamos solo las evaluaciones de MITRE.

# 2. Trabajo relacionado

Las evaluaciones ATT&CK de MITRE emulan a un adversario real paso a paso y publican, por producto, qué se detectó, con qué nivel de detalle y qué se bloqueó (MITRE, 2023–2025). Los fabricantes suelen resumirlas en un porcentaje de detección o de protección. Aquí no comparamos fabricantes: miramos en qué paso del ataque bloquean y qué tipo de paso es, que es lo que importa frente a un adversario que evita traer binarios propios. La nota 2026-016 mostró que las reglas de procesos del SIEM dependen del texto literal, y la 2026-017 que sus ventanas son cortas. Esta hace la misma pregunta sobre el EDR.

# 3. Datos y método

## 3.1 Fuentes

- **Elastic Defend** (`elastic/protections-artifacts`, commit d9ef7f6): las 1.341 reglas de comportamiento (`behavior/rules`), con su sistema, su consulta EQL, sus acciones (`actions`, `optional_actions`) y sus tácticas de ATT&CK.
- **Evaluaciones ATT&CK de MITRE** (`evals.mitre.org/api/results`, descargadas el 2026-12-30): todos los productos públicos de Turla (2023, 29 productos, 23 con prueba de protección), Enterprise 2024 (19) y Enterprise 2025 (11). CrowdStrike, SentinelOne y Elastic coinciden solo en Turla; SentinelOne no participó en 2025 y CrowdStrike no participó en 2024. La API no versiona los datos, así que fijamos su huella sha256 fichero a fichero.

## 3.2 Reglas de Defend (P1)

Contamos las reglas cuya acción es matar el proceso (`kill_process`), las que ofrecen vuelta atrás opcional (`rollback`), sus tácticas y, en las reglas de secuencia, su ventana `maxspan`. Agrupamos como «salir del primer equipo» tres tácticas: descubrimiento, acceso a credenciales y movimiento lateral.

## 3.3 Bloqueos en las evaluaciones (P2)

Cada prueba de protección de Turla es una parte del ataque que se repite hasta que el producto la bloquea; los pasos posteriores al bloqueo no se ejecutan. Ordenamos los pasos de cada prueba por su número (la API no los da en orden) y anotamos el primero bloqueado: su posición dentro de la prueba, su táctica y su técnica. Solo contamos los productos que se presentaron a la prueba de protección. Para comprobar qué se bloquea, revisamos a mano 20 bloqueos sacados al azar (semilla 18) y anotamos si el paso bloqueado era un fichero que trae el atacante (descargarlo, escribirlo o ejecutarlo) o una herramienta del propio sistema.

## 3.4 Retraso y nivel de detección (P3)

En Turla, MITRE marca como `Delayed` la detección que no estuvo disponible en el momento porque dependía de un procesamiento posterior. Para cada producto contamos los pasos del ataque con alguna detección analítica (técnica, táctica o general) retrasada, y los pasos con detección al nivel de técnica. En 2024 y 2025 dejamos fuera los pasos de actividad benigna que MITRE intercala para medir el ruido.

# 4. Resultados

## 4.1 Defend actúa en el momento, pero recuerda poco y mira poco la ruptura (P1)

| Medida | Valor |
|---|---|
| Reglas | 1.341 (Windows 803, macOS 304, Linux 270) |
| Matan el proceso al saltar | 99,3 % |
| Ofrecen vuelta atrás opcional | 35,2 % |
| Reglas de secuencia con ventana | 472 de 488 |
| Ventana de la secuencia | mediana 60 s; 79 % de 1 min o menos; máximo 5 min |
| Tácticas más cubiertas | evasión 47 %, ejecución 36 %, mando y control 16 % |
| Descubrimiento / credenciales / movimiento lateral | 3,0 % / 8,5 % / 2,4 % |

Casi todas las reglas de Defend actúan solas, sin esperar a nadie: es justo lo que la fase rápida necesita. Pero su memoria es de segundos o minutos. Las secuencias, que unen varios pasos del atacante, exigen que ocurran en un minuto en cuatro de cada cinco casos, y nunca admiten más de cinco. El mismo agente que la nota 2026-017 dejaba por debajo de las secuencias del SIEM esperando un minuto entre pasos, aquí rompe el 79 % esperando lo mismo. Y lo que el atacante hace para salir del primer equipo (mirar a su alrededor, sacar credenciales, saltar a otro) tiene pocas reglas, frente a la evasión y la ejecución.

## 4.2 Los EDR bloquean pronto, y sobre todo la herramienta del atacante (P2)

| Turla, 2023 | Todos (23 con protección) | CrowdStrike | SentinelOne | Elastic |
|---|---|---|---|---|
| Pruebas bloqueadas | 255 de 299 (85 %) | 13 de 13 | 13 de 13 | 11 de 13 |
| Bloqueo en el primer paso de la prueba | 76 % | 12 de 13 | 12 de 13 | 11 de 11 |
| Bloqueo al llegar la herramienta (T1105) | 49 % | 8 | 8 | 8 |
| Bloqueo al ejecutar el usuario un fichero (T1204) | 16 % | 2 | 2 | 2 |
| Bloqueo en credenciales o movimiento lateral | 9 % | 1 | 0 | 0 |
| Bloqueo en descubrimiento | 0 % | 0 | 0 | 0 |

Los productos bloquean pronto: en tres de cada cuatro pruebas, en el primer paso. Pero ese primer paso suele ser el binario del adversario, que llega al equipo o que el usuario ejecuta. Casi la mitad de todos los bloqueos (124 de 255) es al llegar la herramienta, y solo 24 son en el robo de credenciales o en el movimiento lateral. Ninguno es en descubrimiento. En la revisión a mano, 19 de los 20 bloqueos fueron sobre un fichero que trajo el atacante; el único que no lo era fue WMIC, del propio sistema, lanzando un script en otro equipo. Los tres productos que nos interesan siguen el mismo patrón: CrowdStrike y SentinelOne bloquean las 13 pruebas, casi todas al llegar o al ejecutarse el binario; Elastic se deja dos (el enlace de phishing y la pulverización de contraseñas) y bloquea las otras 11 en el primer paso.

## 4.3 Retraso y nivel de detección (P3)

En Turla, 10 de los 29 productos tuvieron alguna detección retrasada por un procesamiento posterior. En CrowdStrike, el 16,1 % de los 143 pasos del ataque tuvo alguna detección retrasada, y en el 10,5 % todas lo estaban; SentinelOne y Elastic no tuvieron ninguna. Al nivel de técnica, CrowdStrike detectó el 95,8 % de los pasos, SentinelOne el 76,9 % y Elastic el 31,5 %, frente a una mediana del 56,6 %.

En las rondas siguientes, SentinelOne (2024, 80 pasos) y CrowdStrike (2025, 90 pasos) detectaron al nivel de técnica el 100 % de los pasos, frente a medianas del 72,5 % y el 67,8 % del resto de productos. En esas rondas MITRE no marcó como retrasada ninguna de sus detecciones (en 2024 solo lo hizo con otros dos productos).

# 5. Implicaciones para el EDR, el SIEM y el NDR

- **El EDR sí cubre la fase rápida, pero contra el binario.** Los bloqueos llegan en el primer paso y en segundos, y eso no lo puede igualar ninguna búsqueda programada. Pero lo que se bloquea es sobre todo la llegada o la ejecución de una herramienta. Un agente que trabaja con PowerShell, `ssh`, la API de la nube o las propias herramientas de administración no ofrece ese primer paso.
- **La ruptura necesita reglas propias en el equipo.** Descubrimiento, credenciales y movimiento lateral son el 3 %, el 8,5 % y el 2,4 % de las reglas de Defend, y el 9 % de los bloqueos en las evaluaciones. Si la fase rápida tiene que pararla el EDR, hacen falta más reglas de prevención en esos pasos, aunque cuesten más falsos positivos, o una decisión de contener en cuanto se ven, con una autonomía acotada a esas acciones.
- **La memoria corta del EDR la tiene que suplir otra pieza.** Con secuencias de un minuto, el EDR es la pieza más rápida y la más olvidadiza. Lo que un agente hace despacio solo lo une algo con horizonte largo: el caso en el SIEM o en el orquestador, o el NDR para el tráfico. Es el mismo remedio que proponía la nota 2026-017.
- **Mirar el retraso además del porcentaje.** Una detección que depende de un procesamiento en la nube puede ser buena y llegar tarde. Las evaluaciones lo marcaron en 10 productos en 2023, en 2 en 2024 y en ninguno en 2025; conviene pedirlo y medirlo en las pruebas propias.

# 6. Limitaciones

- **Solo Defend publica reglas.** De CrowdStrike y SentinelOne solo vemos su comportamiento en las evaluaciones, no su lógica. No podemos decir cuántas de sus reglas cubren la ruptura.
- **Las evaluaciones no son un ataque con agentes.** Emulan a un adversario humano con sus propias herramientas, lo que favorece los bloqueos al llegar el binario. Un emulador que trabajara solo con herramientas del sistema podría dar otro reparto.
- **Rondas distintas.** Solo Turla junta a los tres productos. Las rondas de 2024 y 2025 tienen otro adversario y otra metodología, así que sus cifras no se comparan entre sí.
- **Configuración de la evaluación.** Cada fabricante configura su producto para la evaluación; no tiene por qué coincidir con lo que tiene instalado cada cliente.
- **Datos que pueden cambiar.** La API de MITRE no versiona los resultados. Fijamos sus huellas el 2026-12-30, y el script avisa si cambian.

# 7. Conclusiones

El EDR es la única pieza que actúa a la velocidad de la fase rápida: el 99 % de las reglas de Defend mata el proceso y, en las evaluaciones, los productos bloquean el 85 % de las pruebas, casi siempre en el primer paso. Pero ese primer paso es, en la mitad de los casos, la llegada del binario del atacante, y sus reglas miran poco lo que el atacante hace para salir del primer equipo y recuerdan, como mucho, cinco minutos. Contra un agente que usa las herramientas del sistema y no tiene prisa, el EDR hace falta pero no basta: necesita reglas de prevención en descubrimiento, credenciales y movimiento lateral, y una pieza con memoria larga que una lo que él olvida.

# Reproducibilidad

`experimento/reproducir.sh` descarga las reglas de Defend en el commit fijado y los resultados de MITRE de los productos listados en `evals_lista.txt` (unos 20 MB en `experimento/datos/`, fuera del repositorio), comprueba los resultados contra `huellas_evals.txt` y regenera `resultados_defend.json` con `defend.py`, `resultados_evals.json` con `evals.py` y la muestra de bloqueos con `muestra.py`, que compara con `muestra_bloqueos_revisada.csv`. Tarda menos de un minuto y necesita Python 3.11 o posterior, git 2.36 o posterior y curl. No se ejecuta ninguna regla, prueba ni ataque.

# Uso de IA

El código del experimento y el borrador de la nota se escribieron con ayuda de un asistente de IA (Claude). El autor revisó el método, las cifras y el texto, y es responsable del contenido.

# Referencias

- CrowdStrike (2026). *2026 CrowdStrike Global Threat Report*. Nota de prensa, 24 de febrero de 2026. https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/
- Díaz Evans, J. (2026). ¿Se queda corta la detección ante un enjambre de agentes? Fragilidad, umbrales y visibilidad de 8.320 reglas públicas de SIEM y EDR. Nota 2026-016. https://doi.org/10.5281/zenodo.25752555
- Díaz Evans, J. (2026). ¿Llega a tiempo el SIEM? La velocidad de un atacante con agentes frente a la programación de 4.314 reglas públicas. Nota 2026-017. https://doi.org/10.5281/zenodo.25759372
- Elastic (2026). *protections-artifacts*. https://github.com/elastic/protections-artifacts
- MITRE (2023–2025). *ATT&CK Evaluations: Turla (2023), Enterprise 2024, Enterprise 2025*. https://evals.mitre.org/
