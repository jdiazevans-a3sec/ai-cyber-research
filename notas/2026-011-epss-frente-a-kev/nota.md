---
title: "EPSS frente a KEV: ¿avisa la probabilidad de explotación antes de que una vulnerabilidad entre en el catálogo de explotadas?"
author: "Javier Díaz Evans"
date: "2026-12-22"
lang: es
abstract: |
  Muchos programas de gestión de exposición priorizan las vulnerabilidades con dos señales públicas: la probabilidad de explotación de EPSS y el catálogo KEV de CISA de vulnerabilidades explotadas. Se suele suponer que EPSS se adelanta a KEV: una CVE con EPSS alto hoy será la entrada de KEV de mañana. Esta nota lo mide con datos públicos fechados. Reconstruimos la puntuación que EPSS daba a cada una de las 973 CVE que entraron en KEV entre marzo de 2023 y diciembre de 2026, el día antes de su entrada, y seguimos 198 fotos semanales del modelo. El día antes de entrar en KEV, el 28 % de esas CVE no tenía puntuación EPSS, y solo el 18 % del total superaba 0,1. Entre las CVE con menos de medio año de vida, EPSS ≥ 0,1 señaló de antemano al 14–19 %; entre las veteranas, al 32–58 %, según la versión del modelo. Cuando avisa, lo hace con margen: mediana de 69 días para las CVE recientes. Como criterio de priorización semanal, un umbral de 0,1 marca entre 12.000 y 21.000 CVE fuera de KEV. Recoge el 27–46 % de las que entrarán en los 90 días siguientes, con una precisión de entre 1 de cada 1.600 y 1 de cada 2.100, entre 5 y 7 veces la tasa base. Además, KEV es una de las entradas del modelo EPSS: medir con la puntuación de hoy en lugar de la de la víspera casi triplica en apariencia el acierto (del 29 % al 79 % con umbral 0,1). Proponemos usar EPSS para ordenar el inventario veterano, no para anticipar las altas de KEV de vulnerabilidades nuevas, y evaluarlo siempre con la puntuación que había antes del hecho.
---

# 1. Introducción y preguntas

Dos señales públicas dominan hoy la priorización de vulnerabilidades. EPSS (*Exploit Prediction Scoring System*), mantenido por FIRST, da cada día a cada CVE publicada una probabilidad de que se observe actividad de explotación en los 30 días siguientes. El catálogo KEV (*Known Exploited Vulnerabilities*) de CISA lista las CVE con explotación confirmada, y para muchas organizaciones es una orden de parchear con plazo. Las guías de priorización los combinan: KEV primero y, después, EPSS por encima de un umbral. Detrás está una suposición que rara vez se mide: que EPSS ve venir lo que KEV confirmará después.

Las preguntas son cuatro:

1. **Señal previa.** El día antes de entrar en KEV, ¿qué puntuación EPSS tenía la CVE? ¿Cuántas habrían pasado un umbral de priorización habitual?
2. **Antelación.** Entre las que sí superaban el umbral, ¿desde cuándo lo superaban?
3. **Coste.** Si un equipo prioriza cada semana todo lo que supera el umbral, ¿cuántas CVE marca, qué parte de las futuras entradas de KEV recoge y con qué precisión?
4. **Las que no ve.** ¿Qué tienen en común las entradas de KEV que EPSS puntuaba por debajo de 0,01?

# 2. Trabajo relacionado

Jacobs et al. (2021) presentaron EPSS y su tercera versión (Jacobs et al., 2023) describe sus entradas: código de explotación publicado, menciones en listas públicas (entre ellas KEV), redes sociales, herramientas ofensivas, métricas CVSS y la edad de la vulnerabilidad. La variable objetivo no es KEV, sino la actividad de explotación que observan varios sensores comerciales en los 30 días siguientes. Las guías de priorización basada en riesgo (por ejemplo, el proyecto *Risk Based Prioritization*) comparan la distribución de EPSS de las CVE de KEV y concluyen que EPSS ordena KEV mejor que CVSS. Lo hacen con la puntuación actual, que ya incorpora la entrada en KEV. El marco SSVC de CISA y la guía de la NIST sobre métricas de explotación probable (NIST CSWP 41) proponen combinar las señales, pero no miden cuánto se adelanta una a la otra. No conocemos trabajos que reconstruyan la puntuación EPSS anterior a cada alta de KEV para medir antelación, coste y precisión del umbral.

# 3. Datos y método

- **KEV.** Catálogo 2026.12.18 (1.861 CVE), espejo oficial `cisagov/kev-data` en el commit b1ef003. Usamos la fecha `dateAdded` de cada entrada. Estudiamos las 973 altas entre el 8 de marzo de 2023 y el 18 de diciembre de 2026.
- **EPSS.** Ficheros diarios públicos de puntuaciones (CVE, probabilidad y percentil). Tomamos una foto cada martes desde el 7 de marzo de 2023 hasta el 15 de diciembre de 2026 (198 fotos) y, además, la del día anterior a cada fecha de alta en KEV (440 días). Las fotos cubren tres versiones del modelo: v2023.03.01 (106 fotos), v2025.03.14 (65) y v2026.06.15 (27). Las puntuaciones de versiones distintas no son comparables, así que separamos los resultados por versión.
- **Sin fuga.** Como KEV es una entrada del modelo, una CVE sube de puntuación en cuanto entra en el catálogo. Toda medida usa solo puntuaciones de fechas **anteriores** a `dateAdded`. En §4.5 se mide lo que pasa si no se hace así.
- **Umbrales.** Probabilidad de 0,01, 0,05, 0,1 y 0,5, y percentiles 90, 95 y 99.
- **Edad.** Llamamos **reciente** a una CVE que vimos aparecer en EPSS dentro de la ventana y que llevaba 26 semanas o menos puntuada al entrar en KEV. Las demás son **veteranas**.
- **Coste semanal.** En cada foto con 90 días de futuro observable (171 fotos), contamos las CVE que aún no están en KEV y superan el umbral (*marcadas*), y cuántas de las CVE que entran en KEV en los 90 días siguientes estaban marcadas. La *cobertura* se calcula sobre las entradas que ya tenían puntuación en la foto. La *tasa base* es la proporción de CVE puntuadas que entran en KEV en esos 90 días.

Los intervalos son de Wilson al 95 %. Todo se calcula con la biblioteca estándar de Python.

# 4. Resultados

## 4.1 La víspera de entrar en KEV

De las 973 altas, **270 (28 %) no tenían puntuación EPSS el día anterior**: son CVE publicadas, o recogidas por EPSS, prácticamente a la vez que se confirmaba su explotación. Para las 703 restantes, la puntuación de la víspera fue:

| Umbral | Sobre las 703 puntuadas | Sobre las 973 altas |
| --- | --- | --- |
| EPSS ≥ 0,01 | 40 % | 29 % |
| EPSS ≥ 0,05 | 28 % | 20 % |
| EPSS ≥ 0,1 | 25 % | 18 % |
| EPSS ≥ 0,5 | 16 % | 12 % |
| Percentil ≥ 99 | 11 % | 8 % |

La mediana de EPSS la víspera de entrar en KEV fue de 0,0047. **Cuatro de cada cinco entradas de KEV no estaban por encima de 0,1 el día antes.**

## 4.2 Recientes y veteranas

La edad de la CVE es lo que más separa los resultados. Con la última foto semanal anterior a la entrada:

| Modelo | Edad | n | EPSS ≥ 0,1 (IC 95 %) | Percentil ≥ 99 (IC 95 %) |
| --- | --- | --- | --- | --- |
| v2023.03.01 | reciente | 125 | 14 % (9–21) | 3 % (1–8) |
| v2023.03.01 | veterana | 130 | 36 % (28–45) | 19 % (13–27) |
| v2025.03.14 | reciente | 108 | 19 % (13–28) | 4 % (1–9) |
| v2025.03.14 | veterana | 99 | 58 % (48–67) | 30 % (22–40) |
| v2026.06.15 | reciente | 93 | 14 % (8–23) | 2 % (1–8) |
| v2026.06.15 | veterana | 41 | 32 % (20–47) | 17 % (9–31) |

Las CVE recientes, que son la mayoría de las altas de 2025 y 2026, casi nunca llegan a KEV con EPSS alto. Con las veteranas, EPSS acierta bastante más: hasta el 58 % con el modelo de 2025. El modelo de junio de 2026 señala menos veteranas de antemano que el de 2025, con intervalos que apenas se tocan. Con solo 41 casos no separamos si es efecto del modelo o del grupo de CVE.

## 4.3 Antelación cuando avisa

Para las CVE que sí superaban el umbral antes de entrar en KEV, medimos los días entre la primera foto semanal que lo superó y la fecha de alta:

| Umbral | Grupo | Señaladas | p25 | Mediana | p75 | Menos de 8 días |
| --- | --- | --- | --- | --- | --- | --- |
| 0,1 | recientes de nacimiento observado | 98 de 424 | 20 | 69 | 198 | 14 % |
| 0,1 | todas | 185 de 596 | 44 | 202 | 561 | 9 % |
| 0,5 | recientes de nacimiento observado | 51 de 424 | 20 | 58 | 244 | 10 % |

Cuando EPSS avisa, lo hace con semanas o meses de margen, no con días. El problema no es la antelación, sino a cuántas avisa.

## 4.4 Coste de usarlo como criterio semanal

Media por foto semanal, con la ventana de 90 días:

| Modelo | Criterio | CVE marcadas fuera de KEV | Cobertura de las altas puntuadas | Precisión | Veces la tasa base |
| --- | --- | --- | --- | --- | --- |
| v2023.03.01 | EPSS ≥ 0,1 | 12.140 | 27 % | 0,048 % | 5,2 |
| v2023.03.01 | percentil ≥ 99 | 1.967 | 13 % | 0,14 % | 15,3 |
| v2025.03.14 | EPSS ≥ 0,1 | 20.606 | 46 % | 0,064 % | 6,7 |
| v2025.03.14 | EPSS ≥ 0,5 | 6.007 | 30 % | 0,15 % | 15,2 |
| v2025.03.14 | percentil ≥ 99 | 2.325 | 21 % | 0,26 % | 26,9 |
| v2026.06.15 | EPSS ≥ 0,1 | 15.981 | 30 % | 0,061 % | 6,6 |
| v2026.06.15 | percentil ≥ 99 | 2.749 | 10 % | 0,11 % | 12,3 |

Cada semana entran en KEV a 90 días vista entre 50 y 105 CVE, de media según el periodo. De ellas, solo entre 22 y 33 tenían ya puntuación EPSS en la foto. **Más de la mitad de las futuras altas de KEV aún no existían para EPSS el día en que se habría tomado la decisión.** Entre las que existían, un umbral de 0,1 recoge entre un cuarto y casi la mitad, a cambio de decenas de miles de CVE marcadas. Si lo que se quiere predecir es la entrada en KEV, esto da una precisión de entre 1 de cada 1.600 y 1 de cada 2.100. EPSS concentra la señal entre 5 y 27 veces por encima del azar, pero la tasa base es tan baja (una de cada 10.000 CVE puntuadas entra en KEV en un trimestre) que eso sigue siendo poco en términos absolutos.

## 4.5 La puntuación de hoy engaña

KEV es una entrada de EPSS. Si se evalúa EPSS con la puntuación actual de las CVE de KEV, como hacen muchas comparativas, el resultado cambia por completo (575 altas con foto antes y después):

| Umbral | Última foto antes de entrar | Primera foto después | Foto del 15-12-2026 |
| --- | --- | --- | --- |
| EPSS ≥ 0,01 | 42 % | 74 % | 96 % |
| EPSS ≥ 0,1 | 29 % | 51 % | 79 % |
| EPSS ≥ 0,5 | 18 % | 31 % | 57 % |

En una semana, la proporción por encima de 0,1 casi se duplica. Con la puntuación de hoy, casi se triplica. Una evaluación de «EPSS frente a KEV» que no fije la fecha de la puntuación mide en buena parte a KEV contra sí mismo.

## 4.6 Las que EPSS no veía

De las entradas puntuadas, 340 estaban por debajo de 0,01 en la última foto previa y 168 por encima de 0,1. Las de puntuación baja llevaban una mediana de 6 semanas en EPSS al entrar en KEV, frente a 45 semanas las de puntuación alta. El uso conocido en campañas de ransomware no las distingue (16 % y 14 %). Entre los fabricantes más frecuentes de las de puntuación baja están Microsoft, Linux, Apple, Cisco, Samsung y Google. Son, sobre todo, vulnerabilidades de día cero en sistemas operativos, navegadores y móviles, explotadas antes de que haya código público, que es lo que EPSS observa.

# 5. Implicaciones para priorizar

1. **EPSS no sustituye a la vigilancia de KEV ni de los avisos de los fabricantes para lo nuevo.** El 28 % de las altas no tiene puntuación la víspera y, de las recientes que sí la tienen, más del 80 % está por debajo de 0,1. Para una CVE de menos de seis meses, la señal útil es el aviso del fabricante, la inteligencia de amenazas y la propia KEV, que hay que vigilar a diario.
2. **EPSS sí ordena bien el inventario veterano.** Para las CVE con más de medio año, EPSS ≥ 0,1 señaló de antemano entre un tercio y más de la mitad de las que acabaron en KEV, con meses de margen. Es la herramienta adecuada para ordenar la deuda de vulnerabilidades antiguas.
3. **El umbral es una decisión de capacidad, no de verdad.** Con 0,1 se marcan entre 12.000 y 21.000 CVE por semana. Un equipo debe elegir el umbral o el percentil por lo que puede atender, cruzado con su inventario, y no esperar que «EPSS alto» signifique «entrará en KEV».
4. **Hay que recalibrar en cada cambio de modelo.** Con el mismo umbral, las tres versiones marcan cantidades distintas y recogen proporciones distintas. Un umbral fijado con el modelo de 2025 no vale sin más con el de 2026.
5. **Hay que evaluar con la puntuación de antes del hecho.** Toda medición interna del valor de EPSS (por ejemplo, «cuántas de nuestras KEV tenían EPSS alto») debe usar la puntuación anterior a la fecha del evento. Con la de hoy, se sobreestima casi tres veces.

# 6. Limitaciones

- **KEV no es la explotación.** KEV es una selección de CISA, con criterios propios (explotación confirmada y una acción de remedio clara), y su ritmo de altas depende del equipo que la mantiene. EPSS predice actividad de explotación observada por sensores, que es un conjunto mucho más amplio. Una precisión baja frente a KEV no implica que EPSS se equivoque: las CVE marcadas que no entran en KEV pueden estar explotándose igualmente.
- **Granularidad semanal.** La antelación y el coste se miden con fotos semanales. La víspera (§4.1) usa la foto diaria. La antelación puede estar subestimada hasta en 6 días.
- **Sin CVSS ni inventario.** No comparamos con CVSS ni cruzamos con el software de ninguna organización. La cobertura real de un equipo depende de qué CVE están en su parque.
- **Versión de junio de 2026.** Solo hay 14 fotos con 90 días de futuro y 41 veteranas, así que sus cifras son las menos firmes.
- **Ventana.** No observamos el nacimiento de las CVE anteriores a marzo de 2023. Las que entraron en KEV en los primeros meses pueden aparecer como «recientes» por truncamiento. El efecto es pequeño, porque la condición de reciente exige que la hayamos visto aparecer.

# 7. Conclusiones

EPSS rara vez se adelanta a KEV para las vulnerabilidades nuevas, que hoy son la mayoría de las altas. Muchas ni siquiera tienen puntuación el día antes, y las que la tienen casi nunca superan 0,1. Para las veteranas, EPSS sí avisa, y con meses de margen. Como criterio semanal, un umbral de 0,1 recoge entre un cuarto y la mitad de las futuras altas que ya existen, a cambio de decenas de miles de CVE marcadas. EPSS y KEV no son la misma señal en dos momentos, sino dos señales distintas. La priorización debe usarlas así: KEV y los avisos de los fabricantes para lo nuevo, y EPSS para ordenar lo veterano, recalibrado en cada versión y evaluado siempre con la puntuación que había antes del hecho.

# Reproducibilidad

`experimento/reproducir.sh` descarga el catálogo KEV fijado y las fotos de EPSS (unos 1,1 GB, en `experimento/datos/`, fuera del repositorio) con `descargar.sh`. Después regenera `resultados.json` y `resultados-altas.json` con `epss_kev.py`, que usa solo la biblioteca estándar de Python 3.12 o posterior. Tarda unos 3 minutos tras la descarga. Los ficheros de EPSS no se redistribuyen: se descargan de su fuente pública por fecha.

# Uso de IA

El código del experimento y el borrador de la nota se escribieron con ayuda de un asistente de IA (Claude). El autor revisó el método, las cifras y el texto, y es responsable del contenido.

# Referencias

- CISA (2026). *Known Exploited Vulnerabilities Catalog*, versión 2026.12.18. https://github.com/cisagov/kev-data
- CISA (2022). *Stakeholder-Specific Vulnerability Categorization (SSVC) Guide*.
- FIRST (2026). *Exploit Prediction Scoring System (EPSS)*, datos diarios. https://www.first.org/epss/
- Jacobs, J., Romanosky, S., Edwards, B., Adjerid, I. y Roytman, M. (2021). Exploit Prediction Scoring System (EPSS). *Digital Threats: Research and Practice*, 2(3).
- Jacobs, J., Romanosky, S., Suciu, O., Edwards, B. y Sarabi, A. (2023). Enhancing vulnerability prioritization: data-driven exploit predictions with community-driven insights. *IEEE EuroS&P Workshops*. arXiv:2302.14172.
- Mell, P. y Spring, J. (2025). *Likely Exploited Vulnerabilities: A Proposed Metric for Vulnerability Exploitation Probability*. NIST CSWP 41.
- Risk Based Prioritization (2024). *EPSS and CISA KEV*. https://riskbasedprioritization.github.io/epss/EPSS_and_CISA_KEV
- Wilson, E. B. (1927). Probable inference, the law of succession, and statistical inference. *Journal of the American Statistical Association*, 22(158), 209–212.
