---
title: "¿Miden trece métricas de resultado una operación de ciberseguridad unificada? Validez de contenido y de comportamiento de un índice compuesto para transformar un SOC"
author: "Javier Díaz Evans"
date: "2026-12-15"
lang: es
abstract: |
  Un servicio de SOC que quiere transformarse necesita medir resultados y no actividad. Esta nota evalúa un marco de 13 métricas orientadas a resultados (ODM, *outcome-driven metrics*) y el índice que las agrega (COI, *Cyber Operations Index*). El marco se diseñó para una operación que une la gestión de la exposición, la detección y respuesta, y el gobierno de agentes de IA. Hacemos dos pruebas. La primera es de validez de contenido: proyectamos los 13 ODM sobre las 22 categorías de NIST CSF 2.0. La segunda es de validez de comportamiento: simulamos SOC que se transforman, se estancan o se degradan durante 52 semanas y calculamos niveles e índice con una reimplementación de las reglas, idéntica a la implementación en uso en 20.000 casos de nivel y 50.000 de índice. Los 13 ODM cubren 14 de las 22 categorías del CSF: todas las de Identificar y Detectar, y ninguna de Recuperar. Como conjunto de métricas, el marco funciona. Las definiciones tienen versión, los periodos se congelan y el «sin medir» no se confunde con un cero. Como número único para dirigir una transformación, el índice falla de cuatro formas. Sin objetivos acordados, un SOC que pasa de una postura de 25 a 97 sobre 100 ve el índice moverse solo de 25 a 30. Dentro del nivel base caben situaciones muy distintas: una cobertura de controles del 0 % y una del 89 % puntúan igual. Además, el índice premia medir menos: enviar solo el mejor ODM de cada componente lo sube hasta 21 puntos, y la cobertura publicada sigue en el 100 %. Por último, añadir un ODM medido puede bajarlo aunque la operación no cambie. Proponemos seis correcciones, entre ellas que lo no medido cuente cero y que el progreso dentro de un nivel se lea en continuo. Con ellas, la correlación de rangos entre el índice y la postura real pasa de 0,92 a 0,99 sin necesidad de acuerdos, y la estrategia de medir menos deja de compensar.
---

# 1. Introducción y preguntas

Las métricas clásicas de un SOC (alertas procesadas, tickets cerrados, tiempo medio de respuesta) cuentan actividad. Las métricas orientadas a resultados (ODM, en la terminología de Gartner) cuentan protección conseguida. Por ejemplo, «qué fracción de los activos críticos tiene sus controles funcionando» o «cuántos días sigue abierta una vulnerabilidad crítica». Además, se pueden negociar con el negocio como un nivel de protección acordado. Una operación *unificada* añade una exigencia: la exposición (lo que se puede atacar), la detección y respuesta (lo que se ve y se contiene) y el gobierno de los agentes que deciden tienen que medirse con un mismo vocabulario y sumarse en una lectura para dirección.

Esta nota evalúa un marco concreto, con 13 ODM y un índice compuesto, diseñado para esa operación y puesto en marcha durante 2026. Responde a tres preguntas:

1. **Contenido.** ¿Cubren los 13 ODM lo que una operación unificada necesita medir?
2. **Comportamiento.** ¿Se mueve el índice cuando la operación mejora o empeora, y solo entonces?
3. **Uso.** ¿Sirve para dirigir una transformación? Es decir: ¿responde a tiempo, distingue situaciones distintas y resiste el juego?

# 2. Trabajo relacionado

Gartner propone las ODM como base de acuerdos de nivel de protección entre seguridad y negocio (Gartner, 2023-2025). NIST CSF 2.0 (NIST, 2024) organiza los resultados de ciberseguridad en 6 funciones y 22 categorías, y es la referencia habitual para comprobar cobertura. SOC-CMM (van Os, 2016) mide la madurez de un SOC en cinco dominios: negocio, personas, procesos, tecnología y servicios. El manual de indicadores compuestos de la OCDE y el JRC (2008) recoge las decisiones metodológicas de un índice (imputación de ausentes, normalización, ponderación, análisis de sensibilidad) y advierte de que cada una cambia el resultado. Las leyes de Goodhart y de Campbell describen cómo una métrica usada como objetivo deja de medir lo que medía. En métricas de seguridad, Jaquith (2007) defiende métricas consistentes, baratas de obtener, expresadas como número y con contexto. No conocemos evaluaciones publicadas del *comportamiento* de un índice de ODM frente a trayectorias conocidas de un SOC. Esa prueba es la que añade esta nota.

# 3. El marco evaluado

## 3.1 Los 13 ODM

Cada ODM tiene una métrica principal, un dueño del dato (el producto que la calcula) y una escala de cinco niveles.

| ODM | Nombre | Métrica principal | Umbral de L3 | Dominio |
| --- | --- | --- | --- | --- |
| 1 | Latencia de descubrimiento | mediana de horas hasta inventariar un activo crítico | ≤ 168 h | exposición |
| 2 | Ventana de exposición | días que sigue abierta una vulnerabilidad en Tier-0 | ≤ 14 d | exposición |
| 3 | Cobertura efectiva Tier-0 | activos críticos con EDR, MFA, registros y segmentación verificados | ≥ 0,90 | exposición |
| 4 | Riesgo sin dueño | fracción de exposiciones sin responsable | ≤ 0,10 | exposición |
| 5 | Resolución sin humano | casos elegibles resueltos sin intervención (con reversión ≤ 5 %) | ≥ 0,40 | SOC |
| 6 | Fuga crítica | críticos cerrados como benignos que no lo eran | ≤ 0,05 (fijo) | SOC |
| 7 | Trazabilidad agéntica | decisiones de agentes trazables y reproducibles | ≥ 0,95 | gobierno |
| 8 | Efectividad de controles | controles con efectividad verificada por prueba | ≥ 0,80 | exposición |
| 9 | Visibilidad de detección | técnicas ATT&CK relevantes con detección disparada o validada por emulación | ≥ 0,70 | SOC |
| 10 | Tiempo de adaptación | días del aviso de amenaza a la detección firmada | ≤ 7 d | SOC |
| 11 | Tiempo de respuesta | MTTR en críticos (con MTTD ≤ 15 min) | ≤ 4 h | SOC |
| 12 | Exposición de identidades | identidades privilegiadas con MFA, dueño y sin ruta a Tier-0 | ≥ 0,90 | exposición |
| 13 | Agentes gobernados | agentes de IA y NHI con dueño y línea base activa | ≥ 0,80 | gobierno |

L4 y L5 exigen umbrales más estrictos y condiciones adicionales, como frescura de la evidencia, prueba de *red team* o propuesta autónoma de corrección. La tabla completa está en `experimento/coi_referencia.py`.

## 3.2 Las reglas del nivel

1. **Sin medir es L1**, no cero: un valor ausente o sin muestras no puntúa y queda como ausente.
2. **L3 exige un objetivo acordado** con el cliente, salvo en el ODM 6, cuyo límite del 5 % no se negocia. Sin acuerdo, una cifra que cumple el umbral se queda en L2.
3. **Lo que no llega no sube**: si falta una métrica de un peldaño, el nivel se queda en el anterior.
4. Los ODM 8-13 entraron con **umbrales provisionales**: no pasan de L2 hasta que se fijan, tras dos periodos con datos.

Cada periodo (semana o mes) se congela con la versión de su definición, de modo que la serie no cambia hacia atrás.

## 3.3 El índice

El COI asigna puntos por nivel (L2 = 25, L3 = 50, L4 = 75, L5 = 100) y agrupa los ODM en cinco componentes con pesos fijos:

- riesgo, 35 % (ODM 2 y 12);
- detección, 20 % (6, 9 y 10);
- cobertura, 20 % (3, 7, 8 y 13);
- calidad de activos, 15 % (1 y 4);
- mejora, 10 % (5 y 11).

Cada componente es la media de sus ODM presentes, y el total renormaliza los pesos sobre los componentes que tienen algún ODM. Junto al total se publica la cobertura, es decir, la suma de los pesos nominales presentes.

# 4. Método

**Validez de contenido.** Asignamos a cada ODM las categorías de NIST CSF 2.0 cuyo resultado mide de forma directa (`experimento/mapa_csf.csv`, con una justificación por fila). Contamos las categorías cubiertas por función. La asignación es del autor (un solo evaluador).

**Validez de comportamiento.** Cada ODM tiene, cada semana, una calidad latente *q* entre 0 y 1. De *q* salen su métrica principal y las auxiliares de cada peldaño:

- en las fracciones, la métrica es *q* directamente;
- en los tiempos, se interpola en escala logarítmica entre un peor y un mejor caso.

La *postura real* es la media de *q* con los mismos componentes y pesos del índice, en escala de 0 a 100. Simulamos 52 semanas con tres trayectorias:

1. *transforma*: cada capacidad mejora de 0,25 a 0,97 siguiendo una curva logística, con arranques escalonados;
2. *estancado*: *q* = 0,40;
3. *degrada*: *q* baja de 0,85 a 0,24.

Las combinamos con tres configuraciones:

- **sin acuerdo**: ningún objetivo acordado y los umbrales de los ODM 8-13 provisionales;
- **acuerdo**: objetivos acordados en la semana 8 y umbrales fijados en la semana 10;
- **acuerdo con llegada escalonada**: igual que la anterior, pero los ODM 8-13 empiezan a medirse entre las semanas 10 y 20.

Sobre ese diseño aplicamos cinco pruebas:

- correlación de rangos (Spearman) entre índice y postura;
- bandas de equivalencia: qué intervalo de *q* da el mismo nivel;
- juego: el operador envía solo el mejor ODM de cada componente;
- efecto de añadir un ODM medido;
- ruido de muestreo con la postura constante en *q* = 0,9 (cerca de los umbrales), con proporciones medidas sobre n = 10, 30 o 200 muestras y error log-normal (σ = 0,3) en los tiempos, en 200 semillas.

**Equivalencia con la implementación en uso.** Las reglas se reimplementaron en un módulo autónomo. En 20.000 casos aleatorios de nivel y 50.000 de índice, la reimplementación da exactamente lo mismo que el código en producción, y los resultados de la simulación son idénticos con una y otra.

**Variantes propuestas.** Evaluamos dos variantes:

- *ausente cero*: un ODM no enviado o en L1 cuenta 0 puntos dentro de su componente y no se renormaliza;
- *continuo*: además de lo anterior, dentro de L2 los puntos avanzan de 0 a 50 según lo cerca que esté la métrica principal del umbral de L3; de L3 en adelante valen los del nivel.

# 5. Resultados

## 5.1 Contenido: qué mide y qué no

| Función CSF 2.0 | Categorías cubiertas | ODM |
| --- | --- | --- |
| Gobernar | 3 de 6 (RM, RR, OV) | 4, 7, 13 |
| Identificar | 3 de 3 (AM, RA, IM) | 1, 2, 4, 8, 10 |
| Proteger | 3 de 5 (AA, PS, IR) | 2, 3, 8, 12, 13 |
| Detectar | 2 de 2 (CM, AE) | 3, 6, 8, 9, 10, 11 |
| Responder | 3 de 4 (MA, AN, MI) | 5, 6, 7, 11 |
| Recuperar | 0 de 2 | — |
| **Total** | **14 de 22** | |

El marco es fuerte donde una operación unificada se diferencia: Identificar y Detectar están completas, y dos ODM (7 y 13) miden algo que los marcos anteriores no recogen, el gobierno de los agentes de IA que deciden. Faltan siete categorías:

- contexto organizativo, política y cadena de suministro (GV.OC, GV.PO, GV.SC);
- concienciación y seguridad de los datos (PR.AT, PR.DS);
- comunicación del incidente (RS.CO);
- recuperación (RC.RP, RC.CO).

Hay dos ausencias que importan para *transformar un servicio*:

1. **El puente entre exposición y SOC no tiene ODM propio.** Solo aparece como condición de L4 del ODM 2: como mucho, el 5 % de los incidentes puede entrar por una exposición conocida y abierta. Es la medida que mejor prueba que la operación está unificada, y queda escondida en un peldaño alto de otra métrica.
2. **No hay métricas del propio servicio**: coste por caso, esfuerzo de los analistas o carga de alertas. Una transformación de un SOC se justifica también por eficiencia, y el ODM 5 (resolución sin humano) es solo un sustituto parcial.

## 5.2 Comportamiento: ¿se mueve cuando debe?

| Configuración | Trayectoria | Postura (ini → fin) | COI (ini → fin) | Spearman |
| --- | --- | --- | --- | --- |
| sin acuerdo | transforma | 25 → 97 | 25 → 30 | 0,92 |
| sin acuerdo | estancado | 40 → 40 | 25 → 25 | — |
| sin acuerdo | degrada | 85 → 24 | 26,7 → 25 | 0,66 |
| acuerdo (s8) | transforma | 25 → 97 | 25 → 82,3 | 1,00 |
| acuerdo (s8) | estancado | 40 → 40 | 25 → 31,3 | — |
| acuerdo (s8) | degrada | 85 → 24 | 26,7 → 25 | 0,19 (0,98 desde s10) |

**Sin acuerdo, el índice no ve la transformación.** El orden se conserva (Spearman 0,92), pero la escala desaparece: un año de mejora, de 25 a 97 de postura, sube el COI 5 puntos, y esos 5 puntos los aporta el único ODM con objetivo fijo, el 6. La regla «L3 exige acuerdo» es buena para un compromiso contractual, pero convierte el índice en un registro de acuerdos firmados, no de protección conseguida.

**El índice tiene un suelo en 25.** Un SOC que se degrada de 85 a 24 y uno estancado en 40 terminan en 25: un ODM medido nunca baja de L2.

**El acuerdo mueve el índice por sí solo.** En la trayectoria que se degrada, la firma de objetivos en la semana 8 sube el COI hasta 40,6 mientras la postura baja. Por eso la correlación de toda la serie es de 0,19. Desde la semana 10 vuelve a ser de 0,98.

## 5.3 Bandas muertas

Con los objetivos acordados y los umbrales fijados, el intervalo de la métrica principal que queda en L2 es muy amplio en las métricas que son fracciones:

| ODM | Valores que dan L2 |
| --- | --- |
| 3 Cobertura Tier-0 | 0,00 a 0,89 |
| 12 Identidades | 0,00 a 0,89 |
| 8 Controles · 13 Agentes | 0,00 a 0,79 |
| 9 Visibilidad | 0,00 a 0,69 |
| 5 Resolución sin humano | 0,00 a 0,49 |

En el ODM 5 el umbral de L3 es 0,40, pero la banda llega a 0,49 porque L3 exige además una reversión ≤ 5 %, que en la simulación solo se cumple desde *q* = 0,5.

Una organización con el 0 % de sus activos críticos protegidos y otra con el 89 % aportan los mismos 25 puntos. Sin acuerdo, todo el intervalo de 0 a 1 es L2 en los 12 ODM que lo necesitan.

## 5.4 El índice premia medir menos

Como el componente es la media de los ODM *presentes*, no enviar un ODM flojo sube la media. Comparamos un operador que envía todos los ODM con otro que, en cada componente, envía solo el mejor:

| Configuración | Trayectoria | Ganancia media | Ganancia máxima |
| --- | --- | --- | --- |
| acuerdo | transforma | +10,0 | +21,0 |
| acuerdo | estancado | +5,3 | +6,3 |
| acuerdo | degrada | +7,7 | +13,1 |

La cobertura publicada sigue en el 100 %, porque se calcula por componente y en cada componente queda al menos un ODM. La salvaguarda de publicar la cobertura no detecta esta omisión. Con la variante *ausente cero*, la misma estrategia pierde entre 14,6 y 23,2 puntos de media; con *continuo*, entre 15,0 y 23,3.

## 5.5 Medir más puede bajar el índice

Con la postura constante en 40 (trayectoria estancada, llegada escalonada), el ODM 12 empieza a medirse en la semana 18 y el COI baja de 35,6 a 31,3. Nada cambió en la operación: solo se midió una cosa más. Un equipo que amplía su medición ve empeorar su índice, lo que es un incentivo directo a no ampliarla.

## 5.6 Ruido cerca de los umbrales

Con la postura constante en *q* = 0,9 durante 39 semanas, los niveles oscilan alrededor de los umbrales de L3 y L4:

| Muestras por proporción | Cambios semana a semana (de 38) | Desviación del COI | Rango del COI |
| --- | --- | --- | --- |
| 10 | 37 | 3,7 | 14,2 |
| 30 | 35 | 2,7 | 11,7 |
| 200 | 32 | 2,3 | 6,9 |

El índice cambia casi todas las semanas sin que cambie nada. Más muestras reducen la amplitud, pero no la frecuencia, que depende también del ruido de las métricas de tiempo. Sin histéresis ni intervalo de confianza, una variación de 10 puntos no se puede distinguir del ruido. En una organización pequeña, con una decena de activos críticos, es lo habitual.

## 5.7 Variantes

| Configuración | Variante | Transforma (ini → fin, ρ) | Estancado (fin) | Degrada (ini → fin, ρ) |
| --- | --- | --- | --- | --- |
| sin acuerdo | referencia | 25 → 30 (0,92) | 25 | 26,7 → 25 (0,66) |
| sin acuerdo | continuo | 25,4 → 53,3 (0,99) | 34,8 | 49,3 → 24,4 (1,00) |
| acuerdo, escalonada | referencia | 25 → 82,3 (0,99) | 31,3 | 25 → 25 (0,43) |
| acuerdo, escalonada | ausente cero | 9,4 → 82,3 (1,00) | 31,3 | 9,4 → 25 (−0,31) |
| acuerdo, escalonada | continuo | 12,4 → 82,3 (1,00) | 34,8 | 18,6 → 24,4 (−0,09) |

La variante *continuo* recupera la escala sin necesidad de acuerdos: separa los tres SOC (53, 35 y 24) y sigue la postura con ρ = 0,99-1,00. Con llegada escalonada, cualquier variante que cuente lo ausente como cero sube mientras se van añadiendo ODM, aunque la postura baje (ρ negativo en *degrada*). La tendencia solo se puede leer sobre un panel fijo de ODM.

# 6. Lecciones de la puesta en marcha

Las lecciones de llevar el marco a producción son cualitativas y no incluyen cifras de ninguna organización:

- **El trabajo no estuvo en las fórmulas, sino en la evidencia.** La mayoría de los ODM nacieron «sin medir» porque la prueba que piden no existía en las herramientas: la fecha de nacimiento de un activo, el último evento de registro por equipo, el MFA por activo o el vínculo entre una alerta y la regla que la disparó. Cada ODM nuevo arrastró uno o varios productores de datos nuevos.
- **Definir qué es Tier-0 fue la decisión más difícil, y la que más cambió las cifras.** Un inventario heredado de otra herramienta llenaba el nivel crítico de activos que no eran de la organización medida. Hubo que validar el alcance a mano.
- **Congelar con versión hace auditable la serie.** Que un periodo no cambie después de cerrado, y que cada fila diga con qué definición se calculó, evitó discusiones sobre si un número del mes pasado era el mismo.
- **Productores distintos congelan a ritmos distintos.** Si un producto congela con una semana de retraso respecto a otro, el índice de un periodo mezcla componentes de dos momentos.
- **Que un dato no se pueda medir es también un resultado.** Declarar «no medible», con el motivo, sirvió para pedir las lecturas que faltaban, en lugar de rellenar el hueco con una integración improvisada.

# 7. Discusión: ¿sirve para transformar un SOC?

**Como conjunto de 13 métricas, sí.** Cubren las partes de la operación que la diferencian. Cada una tiene un dueño del dato, una definición con versión y una forma honesta de decir «no medido». La serie de cada ODM sirve para dirigir la mejora de esa capacidad.

**Como número único, todavía no.** Los resultados muestran cuatro defectos de diseño, todos corregibles sin cambiar los ODM:

1. **Lo ausente no puede pesar menos que lo malo** (§5.4, §5.5). Propuesta R1: un ODM que aplica y no se envía, o que está en L1, cuenta cero puntos, y la cobertura se publica por ODM, no por componente.
2. **Progreso y compromiso son dos lecturas** (§5.2, §5.3). Propuesta R2: un índice de progreso continuo dentro de cada nivel, que no necesita acuerdo, y un índice de compromiso por niveles, que sí lo necesita y es el que va al contrato.
3. **La tendencia necesita un panel fijo** (§5.7). Propuesta R3: la variación entre periodos se calcula sobre los ODM medidos en los dos, y la llegada de un ODM nuevo se anota como cambio de base.
4. **Un nivel necesita un margen** (§5.6). Propuesta R4: histéresis (bajar de nivel exige quedar por debajo del umbral menos un margen, o dos periodos seguidos) y un mínimo de muestras por peldaño, como ya hace el ODM 7 con la reproducibilidad.

Además, para que el marco sirva para transformar un servicio y no solo para medir protección:

- **R5**: un ODM propio para el puente exposición→incidente, en lugar de una condición de L4;
- **R6**: métricas de recuperación y de eficiencia del servicio (coste por caso resuelto, esfuerzo de analista) junto al índice, sin entrar en él.

# 8. Limitaciones

- La simulación es estilizada: la relación entre *q* y las métricas de tiempo, las trayectorias y el ruido son supuestos del autor. Los resultados estructurales (bandas, juego, suelo, efecto de añadir un ODM) se derivan de las reglas y no dependen de esos supuestos. Las cifras exactas sí dependen de ellos.
- La asignación a NIST CSF 2.0 la hizo un solo evaluador. Una segunda persona podría asignar más categorías a los ODM 3 u 8, por ejemplo.
- No publicamos datos de producción: las lecciones de la §6 son cualitativas.
- La postura «real» de la simulación usa los pesos del propio índice. Una postura con otros pesos cambiaría la escala, no el orden.

# 9. Conclusiones

Trece ODM bien definidos miden lo que distingue a una operación unificada, salvo la recuperación y la comunicación. Su índice agregado, tal como está, no sirve todavía para dirigir una transformación: sin acuerdos no se mueve, no distingue el 0 % del 89 %, premia medir menos y oscila con el ruido. Las seis correcciones propuestas son pequeñas y se pueden comprobar con la misma simulación: con ellas, el índice sigue la postura con una correlación de rangos de 0,99 y la omisión deja de compensar. La lección general para cualquier índice de seguridad compuesto es que la regla para lo ausente es una decisión de diseño tan importante como los pesos, y que hay que probar el índice contra trayectorias conocidas antes de enseñarlo a dirección.

# Reproducibilidad

`experimento/reproducir.sh` ejecuta `evaluar.py`, que usa `simular.py` y `coi_referencia.py` (solo biblioteca estándar de Python 3, semilla 20261215, unos 10 segundos). `resultados.json` contiene todas las cifras de la nota y `mapa_csf.csv` la asignación a NIST CSF 2.0.

# Referencias

- Gartner. *Outcome-Driven Metrics for Cybersecurity* (serie de notas y Cybersecurity Business Value Benchmark), 2023-2025. https://www.gartner.com/en/articles/cybersecurity-metrics
- NIST. *The NIST Cybersecurity Framework (CSF) 2.0*. NIST CSWP 29, 2024. https://doi.org/10.6028/NIST.CSWP.29
- OECD, JRC. *Handbook on Constructing Composite Indicators: Methodology and User Guide*. OECD Publishing, 2008.
- van Os, R. *SOC-CMM: Designing and Evaluating a Tool for Measurement of Capability Maturity in Security Operations Centers*. Tesis de máster, Luleå University of Technology, 2016.
- Jaquith, A. *Security Metrics: Replacing Fear, Uncertainty, and Doubt*. Addison-Wesley, 2007.
- Goodhart, C. *Problems of Monetary Management: The U.K. Experience*, 1975; Strathern, M. «Improving ratings: audit in the British University system», *European Review* 5(3), 1997.
- Campbell, D. T. «Assessing the impact of planned social change», *Evaluation and Program Planning* 2(1), 1979.
