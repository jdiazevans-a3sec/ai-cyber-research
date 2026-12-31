---
title: "¿Cuánto dura una regla? El ciclo de vida de 11.560 reglas públicas de detección en Sigma, Splunk ESCU y Elastic"
author: "Javier Díaz Evans"
date: "2026-12-31"
lang: es
abstract: |
  Un equipo de detección escribe reglas, pero la parte de su trabajo que más dura es mantenerlas: afinarlas, arreglarlas y retirarlas. Esta nota mide ese mantenimiento en el historial público de los tres repositorios de reglas más usados, sin leer ninguna regla interna. Seguimos en git las 11.560 reglas que han nacido en Sigma, Splunk ESCU y Elastic, desde su alta hasta su último cambio o su retirada, un cambio por PR y sin contar los cambios masivos de formato. Una de cada cinco reglas de Elastic, y más de una de cada cuatro en Sigma y ESCU, ya se ha retirado, tras una vida mediana de entre 7 y 15 meses. De las reglas con al menos un año de vida, cambió después de nacer el 48 % en Sigma y ESCU y el 74 % en Elastic. El primer cambio llega a los 4–6 meses de mediana, y solo entre el 34 % y el 44 % llega en los primeros 90 días, así que el ajuste no termina con un periodo de rodaje. Elastic, el único que marca los afinados en el título del PR, afinó el 60 % de sus reglas alguna vez, a los 7 meses de mediana. En una muestra de 30 afinados revisada a mano, 28 cambiaron la lógica de la regla, pero solo 7 decían que era por falsos positivos. En los dos últimos años, cada 100 reglas vivas recibieron cada mes entre 1 (Sigma) y 3,8 (Elastic) cambios. Al otro lado, el 73 % de las reglas vivas de Sigma y el 48 % de las de ESCU llevan más de dos años sin tocarse, frente al 15 % en Elastic. Concluimos que una regla de detección es un producto con mantenimiento continuo, no una entrega: hay que presupuestar entre 1 y 4 cambios al mes por cada 100 reglas, revisar cada una al menos una vez al año y tener una política de retirada, y medir la edad de la última revisión como parte de la calidad de la detección.
---

# 1. Introducción y preguntas

Las notas 2026-016 a 2026-019 midieron qué ven hoy las reglas del SIEM, del EDR y del NDR. Esta mira cómo cambian con el tiempo, porque la mejora continua de una operación de detección se juega ahí: una regla que nadie revisa envejece con el entorno, con los formatos de log y con el atacante. Usamos el único registro público de ese trabajo que existe a gran escala: el historial de git de los repositorios de reglas. Hacemos cuatro preguntas:

- **P1.** ¿Cuántas reglas se retiran, y cuánto viven antes?
- **P2.** ¿Cuántas cambian después de nacer, cuándo llega el primer cambio y cuánto de ese ajuste cabe en un periodo de rodaje?
- **P3.** ¿Qué carga de mantenimiento supone, en cambios al mes por cada 100 reglas?
- **P4.** ¿Cuántas reglas vivas llevan años sin que nadie las toque?

# 2. Trabajo relacionado

La literatura de ingeniería de detección insiste en tratar las reglas como código (*detection as code*): con control de versiones, pruebas y revisión. Se ha medido la cobertura de los repositorios públicos de reglas frente a ATT&CK, y la fatiga por alertas en los centros de operaciones, pero no conocemos una medida publicada de su mantenimiento: cuánto cambian, cuándo y cuántas se abandonan. Las notas 2026-016 y 2026-017 usaron estos mismos repositorios para medir su fragilidad y su programación.

# 3. Datos y método

## 3.1 Fuentes

Tres repositorios públicos, en commits fijados: Sigma (`SigmaHQ/sigma`, 7421f5e, del 2026-12-30), Splunk ESCU (`splunk/security_content`, f6a6e42, del 2026-12-21) y Elastic (`elastic/detection-rules`, ac02ecf, del 2026-12-23). Solo se descarga el historial (commits y árboles), no el contenido de los ficheros.

## 3.2 Seguimiento de cada regla

Recorremos la rama principal de cada repositorio, un cambio por PR (el primer padre de cada fusión). Una regla nace cuando aparece su fichero en las carpetas de reglas (`rules*/` en Sigma, `detections/` en ESCU, `rules/` y `rules_building_block/` en Elastic). La seguimos a través de traslados (iguales o, si cambian, emparejados por nombre de fichero en el mismo commit) y la damos por retirada cuando pasa a la carpeta de retiradas (`deprecated/`, `detections/deprecated/`, `rules/_deprecated/`) o se borra. Un commit que toca más de 20 reglas se trata como cambio masivo (formato, metadatos, migraciones) y no cuenta como cambio de ninguna. Como ese umbral pesa en algunas cifras, damos también el resultado con 10 y con 50.

## 3.3 Medidas

- **Retirada (P1):** porcentaje de reglas retiradas y su vida mediana.
- **Cambio (P2):** de las reglas nacidas antes de 2026 (con al menos un año observable), porcentaje que cambió después de nacer, días hasta el primer cambio y porcentaje de primeros cambios en los primeros 90 días.
- **Afinado (P2):** Elastic marca los ajustes con `[Rule Tuning]` en el título del PR, y Sigma los nombra a veces («false positive», «filter», «noise»). ESCU no los marca, así que ahí no se mide. Revisamos a mano 30 afinados sacados al azar (semilla 20) para ver qué cambian.
- **Carga (P3):** cambios no masivos al mes por cada 100 reglas vivas, mediana de los últimos 24 meses.
- **Abandono (P4):** porcentaje de reglas vivas cuyo último cambio (o su alta) tiene más de dos años.

# 4. Resultados

## 4.1 Una de cada cinco o cuatro reglas se retira, en uno o dos años (P1)

| | Sigma | ESCU | Elastic |
|---|---|---|---|
| Reglas nacidas | 5.344 | 3.121 | 3.095 |
| Retiradas | 1.545 (28,9 %) | 862 (27,6 %) | 566 (18,3 %) |
| Vida mediana de las retiradas | 450 días | 222 días | 408 días |

Retirar es parte normal del trabajo: entre el 18 % y el 29 % de todo lo que se ha escrito ya no está en uso, y lo que se retira vive de mediana entre 7 y 15 meses.

## 4.2 Las reglas cambian, y no solo al principio (P2)

| Reglas nacidas antes de 2026 | Sigma | ESCU | Elastic |
|---|---|---|---|
| Cambiaron después de nacer | 47,6 % | 48,1 % | 73,9 % |
| Días hasta el primer cambio (mediana) | 168 | 127 | 187 |
| Primer cambio en los primeros 90 días | 38,8 % | 43,9 % | 34,3 % |
| Cambios por regla y año (percentil 75) | 0,43 | 0,52 | 1,04 |
| Con algún afinado marcado | 8,2 % | no se marca | 60,4 % |
| Días hasta el primer afinado (mediana) | 413 | — | 217 |

Entre la mitad y tres cuartas partes de las reglas se modifican después de publicarse. El primer cambio llega a los 4–6 meses de mediana, y solo entre el 34 % y el 44 % llega en los primeros 90 días: un periodo de rodaje en sombra recoge una parte del ajuste, no todo. En Elastic, que es el que marca los afinados, el 60 % de las reglas se afinó alguna vez, a los 7 meses de mediana.

La revisión a mano de 30 afinados muestra qué es «afinar»: 18 cambiaron la lógica sin decir por qué, 7 dijeron que era para quitar falsos positivos, 3 ampliaron la cobertura a otra fuente o a una evasión, y 2 solo cambiaron metadatos o nombres de campo. Afinar es, casi siempre, tocar la lógica, y el motivo rara vez queda escrito.

## 4.3 La carga de mantenimiento (P3)

En los últimos 24 meses, cada 100 reglas vivas recibieron cada mes, de mediana, 1,0 cambios en Sigma, 2,0 en ESCU y 3,8 en Elastic. En Elastic, 2,6 de esos cambios eran afinados marcados. Para un equipo con 2.000 reglas, eso son entre 20 y 76 cambios al mes solo para mantener lo que ya tiene, antes de escribir nada nuevo.

## 4.4 Las reglas olvidadas (P4)

| Reglas vivas | Sigma | ESCU | Elastic |
|---|---|---|---|
| Vivas hoy | 3.799 | 2.259 | 2.529 |
| Sin tocar desde hace más de 2 años | 72,7 % | 47,5 % | 15,3 % |
| Días desde el último cambio (mediana) | 1.262 | 696 | 261 |

Los tres repositorios mantienen de forma muy distinta. Elastic revisa casi todo su catálogo cada pocos meses; en Sigma, tres de cada cuatro reglas vivas llevan más de dos años sin cambios. Una regla sin tocar no está necesariamente mal, pero nadie ha comprobado que siga viendo lo que veía.

## 4.5 Sensibilidad al umbral de cambio masivo

| Umbral (reglas por commit) | 10 | 20 | 50 |
|---|---|---|---|
| Cambiaron tras nacer, Sigma / ESCU / Elastic | 38 / 35 / 61 % | 48 / 48 / 74 % | 65 / 66 / 85 % |
| Cambios al mes por 100 reglas | 0,6 / 1,2 / 3,6 | 1,0 / 2,0 / 3,8 | 1,3 / 4,9 / 6,3 |
| Vivas sin tocar más de 2 años | 77 / 54 / 19 % | 73 / 48 / 15 % | 65 / 30 / 11 % |

El umbral mueve las cifras, pero no el orden ni la conclusión: aun con el más estricto, más de un tercio de las reglas cambia después de nacer, y Elastic mantiene mucho más que los otros dos. Las retiradas no dependen del umbral.

# 5. Implicaciones para la operación

- **Presupuestar el mantenimiento.** Entre 1 y 4 cambios al mes por cada 100 reglas es la referencia pública. Un equipo que solo mide reglas nuevas mide la mitad de su trabajo, y la mitad que menos dura.
- **El rodaje no basta.** Solo entre el 34 % y el 44 % de los primeros ajustes llega en los primeros 90 días. La sombra al publicar una regla ayuda, pero la revisión tiene que repetirse.
- **Revisión con fecha.** Medir la edad de la última revisión de cada regla, y no dejar que pase de un año, es una forma barata de saber qué parte del catálogo se sostiene sola. Es la cifra en la que más difieren los tres repositorios.
- **Una política de retirada.** Si entre el 18 % y el 29 % de lo escrito acaba retirado, retirar tiene que ser un paso previsto, con su motivo, y no una limpieza ocasional.
- **Escribir el motivo.** Solo 7 de 30 afinados decían por qué se hicieron. Anotar si un cambio es por falsos positivos, por cobertura o por un cambio de formato convierte el historial en un dato de mejora continua: dice qué reglas hacen ruido y cuáles se rompen con el entorno.

# 6. Limitaciones

- **Repositorios públicos, no despliegues.** Medimos cómo mantienen sus reglas los autores. Cada organización que las usa puede afinarlas aparte, y eso no se ve.
- **El mensaje no es el contenido.** Clasificamos los afinados por el título del PR, no por lo que cambió dentro del fichero. Por eso ESCU queda fuera de esa medida, y la cifra de Sigma es un mínimo.
- **Cambios masivos.** El umbral de 20 reglas por commit es una decisión del método; damos la sensibilidad con 10 y 50.
- **Identidad de la regla.** Seguimos el fichero, no un identificador interno. Un traslado con cambios en el que también cambie el nombre del fichero cuenta como retirada y alta.
- **Fusiones.** Contamos un cambio por PR; un PR que toca una regla varias veces cuenta como uno.

# 7. Conclusiones

En los tres repositorios públicos más usados, una regla de detección se comporta como un producto con mantenimiento: la mitad o más cambia después de publicarse, el ajuste sigue llegando meses después del rodaje, entre una de cada cinco y una de cada cuatro acaba retirada, y mantener lo existente cuesta entre 1 y 4 cambios al mes por cada 100 reglas. La diferencia entre repositorios está en el abandono: donde se revisa con método, casi nada pasa dos años sin tocarse; donde no, la mayoría. Para una operación que quiera mejorar de forma continua, la edad de la última revisión, la tasa de retirada y el motivo de cada cambio son tres indicadores sencillos y medibles desde el propio control de versiones.

# Reproducibilidad

`experimento/reproducir.sh` descarga el historial de los tres repositorios en los commits fijados (unos 80 MB en `experimento/datos/`, fuera del repositorio, sin el contenido de los ficheros) y regenera `resultados.json` y la muestra de afinados con `ciclo.py`, que compara con `muestra_afinados_revisada.csv`. Tarda menos de un minuto más la descarga y necesita Python 3.11 o posterior y git 2.36 o posterior. Los títulos de PR de la muestra se publican sin el usuario de quien los envió.

# Uso de IA

El código del experimento y el borrador de la nota se escribieron con ayuda de un asistente de IA (Claude). El autor revisó el método, las cifras y el texto, y es responsable del contenido.

# Referencias

- Díaz Evans, J. (2026). ¿Se queda corta la detección ante un enjambre de agentes? Fragilidad, umbrales y visibilidad de 8.320 reglas públicas de SIEM y EDR. Nota 2026-016. https://doi.org/10.5281/zenodo.25752555
- Díaz Evans, J. (2026). ¿Llega a tiempo el SIEM? La velocidad de un atacante con agentes frente a la programación de 4.314 reglas públicas. Nota 2026-017. https://doi.org/10.5281/zenodo.25759372
- Elastic (2026). *detection-rules*. https://github.com/elastic/detection-rules
- SigmaHQ (2026). *Sigma rule repository*. https://github.com/SigmaHQ/sigma
- Splunk (2026). *Enterprise Security Content Update (security_content)*. https://github.com/splunk/security_content
