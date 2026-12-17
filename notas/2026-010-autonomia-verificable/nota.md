---
title: "Autonomía verificable: cuántos casos y qué prueba hacen falta para dar (y quitar) autonomía a un agente de seguridad"
author: "Javier Díaz Evans"
date: "2026-12-17"
lang: es
abstract: |
  Cuando un SOC decide dejar que un agente de IA cierre alertas o actúe sin supervisión, lo habitual es mirar su tasa de error cada semana y concederle autonomía el día que el intervalo de confianza queda por debajo del objetivo. Esta nota muestra con simulación reproducible que esa práctica no controla el error que promete. Si el error real del agente está justo en el límite, revisar el intervalo exacto de Clopper-Pearson cada 50 decisiones concede la autonomía en el 24–30 % de los casos, y no en el 5 % declarado. Comparamos cuatro reglas: muestra fija, intervalo repetido, prueba secuencial de Wald (SPRT) y una martingala de mixtura válida en cualquier momento. Medimos cuántos casos necesitan y con qué frecuencia conceden por error. La martingala mantiene la concesión indebida por debajo del 3,3 % aunque se mire tras cada lote. A cambio pide más casos: unas 450 decisiones revisadas para demostrar un error grave inferior al 5 % cuando el real es del 2,5 %, y 88 como mínimo aunque no haya ningún error. Además, una puerta global aprueba en el 100 % de las simulaciones a un agente que falla un 15 % en un tipo de alerta minoritario; la puerta por tipo no lo aprueba nunca. Revisar solo los casos de baja confianza da una estimación sesgada del error, que puede ser el doble o la mitad del real según la calibración del agente. Por último, una revisión mensual tarda unas 1.100 decisiones en detectar que el agente se ha estropeado, frente a 64 con un CUSUM. Proponemos un protocolo de escalera de autonomía con concesión por tipo, prueba válida en cualquier momento, auditoría al azar permanente y retirada automática.
---

# 1. Introducción y preguntas

Un agente de triaje que cierra falsos positivos, o un agente que aísla un equipo, se gana la autonomía con datos: durante un tiempo decide en modo sombra o con revisión humana, se cuentan sus errores y, si son pocos, se le deja actuar solo. La nota 2026-002 propuso qué medir en esa fase (cobertura, acuerdo selectivo con intervalo, kappa y tasa de errores graves) y concluyó que la autonomía debe concederse por clase de evento cuando el límite del intervalo supere el objetivo. Esta nota responde a lo que quedó abierto: **con qué regla, cuántos casos, y cómo se retira**.

Las preguntas son cuatro:

1. **Mirar.** Si el SOC revisa la cifra cada semana y concede el día que el intervalo queda por debajo del objetivo, ¿sigue valiendo la confianza del 95 %?
2. **Coste.** ¿Cuántas decisiones revisadas necesita cada regla válida para conceder a un agente bueno?
3. **Qué se revisa.** ¿Importa conceder por tipo de alerta o en global, y revisar al azar o solo lo dudoso?
4. **Retirar.** Si el agente empeora después de concedido, ¿cuánto tarda cada vigilancia en darse cuenta y cuántos errores deja pasar?

# 2. Trabajo relacionado

La prueba secuencial de razón de verosimilitudes de Wald (1945) es la referencia para decidir con el menor número de observaciones entre dos hipótesis simples. La inferencia válida en cualquier momento (*anytime-valid*) generaliza esa idea: con martingalas no negativas y la desigualdad de Ville (1939) se construyen pruebas y secuencias de confianza que mantienen el error de tipo I aunque se mire después de cada dato y se pare cuando se quiera (Robbins, 1970; Howard et al., 2021; Ramdas et al., 2023). El problema de «mirar los datos hasta que salga significativo» es conocido en ensayos clínicos (Armitage et al., 1969) y en pruebas A/B (Johari et al., 2017). El CUSUM de Page (1954) es el detector clásico de cambios en un proceso. En IA para seguridad, los marcos de autonomía por niveles describen *qué* permitir en cada nivel, pero no conocemos trabajos que especifiquen la regla estadística de paso y de retirada ni que la evalúen frente a la práctica habitual de revisar un intervalo cada semana.

# 3. Modelo

Cada decisión del agente que un humano revisa produce un resultado binario: correcta o **error grave**. Un error grave es lo que el SOC no quiere ver nunca, por ejemplo cerrar como benigno un incidente real o aislar un equipo que no debía. La tasa de error grave real del agente es *p* y el objetivo es *p0*. Usamos tres objetivos: 5 % (el límite de fuga crítica que suelen fijar los acuerdos de nivel de servicio), 2 % y 1 %. Conceder autonomía equivale a afirmar «*p* < *p0*» con confianza del 95 %. Una **concesión indebida** es concederla cuando *p* ≥ *p0*.

Las decisiones llegan por lotes de 50, que es un volumen semanal plausible para un tipo de alerta en un SOC mediano. Todo es simulación con semilla fija (20261217). No se usa ningún dato de ninguna organización.

## 3.1 Reglas de concesión

- **Muestra fija.** Se elige *n* por adelantado para tener una potencia del 80 % si *p* = *p0*/2. Se mira una sola vez, con la cota superior exacta de Clopper-Pearson.
- **Intervalo repetido.** Es la práctica habitual: tras cada lote se calcula la cota de Clopper-Pearson con todo lo acumulado, y se concede la primera vez que queda por debajo de *p0*.
- **SPRT.** Prueba de Wald de *p* = *p0* frente a *p* = *p0*/2, con α = 0,05 y β = 0,2, caso a caso. Si cruza la cota inferior, se para y no se concede.
- **Mixtura.** Martingala de verosimilitud con una distribución uniforme sobre las alternativas *q* < *p0*, frente a la hipótesis *p* ≥ *p0*. Se concede cuando supera 1/α = 20. Por la desigualdad de Ville, la concesión indebida es como mucho del 5 %, mire quien mire y cuando quiera.

Cada configuración se simula 2.000 veces, con un tope de diez veces el *n* fijo.

## 3.2 Escenarios de uso

- **Estratos.** Tres tipos de alerta con el 60 %, el 30 % y el 10 % del volumen y errores del 1 %, el 1,5 % y el 15 %. Comparamos una puerta global con una puerta por tipo, ambas con la mixtura.
- **Auditoría parcial.** Tras la concesión solo se revisa una parte de las decisiones. Comparamos revisar el 10 % al azar con revisar el 30 % de menor confianza. Usamos dos agentes con el mismo error real (4,5 %): uno calibrado, que se equivoca más cuando duda, y uno mal calibrado, que se equivoca más cuando está seguro.
- **Deriva.** Un agente concedido con error del 1 % pasa a fallar un 10 %, con el objetivo en el 5 %. Comparamos tres vigilancias: revisión mensual de 1.000 decisiones, ventana deslizante de 200 y CUSUM de Bernoulli. El umbral del CUSUM se calibra para que dé como mucho un 5 % de falsas alarmas en 20.000 decisiones buenas.

# 4. Resultados

## 4.1 Mirar cada semana rompe el 95 %

Con el error real justo en el objetivo (*p* = *p0* = 5 %), mirar el intervalo de Clopper-Pearson repetidamente a lo largo de 5.000 decisiones concede por error en esta proporción de las simulaciones:

| Cada cuántas decisiones se mira | 1.000 | 500 | 200 | 100 | 50 | 10 |
| --- | --- | --- | --- | --- | --- | --- |
| Concesión indebida | 11,9 % | 15,6 % | 20,4 % | 24,7 % | 25,2 % | 31,7 % |

El «95 % de confianza» de quien mira cada semana es en realidad un 75 %, y cuanto más a menudo se mira, peor. El intervalo de cada semana es correcto por sí solo. El problema es usarlo para decidir cuándo parar.

## 4.2 Coste de cada regla

Objetivo de error grave del 5 %:

| Error real | Muestra fija (n = 386) | Intervalo repetido | SPRT | Mixtura |
| --- | --- | --- | --- | --- |
| 1,25 % (*p0*/4) | 99,9 % · 386 | 100 % · 100 | 99,3 % · 171 | 100 % · 200 |
| 2,5 % (*p0*/2) | 83,3 % · 386 | 100 % · 200 | 85,2 % · 282 | 100 % · 450 |
| 4 % (0,8·*p0*) | 22,1 % · 386 | 95,7 % · 800 | 24,1 % · 337 | 58,5 % · 1.900 |
| **5 % (= *p0*)** | **5,0 %** | **24,1 %** | **4,1 %** | **2,7 %** |
| 7,5 % (1,5·*p0*) | 0,1 % | 0,6 % | 0,1 % | 0,1 % |

Cada celda da el porcentaje de simulaciones que conceden y, tras el punto, la mediana de decisiones revisadas hasta conceder. La fila en negrita es la concesión indebida.

Con objetivos del 2 % y del 1 %, el patrón es el mismo y el número de casos escala con 1/*p0*. Con un error real de *p0*/2, la mixtura concede tras una mediana de 1.050 decisiones con objetivo del 2 % y de 2.050 con objetivo del 1 %. La muestra fija necesita 979 y 1.970. La concesión indebida del intervalo repetido sube al 28 % y al 30 %, mientras que la de la mixtura se queda en el 2,8 % y el 3,3 %.

Aunque el agente no cometa **ningún error**, hay un mínimo de casos. Con Clopper-Pearson en una sola mirada hacen falta 59, 149 y 299 decisiones para los objetivos del 5 %, el 2 % y el 1 % (la «regla del tres»). Con la mixtura, que permite mirar siempre, hacen falta 88, 224 y 449.

Las tres reglas válidas se reparten así:
- **Muestra fija:** es la más barata si se respeta la única mirada, pero un agente bueno (*p0*/2) se queda sin autonomía el 17 % de las veces y hay que empezar de nuevo.
- **SPRT:** ahorra casos frente a la muestra fija, pero comparte esa potencia del 80 %.
- **Mixtura:** concede siempre a un agente bueno y tolera que se mire cuando se quiera. A cambio pide más casos: un 17 % más que la muestra fija con *p0*/2, y mucho más cuando el error real está cerca del objetivo.

Esa última diferencia es razonable. Un agente con error del 4 % frente a un objetivo del 5 % está demasiado cerca del límite para concederle autonomía deprisa.

## 4.3 Conceder en global esconde el tipo que falla

En el escenario de estratos, el error global es del 2,55 %. La puerta global concede en el 100 % de las simulaciones, aunque el agente falla un 15 % en el tipo de alerta minoritario: tres veces el objetivo, en una de cada diez decisiones. La puerta por tipo no concede nunca ese tipo (0 %), y sí concede los otros dos. Es el mismo efecto que la nota 2026-002 describió para la prevalencia, ahora en la regla de concesión.

## 4.4 Revisar lo dudoso no mide el error

Tras la concesión, con 2.000 decisiones por periodo:

| Agente (error real 4,5 %) | Errores que llegan con confianza alta | Estimación revisando 10 % al azar (P5–P95) | Estimación revisando el 30 % de menor confianza |
| --- | --- | --- | --- |
| Calibrado | 47 % | 4,5 % (2,0–6,9) | 8,0 % (6,4–9,7) |
| Mal calibrado | 87 % | 4,4 % (2,4–6,9) | 2,0 % (1,1–3,1) |

Revisar solo lo dudoso da una cifra con un sesgo cuyo sentido depende de algo que no se observa, la calibración del agente:
- **Agente calibrado:** la estimación sale el doble de la real (8,0 % frente a 4,5 %), y se le quitaría la autonomía a un agente válido.
- **Agente mal calibrado:** sale menos de la mitad (2,0 %), y se le mantendría la autonomía a un agente que falla casi el doble de lo permitido sin que ninguna cifra lo muestre.

La revisión al azar es más ruidosa, pero no tiene sesgo. Revisar lo dudoso sirve para corregir errores concretos, pero no para medir el error del agente.

## 4.5 Retirar a tiempo

Un agente que pasa del 1 % al 10 % de error grave, con el objetivo en el 5 %:

| Vigilancia | Decisiones hasta retirar (mediana · P90) | Errores graves que pasan (mediana) | Falsa alarma en 20.000 decisiones buenas |
| --- | --- | --- | --- |
| Revisión mensual de 1.000 | 1.083 · 1.488 | ≈ 108 | 0 % |
| Ventana deslizante de 200 | 151 · 216 | ≈ 15 | 0 % |
| CUSUM (umbral h = 8,6) | 64 · 109 | ≈ 6 | 4,5 % |

La revisión mensual deja pasar unos cien errores graves antes de reaccionar. El CUSUM los reduce a unos seis, a cambio de una falsa alarma cada veinte «vidas» de 20.000 decisiones. Con una escalera de autonomía, una falsa alarma solo devuelve el agente a revisión humana, así que es un coste pequeño.

# 5. Protocolo propuesto: una escalera con regla de paso y regla de retirada

| Nivel | El agente… | Se pasa al siguiente cuando… | Se vuelve al anterior cuando… |
| --- | --- | --- | --- |
| 0 · Sombra | decide sin efecto | la mixtura concede para ese tipo (p. ej. ≥ 88 casos sin error, o unos 450 con la mitad del error permitido, para *p0* = 5 %) | — |
| 1 · Propone | actúa si un humano aprueba | la mixtura concede con las decisiones aprobadas y rechazadas, por tipo | el CUSUM sobre los rechazos salta |
| 2 · Actúa y se audita | actúa solo; se revisa al azar un porcentaje fijo | el error estimado con la auditoría al azar sigue por debajo del objetivo | el CUSUM sobre la auditoría al azar salta |

Las reglas comunes:

1. **Una puerta por tipo** de alerta o de acción, nunca solo en global.
2. **Una prueba válida en cualquier momento**, como la mixtura o una secuencia de confianza, si se va a mirar más de una vez. Si se usa muestra fija, el número de casos se escribe antes de empezar y se mira una sola vez.
3. **Auditoría al azar permanente** a partir del nivel 2. La revisión de casos dudosos se añade a la auditoría, pero no la sustituye.
4. **Retirada automática** con CUSUM, y nueva concesión con la regla del nivel inferior.
5. **Error grave definido antes de empezar.** Es la cifra que gobierna la escalera. El acuerdo general con el analista sirve para mejorar el agente, pero no para conceder autonomía.

En volumen, con 50 decisiones revisadas por tipo y semana, un objetivo del 5 % y un agente con la mitad del error permitido, el paso de un nivel cuesta unas 9 semanas con la mixtura y unas 8 con muestra fija. Con un objetivo del 1 %, unas 40 semanas. Los objetivos muy exigentes solo se pueden demostrar en tipos de alerta con mucho volumen, o agrupando tipos que se puedan justificar como equivalentes.

# 6. Limitaciones

- **Observaciones independientes.** Suponemos decisiones independientes con un error constante dentro de cada fase. En un SOC real, las alertas llegan en ráfagas y están correlacionadas, y eso reduce el número efectivo de casos.
- **Verdad del revisor.** Damos por buena la revisión humana. En la práctica también se equivoca, y lo que mide es el desacuerdo con el revisor, no el error.
- **Desfase.** La verdad llega tarde: un cierre erróneo puede descubrirse semanas después. Las reglas secuenciales siguen siendo válidas, pero el retraso se suma al de detección.
- **Parámetros elegidos.** La distribución de la mixtura, la hipótesis alternativa del SPRT y el umbral del CUSUM son elecciones, y otras cambian los números de casos. No cambian el resultado cualitativo: el intervalo repetido no controla el error.
- **Solo simulación.** No hay datos reales.

# 7. Conclusiones

Conceder autonomía a un agente porque el intervalo de esta semana ya está por debajo del objetivo concede por error entre un cuarto y un tercio de las veces cuando el agente está justo en el límite. Una prueba válida en cualquier momento, como la martingala de mixtura, mantiene la promesa del 95 % aunque se mire cada semana. Cuesta unos 450 casos revisados por tipo para un objetivo del 5 % con un agente bueno, y 88 como mínimo sin ningún error. Hay que conceder por tipo, porque la puerta global aprueba agentes que fallan un 15 % en un tipo minoritario. Hay que auditar al azar, porque revisar lo dudoso desvía la estimación en un sentido que depende de la calibración. Y hay que retirar con un detector de cambios, porque la revisión mensual deja pasar decenas de errores graves. La autonomía verificable es, por tanto, una regla escrita de paso y de retirada, no una cifra de acierto.

# Reproducibilidad

`experimento/reproducir.sh` regenera `resultados.json` con `autonomia.py`, que usa solo la biblioteca estándar de Python 3.12 o posterior. Tarda unos 40 segundos. La semilla es 20261217.

# Uso de IA

El código del experimento y el borrador de la nota se escribieron con ayuda de un asistente de IA (Claude). El autor revisó el método, las cifras y el texto, y es responsable del contenido.

# Referencias

- Armitage, P., McPherson, C. K. y Rowe, B. C. (1969). Repeated significance tests on accumulating data. *Journal of the Royal Statistical Society A*, 132(2), 235–244.
- Clopper, C. J. y Pearson, E. S. (1934). The use of confidence or fiducial limits illustrated in the case of the binomial. *Biometrika*, 26(4), 404–413.
- Díaz Evans, J. (2026). Medir antes de delegar: un protocolo para evaluar la concordancia entre el cierre de alertas por IA y el veredicto de los analistas. Nota 2026-002. https://doi.org/10.5281/zenodo.25042356
- Howard, S. R., Ramdas, A., McAuliffe, J. y Sekhon, J. (2021). Time-uniform, nonparametric, nonasymptotic confidence sequences. *Annals of Statistics*, 49(2), 1055–1080.
- Johari, R., Koomen, P., Pekelis, L. y Walsh, D. (2017). Peeking at A/B tests: why it matters, and what to do about it. *KDD 2017*.
- Page, E. S. (1954). Continuous inspection schemes. *Biometrika*, 41(1/2), 100–115.
- Ramdas, A., Grünwald, P., Vovk, V. y Shafer, G. (2023). Game-theoretic statistics and safe anytime-valid inference. *Statistical Science*, 38(4), 576–601.
- Robbins, H. (1970). Statistical methods related to the law of the iterated logarithm. *Annals of Mathematical Statistics*, 41(5), 1397–1409.
- Ville, J. (1939). *Étude critique de la notion de collectif*. Gauthier-Villars.
- Wald, A. (1945). Sequential tests of statistical hypotheses. *Annals of Mathematical Statistics*, 16(2), 117–186.
