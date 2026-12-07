---
title: "Medir antes de delegar: un protocolo para evaluar la concordancia entre el cierre de alertas por IA y el veredicto de los analistas"
author: "Javier Díaz Evans"
date: "2026-12-07"
lang: es
abstract: |
  Los centros de operaciones de seguridad empiezan a delegar en sistemas de IA el cierre de alertas que consideran falsos positivos. La decisión de darles autonomía suele apoyarse en una sola cifra, el «acuerdo» con los analistas, que puede engañar de cuatro maneras: por la prevalencia de falsos positivos, por la abstención del sistema, por una confianza autodeclarada mal calibrada y por muestras demasiado pequeñas. Con una simulación sintética reproducible mostramos que cerrar todo como falso positivo alcanza un 79 % de acuerdo con kappa 0; que un sistema que se abstiene en el 97,5 % de los casos obtiene un 100 % de acuerdo sobre lo que decide; y que un 85 % observado sobre 20 casos es compatible con un acierto real del 64 %. Proponemos un protocolo de evaluación en modo sombra que informa siempre de cuatro magnitudes (cobertura, acuerdo selectivo con intervalo de confianza, kappa y tasa de verdaderos positivos cerrados por error), las compara con líneas base triviales y concede autonomía por clase de evento solo cuando el límite inferior del intervalo supera el objetivo.
---

# 1. Introducción y pregunta de investigación

El volumen de alertas y su alta proporción de falsos positivos son el problema operativo más citado de los SOC. Los sistemas de triaje con modelos de lenguaje y agentes prometen cerrar automáticamente una parte. Antes de dejarles cerrar sin supervisión, hay que demostrar que su veredicto coincide con el de los analistas lo bastante a menudo, y que cuando falla no deja escapar incidentes reales.

La práctica habitual es medir un porcentaje de acuerdo y compararlo con un umbral («≥ 85 %»). **Pregunta**: ¿qué protocolo de medida evita que ese porcentaje apruebe un sistema que no debería tener autonomía?

# 2. Trabajo relacionado

La medida del acuerdo entre evaluadores tiene una literatura clásica: la kappa de Cohen corrige el acuerdo esperado por azar, y sus paradojas con clases desequilibradas son conocidas. El aprendizaje con opción de abstención (*selective classification*) describe el compromiso entre cobertura y riesgo. La calibración de la confianza de los modelos, medida por ejemplo con el error de calibración esperado (ECE), muestra que la confianza declarada no equivale a probabilidad de acierto. Los intervalos de Wilson son la referencia para proporciones con muestras pequeñas. Esta nota no aporta técnica nueva: reúne estas herramientas en un protocolo concreto para la evaluación de cierres automáticos en un SOC, un uso donde no hemos encontrado una guía práctica.

# 3. Método

**Simulación**. 2.000 alertas sintéticas con un 80 % de falsos positivos (valor ilustrativo, dentro del rango que suele citarse para SOC). Se comparan cuatro escenarios con el veredicto «verdadero» del analista:

- **S1**: línea base trivial, cerrar todo como falso positivo.
- **S2**: sistema que duda casi siempre (decide el 3 % de los casos) y acierta siempre que decide.
- **S3**: sistema útil: decide el 60 %, acierta el 95 % de los falsos positivos y el 85 % de los verdaderos.
- **S4**: sistema cuya confianza declarada (0,6 a 0,9) sobrestima su acierto real.

Además (**S5**) se calcula cuántos casos hacen falta para que el límite inferior del intervalo de Wilson al 95 % supere un objetivo de 0,85, según el acierto real.

**Métricas**. Cobertura (fracción de casos en los que el sistema decide); acuerdo sobre los decididos, con su IC95 de Wilson; acuerdo sobre todos, contando la duda como error; kappa de Cohen sobre los decididos; y tasa de verdaderos positivos cerrados como falsos, la métrica de daño.

# 4. Resultados

| Escenario | Cobertura | Acuerdo sobre decididos (IC95) | Acuerdo sobre todos | Kappa | TP cerrados como FP |
| --- | --- | --- | --- | --- | --- |
| S1 siempre FP | 100 % | 79,3 % (77,5–81,1) | 79,3 % | 0,00 | 100 % |
| S2 abstención masiva | 2,5 % | 100 % (92,9–100) | 2,5 % | 1,00 | 0 % |
| S3 sistema útil | 61,6 % | 92,6 % (91,0–93,9) | 57,1 % | 0,76 | 10,4 % |

**Trampa 1, la prevalencia.** S1 no sabe nada y tiene casi un 80 % de acuerdo, el mismo orden que muchos umbrales de aceptación. Su kappa es 0 y cierra todos los incidentes reales. Un acuerdo bruto sin línea base ni kappa no dice nada.

**Trampa 2, la abstención.** S2 tiene acuerdo y kappa perfectos sobre lo que decide, pero solo decide 1 de cada 40 casos. Si se informa solo del «acierto cuando decide», un sistema que no aporta nada parece excelente. La cobertura tiene que ir siempre al lado.

**Trampa 3, la confianza autodeclarada.** En S4, los casos con confianza declarada 0,9 aciertan un 81 % y los de 0,6, un 57 % (ECE 0,058). Usar «confianza ≥ 0,6» como compuerta de cierre deja pasar decisiones que aciertan poco más que una moneda.

**Trampa 4, el tamaño de muestra.** 17 aciertos de 20 son un 85 %, pero el IC95 va del 64 % al 95 %. Para que el límite inferior supere 0,85 hacen falta unos 175 casos si el acierto real es del 90 %, 91 si es del 92 %, 45 si es del 95 % y 22 si es del 98 %.

# 5. Lecciones de campo

Al aplicar este tipo de medida a un sistema de triaje en producción aparecieron cuatro problemas que la simulación no muestra, y que recomendamos comprobar antes de medir nada:

- **El veredicto humano no está donde se espera.** En la herramienta de tickets, el estado de cierre no distinguía falso de verdadero positivo; el veredicto vivía en un campo propio del equipo. Una extracción ingenua da cero etiquetas o etiquetas erróneas.
- **La ventana de medida se acorta en silencio.** Un límite de registros en la consulta convirtió «30 días» en mucho menos sin ningún error visible.
- **La abstención puede venir de fuera del modelo.** Cuando casi todo acaba en duda, conviene medir *por qué*: una entrada degradada aguas arriba (por ejemplo, evidencia que no llega) produce abstención sistemática que se atribuye por error al modelo.
- **El analista puede ver la sugerencia.** Si el analista cierra viendo la propuesta del sistema, la concordancia mide en parte su influencia. Hace falta una muestra ciega.

# 6. Protocolo propuesto

1. **Modo sombra**: el sistema decide y registra, pero no actúa. El veredicto humano se toma de su fuente real, validada a mano sobre una muestra.
2. **Muestra ciega**: una fracción de casos se asigna a analistas que no ven la propuesta.
3. **Cuatro magnitudes siempre juntas**: cobertura, acuerdo selectivo con IC95 de Wilson, kappa y tasa de verdaderos positivos cerrados como falsos.
4. **Líneas base**: comparar con «siempre falso positivo» y con la regla vigente.
5. **Embudo de la duda**: distribución de los motivos de abstención, para separar fallos del modelo de fallos de los datos.
6. **Calibración**: acierto real por tramo de confianza declarada; no usar la confianza como compuerta hasta que esté calibrada.
7. **Autonomía por clase de evento**: se concede solo para una clase cuando el límite inferior del IC95 supera el objetivo, la tasa de verdaderos positivos cerrados por error está por debajo de su tope, y una persona responsable lo aprueba. Se revoca automáticamente si una medida posterior cae por debajo.

# 7. Limitaciones y amenazas a la validez

- Los escenarios son sintéticos; sus parámetros son ilustrativos y no proceden de ninguna organización concreta.
- Se trata el veredicto del analista como verdad, pero los analistas también se equivocan; un estudio completo necesitaría dobles revisiones para estimar su propio error.
- Se asume un problema binario; en la práctica hay más categorías (duplicado, verdadero positivo sin impacto) que cambian las métricas.
- Las lecciones de campo son cualitativas y proceden de un solo despliegue.

# 8. Conclusiones y trabajo futuro

Un porcentaje de acuerdo aislado no basta para dar autonomía a un sistema que cierra alertas: puede aprobar una regla trivial, un sistema que no decide nada o una muestra pequeña. El protocolo propuesto evita esos errores con herramientas estadísticas conocidas.

Trabajo futuro: (1) aplicarlo sobre datos reales agregados de varias organizaciones, con suficientes casos por clase de evento; (2) incorporar costes asimétricos y curvas riesgo-cobertura para elegir el umbral; (3) estudiar el efecto de la muestra ciega frente a la no ciega sobre la concordancia medida.

# Reproducibilidad

`experimento/simulacion.py` (Python estándar, sin dependencias) genera `experimento/resultados.json` con la semilla 7.

# Referencias

- J. Cohen. *A coefficient of agreement for nominal scales*. Educational and Psychological Measurement, 1960.
- A. R. Feinstein y D. V. Cicchetti. *High agreement but low kappa: I. The problems of two paradoxes*. Journal of Clinical Epidemiology, 1990.
- E. B. Wilson. *Probable inference, the law of succession, and statistical inference*. Journal of the American Statistical Association, 1927.
- R. El-Yaniv e Y. Wiener. *On the foundations of noise-free selective classification*. Journal of Machine Learning Research, 2010.
- C. Guo, G. Pleiss, Y. Sun y K. Q. Weinberger. *On calibration of modern neural networks*. ICML, 2017.
