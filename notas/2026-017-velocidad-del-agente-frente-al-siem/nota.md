---
title: "¿Llega a tiempo el SIEM? La velocidad de un atacante con agentes frente a la programación de 4.314 reglas públicas"
author: "Javier Díaz Evans"
date: "2026-12-29"
lang: es
abstract: |
  Un atacante que usa agentes de IA puede ir mucho más rápido que una persona, y también mucho más despacio, porque esperar no le cuesta nada. Esta nota mide cómo encaja eso con la forma en que se programan las reglas de un SIEM, sin ejecutar ningún ataque: solo leyendo cuándo se ejecuta cada regla, qué ventana de tiempo mira y cuántos eventos necesita juntar. Estudiamos 1.963 detecciones de Splunk ESCU y 2.351 reglas de Elastic. Todas las de ESCU se publican con la misma programación: una pasada por hora sobre la ventana de 70 a 10 minutos atrás. Un evento tarda entonces entre 10 y 70 minutos en convertirse en alerta, 40 de media. Con el tiempo medio de ruptura que publicó CrowdStrike para 2025 (29 minutos), la alerta llega antes de que el atacante se mueva a otro equipo solo en el 32 % de los casos, y nunca antes de la ruptura más rápida observada (27 segundos). Las 890 detecciones de ESCU que solo suman riesgo necesitan una segunda búsqueda para llegar al analista, y eso dobla la espera: 80 minutos de media, y solo un 38 % de probabilidad de alertar antes de los 72 minutos que tardaron los atacantes más rápidos en exfiltrar en 2025 según Unit 42. Elastic se ejecuta cada 5 minutos en el 86 % de las reglas y alerta en 3,6 minutos de media. El otro lado es la lentitud. En 392 reglas de umbral la ventana mediana es de 15 minutos y una sola entidad puede hacer hasta 19 acciones por hora sin alertar. A ese ritmo, 100 acciones caben en una jornada sin alerta en el 70 % de las reglas, y con 20 agentes en el 98 %. De las 198 reglas de secuencia de Elastic, la mitad exige que los pasos ocurran en 30 segundos o menos, y en el 77 % basta con esperar algo más de un minuto entre pasos para romper la secuencia. Las 16 correlaciones de ESCU juntan el riesgo en una sola ventana de 60 minutos, con un umbral mediano de 4 señales. Una revisión a mano dio 19 de 20 reglas de umbral bien leídas y 9 de 10 secuencias en las que el atacante decide la espera. Concluimos que la programación por lotes deja al SIEM tarde ante el atacante rápido y ciego ante el lento, y que hace falta detección en flujo para la fase rápida y ventanas largas, que acumulen por entidad y por objetivo, para la lenta.
---

# 1. Introducción y preguntas

La campaña de espionaje descrita por Anthropic en noviembre de 2025 llegó a hacer miles de peticiones, a menudo varias por segundo, con la IA haciendo entre el 80 % y el 90 % del trabajo (Anthropic, 2025). CrowdStrike publicó para 2025 un tiempo medio de ruptura (lo que tarda el atacante en pasar del primer equipo a otros) de 29 minutos, con un caso de 27 segundos, y un aumento del 89 % de la actividad de adversarios que usan IA (CrowdStrike, 2026). Unit 42 midió que en los casos más rápidos pasaron 72 minutos del acceso inicial a la exfiltración, cuatro veces menos que el año anterior (Unit 42, 2026).

Un SIEM no ve los eventos según llegan: la mayoría de sus reglas son búsquedas programadas que se ejecutan cada cierto tiempo sobre una ventana del pasado. Eso fija un retraso mínimo para la alerta y, a la vez, un horizonte: lo que no cae en la misma ventana no se suma. La nota 2026-016 mostró que un enjambre de agentes puede repartir su trabajo entre muchas entidades para quedar bajo los umbrales. Aquí miramos el otro eje del reparto, el tiempo, con tres preguntas:

- **P1.** ¿Cuánto tarda una regla publicada, solo por cómo está programada, en convertir un evento en alerta, y cómo se compara con la velocidad publicada de los atacantes?
- **P2.** ¿A qué ritmo puede ir un atacante sin que una regla de umbral junte los eventos que necesita, y cuánto tarda a ese ritmo en hacer 100 acciones?
- **P3.** ¿Cuánto hay que esperar entre pasos para romper las reglas de secuencia y de correlación?

# 2. Trabajo relacionado

Los ataques lentos («low and slow») que se mantienen bajo el ritmo de los detectores son conocidos desde hace décadas, y Javed y Paxson (2013) mostraron que la fuerza bruta distribuida contra SSH escapa a los umbrales por dirección y se detecta agregando por el objetivo. La nota 2026-016 clasificó por su clave de agrupación 415 reglas de umbral públicas; esta usa el mismo analizador para leer, además, su ventana. Los informes de CrowdStrike y Unit 42 publican la velocidad de los atacantes, y los fabricantes documentan la programación de sus reglas, pero no conocemos una medida que cruce las dos cosas sobre las reglas públicas.

# 3. Datos y método

## 3.1 Fuentes

Usamos los mismos commits fijados que la nota 2026-016:

- **Splunk ESCU** (`splunk/security_content`, commit f6a6e42): las 1.963 detecciones en producción de tipo TTP, Anomaly y Correlation (dejamos fuera las 199 de caza, que no se programan), y la programación por defecto que el repositorio aplica a todas (`schedules/default_eventbaseddetection.yml`).
- **Elastic** (`elastic/detection-rules`, commit ac02ecf): las 2.351 reglas en producción, con su periodo (`interval`) y su ventana (`from`).

## 3.2 Latencia (P1)

Una búsqueda que se ejecuta cada P minutos sobre la ventana que termina L minutos antes de ejecutarse ve un evento entre L y L + P minutos después de que ocurra, según en qué punto del ciclo caiga. Suponemos que el evento cae en cualquier punto con la misma probabilidad y no contamos el tiempo de ingesta, que solo añade retraso. Para las detecciones de ESCU que solo suman riesgo, la alerta necesita además que una búsqueda de correlación junte ese riesgo, con la misma programación: sumamos dos retrasos independientes. Comparamos con tres cifras publicadas: la ruptura media (29 minutos) y la más rápida (27 segundos) de CrowdStrike (2026), y la exfiltración más rápida (72 minutos) de Unit 42 (2026). Tomar el evento como si ocurriera al principio del ataque favorece a la regla.

## 3.3 Umbrales en el tiempo (P2)

Reutilizamos el analizador de la nota 2026-016 para extraer de cada regla de umbral el número de eventos N que necesita y su clave. La ventana W es el agrupamiento de tiempo más grueso de la búsqueda (`span` o `bucket` en ESCU, `BUCKET` o `DATE_TRUNC` en ES|QL) o, si no agrupa por tiempo, la ventana de la pasada (60 minutos en ESCU, `from` en Elastic). Para no llegar nunca a N basta con espaciar los eventos de una misma clave W/(N − 1); así, A acciones repartidas entre k claves tardan ⌈A / (k·(N − 1))⌉ · W. Calculamos ese tiempo para A = 100 y k = 1, 5 y 20. Dejamos fuera las reglas con N = 1, que alertan con un solo evento.

## 3.4 Secuencias y correlaciones (P3)

En las reglas EQL de secuencia de Elastic, los pasos tienen que ocurrir dentro de `maxspan` o, si no lo hay, dentro de la ventana de la regla: esperar algo más que eso entre dos pasos rompe la secuencia. En las búsquedas de correlación de ESCU leemos cuántas señales distintas necesitan juntar dentro de la ventana de la pasada.

## 3.5 Revisión a mano

Revisamos una muestra de 20 reglas de umbral (semilla 17) para comprobar N y W, y una de 10 reglas de secuencia para ver si el atacante decide la espera entre pasos o si el segundo paso lo provoca otro sistema.

# 4. Resultados

## 4.1 Lo que tarda la alerta (P1)

| | ESCU, detección con hallazgo (1.073) | ESCU, solo riesgo + correlación (890) | Elastic (2.351) |
|---|---|---|---|
| Programación | cada 60 min, ventana de −70 a −10 min | dos búsquedas así | cada 5 min en el 86 % |
| Retraso mínimo / medio / máximo | 10 / 40 / 70 min | 20 / 80 / 140 min | mediana del medio: 2,5 min; media 3,6 min |
| Alerta antes de la ruptura media (29 min) | 32 % | 1 % | 99 % |
| Alerta antes de la ruptura más rápida (27 s) | 0 % | 0 % | 9 % |
| Alerta antes de la exfiltración más rápida (72 min) | 100 % | 38 % | más del 99 % |

En ESCU todas las detecciones comparten una sola programación: una pasada por hora que deja diez minutos de margen para la ingesta. Con ella, una detección que crea un hallazgo avisa antes de que el atacante medio salte a otro equipo solo una de cada tres veces. Las 890 detecciones de tipo Anomaly no crean hallazgo: suman riesgo, y el analista solo las ve cuando una búsqueda de correlación lo junta. Eso dobla el retraso, y en el caso más rápido de exfiltración la alerta llega a tiempo en algo más de un tercio de los casos. Elastic se ejecuta casi siempre cada 5 minutos y llega antes que la ruptura media, pero ninguna búsqueda programada llega antes que la más rápida. Esa fase solo la puede parar lo que actúa en el momento, como la prevención del EDR en el propio equipo.

## 4.2 Ir despacio bajo los umbrales (P2)

Las 392 reglas de umbral con N ≥ 2 miran ventanas cortas: la mediana es de 15 minutos, el 48 % mira 10 minutos o menos y el 91 % una hora o menos. Por cada clave, la mediana de lo que se puede hacer sin llegar al umbral es de 19 acciones por hora.

| 100 acciones repartidas entre… | Tiempo mediano sin alertar | Cabe en 1 h | Cabe en 8 h | Cabe en 24 h |
|---|---|---|---|---|
| 1 clave | 5,4 h | 30 % | 55 % | 70 % |
| 5 claves | 1,1 h | 49 % | 78 % | 94 % |
| 20 claves | 0,5 h | 69 % | 93 % | 98 % |

Un solo agente paciente que se limite al ritmo permitido hace 100 acciones en una jornada sin alertar en el 70 % de las reglas. Si además reparte entre 20 identidades o direcciones, como en la nota 2026-016, le basta media hora en la mitad de ellas. Ni siquiera las 51 reglas que cuentan por algo que el atacante no puede multiplicar (el objetivo, el total o el objeto de riesgo) aguantan el tiempo: un único agente las pasa en 25 horas de mediana, y en el 39 % en menos de un día. La revisión dio 19 de 20 reglas con N y W bien leídos; la otra cuenta cabeceras repetidas dentro de una misma petición, donde ir despacio no cambia nada.

## 4.3 Esperar entre pasos (P3)

De las 198 reglas de secuencia de Elastic, 189 fijan `maxspan`. La espera que rompe la secuencia es de 30 segundos de mediana: en el 31 % basta con 10 segundos, en el 77 % con un minuto y en el 94 % con diez. En 9 de las 10 secuencias revisadas el atacante decide la espera (su propio script o herramienta puede detenerse entre un paso y otro); en la otra el segundo paso lo provoca el sistema atacado. Para una persona, esperar un minuto entre cada paso es tedioso; para un agente no cuesta nada.

Las 16 búsquedas de correlación de ESCU juntan el riesgo de varias detecciones con la misma programación horaria, así que solo suman lo que cae en la misma ventana de 60 minutos. Las 13 que tienen umbral necesitan 4 señales de mediana: espaciar las etapas algo más de 20 minutos basta para que nunca se junten 4 en la misma ventana. Las 257 reglas de novedad de Elastic, en cambio, miran 7 días de historia de mediana (entre 1 y 30), así que el tiempo juega aquí a favor de quien defiende.

# 5. Implicaciones para el SIEM, el EDR y el NDR

- **La fase rápida no la para una búsqueda programada.** Con una pasada por hora el SIEM llega tarde a la ruptura media; con una cada 5 minutos llega a la media pero no a la más rápida. Lo que tiene que actuar en segundos es la prevención del EDR en el equipo y, en el SIEM, la detección en flujo (sobre cada evento según llega) para las pocas señales que justifican contener sin esperar.
- **Bajar la programación por defecto de ESCU tiene un coste, pero la de una hora es un valor elegido, no una ley.** Las detecciones que alimentan correlaciones son las que más pierden: dos saltos de una hora. Ejecutar más a menudo las que tienen poco volumen, o correlacionar en flujo, recorta la espera a la mitad o más.
- **La fase lenta necesita ventanas largas.** Una regla que solo mira 15 minutos no ve a un agente que hace 19 acciones por hora durante un día. La respuesta no es alargar todas las ventanas, sino añadir a cada umbral corto uno largo (24 horas o 7 días) que acumule por entidad y, sobre todo, por objetivo, como ya hacen las reglas de riesgo a 24 horas y 7 días de Splunk Enterprise Security. Es el mismo remedio que la nota 2026-016 proponía contra el reparto entre entidades.
- **Las secuencias deberían tener una segunda versión sin prisa.** La misma cadena de pasos con `maxspan` de horas, aunque genere más ruido y vaya a riesgo en vez de a alerta, cierra el hueco de esperar un minuto.
- **En la red, lo lento se ve mejor que en el equipo.** Un agente que espera entre pasos sigue hablando con su infraestructura. El análisis de balizas y de conexiones raras sobre días, que es lo propio de un NDR, aguanta mejor el ritmo bajo que las reglas de pocos minutos. No lo hemos medido aquí.

# 6. Limitaciones

- **Programación publicada, no desplegada.** Cada organización puede cambiar la programación de ESCU y de Elastic, y muchas lo hacen. Medimos lo que trae el contenido de partida.
- **Sin ingesta ni cola.** No sumamos el retraso de la ingesta, de la aceleración de los modelos de datos ni de la cola de búsquedas, que solo pueden aumentar la espera.
- **Cifras de velocidad ajenas.** La ruptura y la exfiltración vienen de informes de fabricantes, sobre sus propios casos, y no separan a los atacantes que usan agentes de los demás.
- **Modelo simple de ventana.** Tratamos cada acción como un evento de la clave y las ventanas que se solapan con el espaciado W/(N − 1), que es suficiente pero no siempre necesario. Algunas reglas suman bytes o tokens en vez de contar eventos.
- **Detecciones de un solo evento.** Ir despacio no esquiva las reglas que alertan con un único evento; un agente lento sigue tropezando con ellas si su acción coincide.

# 7. Conclusiones

La programación por lotes coloca al SIEM en mal sitio frente a un atacante que usa agentes, por los dos lados. Por el rápido: con la programación por defecto de ESCU la alerta llega antes que la ruptura media solo una de cada tres veces, y las detecciones que pasan por una correlación tardan el doble. Por el lento: las ventanas son de minutos, así que un agente que se limita a unas veinte acciones por hora, o que espera un minuto entre pasos, no llega a los umbrales ni completa las secuencias. Hace falta detección en flujo y prevención en el equipo para la fase rápida, y umbrales y secuencias de horizonte largo, por entidad y por objetivo, para la lenta.

# Reproducibilidad

`experimento/reproducir.sh` descarga las fuentes fijadas (unos 40 MB en `experimento/datos/`, fuera del repositorio) con `descargar.sh` y regenera `resultados.json` con `velocidad.py`, que usa `umbrales.py` (copiado de la nota 2026-016) y comprueba que las muestras revisadas a mano (`muestra_umbrales_revisada.csv` y `muestra_secuencias_revisada.csv`) son las que salen de la semilla. Tarda menos de un minuto y necesita Python 3.11 o posterior con PyYAML, y git 2.36 o posterior. No se ejecuta ninguna regla ni ningún ataque: solo se lee cómo están programadas.

# Uso de IA

El código del experimento y el borrador de la nota se escribieron con ayuda de un asistente de IA (Claude). El autor revisó el método, las cifras y el texto, y es responsable del contenido.

# Referencias

- Anthropic (2025). *Disrupting the first reported AI-orchestrated cyber espionage campaign*. Noviembre de 2025. https://www.anthropic.com/news/disrupting-AI-espionage
- CrowdStrike (2026). *2026 CrowdStrike Global Threat Report*. Nota de prensa, 24 de febrero de 2026. https://www.crowdstrike.com/en-us/press-releases/2026-crowdstrike-global-threat-report/
- Díaz Evans, J. (2026). ¿Se queda corta la detección ante un enjambre de agentes? Fragilidad, umbrales y visibilidad de 8.320 reglas públicas de SIEM y EDR. Nota 2026-016. https://doi.org/10.5281/zenodo.25752555
- Elastic (2026). *detection-rules*. https://github.com/elastic/detection-rules
- Javed, M. y Paxson, V. (2013). Detecting stealthy, distributed SSH brute-forcing. *ACM CCS 2013*.
- Splunk (2026). *Enterprise Security Content Update (security_content)*. https://github.com/splunk/security_content
- Unit 42 (2026). *2026 Unit 42 Global Incident Response Report*. Palo Alto Networks, febrero de 2026. https://www.paloaltonetworks.com/blog/2026/02/unit-42-global-ir-report
