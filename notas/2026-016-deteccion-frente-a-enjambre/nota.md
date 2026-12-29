---
title: "¿Se queda corta la detección ante un enjambre de agentes? Fragilidad, umbrales y visibilidad de 8.320 reglas públicas de SIEM y EDR"
author: "Javier Díaz Evans"
date: "2026-12-29"
lang: es
abstract: |
  Un atacante que usa agentes de IA puede variar cada comando sin coste, repartir el trabajo entre muchas identidades y direcciones, y operar por las API de la nube, del SaaS y de los propios servicios de IA. Esta nota mide qué parte de la detección pública aguanta esas tres cosas. Primero evaluamos 1.547 reglas Sigma de creación de procesos y de PowerShell sobre los eventos que producirían 2.000 pruebas de Atomic Red Team y sobre siete variantes de cada una que conservan lo que hace la prueba. Sin variar nada, una regla de la misma técnica de ATT&CK salta en el 41 % de las pruebas de Windows, el 14 % de las de Linux y el 21 % de las de macOS. En Windows cada variante por separado conserva entre el 82 % y el 99 % de esas detecciones, pero todas juntas solo el 47 %, y en la mitad de las pruebas detectadas basta una sola variante sencilla para perder la regla específica. En Linux y macOS basta con copiar el binario a otra ruta: la regla específica sigue en el 13 % y el 19 % de los casos. En Windows el disfraz se delata a menudo (el 77 % de las pruebas detectadas sigue saltando alguna regla con todas las variantes), sobre todo por las reglas que miran el nombre interno del binario o la línea de PowerShell codificada. Una revisión a mano de 20 pérdidas dio 15 válidas, 2 dudosas y 3 artefactos del generador. Después analizamos 415 reglas de umbral de Splunk ESCU y de Elastic: en el 80 % la cuenta se lleva por una entidad que el atacante puede multiplicar (dirección de origen, identidad o equipo desde el que actúa), con un umbral mediano de 5. Repartidas 100 acciones, 20 agentes bastan para quedar por debajo del umbral en la mitad de esas reglas. En cambio, el 83 % de las 257 reglas de novedad de Elastic se fijan en esas mismas entidades, y ahí cada agente nuevo es un valor nuevo que alertar. Por último, de 8.320 reglas públicas el 71 % necesita telemetría del equipo, el 18 % mira nube, identidad o SaaS, y solo 207 (el 2,5 %) tratan de servicios o agentes de IA, el 81 % creadas en 2026. Esas reglas citan 38 de las 101 técnicas de MITRE ATLAS, y ninguna de las tácticas de reconocimiento, desarrollo de recursos y preparación del ataque. Concluimos que la detección pública no está pensada para un adversario que varía, reparte y no toca el equipo, y que lo que mejor aguanta son las reglas sobre campos que el atacante no controla, las que detectan el propio disfraz y las que agregan por objetivo o por novedad.
---

# 1. Introducción y preguntas

En noviembre de 2025 se describió una campaña de espionaje en la que un modelo de IA, orquestado por los atacantes, ejecutó la mayor parte de las tareas de intrusión, con muchas instancias trabajando en paralelo (Anthropic, 2025). Los trabajos académicos ya habían mostrado agentes que explotan sitios web y vulnerabilidades sin ayuda, y equipos de agentes que se reparten el trabajo (Fang et al., 2024; Zhu et al., 2024). Para quien defiende, eso cambia tres supuestos de la detección. Un agente puede reescribir cada comando sin coste, así que una regla que busca un texto concreto se puede esquivar probando variantes. Un enjambre puede repartir su trabajo entre muchas identidades, direcciones o equipos, así que una regla que cuenta por entidad puede no llegar nunca al umbral. Y un agente que roba un token puede trabajar solo por las API de la nube y del SaaS, donde el EDR no ve nada.

Esta nota mide los tres efectos sobre las reglas públicas que usan los SIEM y los EDR, sin ejecutar ningún ataque:

- **P1.** ¿Siguen saltando las reglas cuando el mismo comando se varía de formas que conservan lo que hace?
- **P2.** ¿Qué parte de las reglas de umbral cuenta por una entidad que el atacante puede multiplicar, y cuántos agentes hacen falta para quedar por debajo?
- **P3.** ¿Qué telemetría miran las reglas públicas, y cuánto cubren de los servicios de IA y de MITRE ATLAS?

# 2. Trabajo relacionado

La ofuscación de la línea de comandos para esquivar firmas es conocida desde hace años: herramientas públicas como Invoke-Obfuscation generan variantes de PowerShell, y el propio formato Sigma tiene un modificador (`windash`) para aceptar guiones y barras en Windows. Javed y Paxson (2013) mostraron que la fuerza bruta distribuida contra SSH, repartida entre muchas direcciones, escapa a los detectores por umbral de cada dirección y se detecta mejor agregando por el objetivo. La nota 2026-009 midió la cobertura de 7.028 reglas públicas sobre las técnicas de ATT&CK de cada sector, sin preguntarse cuánto aguantan. No conocemos una medida publicada que evalúe a escala las reglas Sigma contra variantes de las pruebas de Atomic Red Team, ni que clasifique por su clave de agrupación las reglas de umbral públicas.

# 3. Datos y método

## 3.1 Fuentes

Todas son públicas y están fijadas por commit:

- **SigmaHQ/sigma** (commit 7e5653f). Para P1 usamos las reglas de `rules/` de las categorías `process_creation` y `ps_script` en Windows, Linux y macOS (1.548). Para P3 usamos todas las carpetas `rules*` sin las retiradas (3.807).
- **Atomic Red Team** (commit a0e3f9b). Las definiciones de las pruebas con ejecutor `command_prompt` o `powershell` en Windows y `sh` o `bash` en Linux y macOS: 2.000 combinaciones de prueba y plataforma (1.322 de Windows, 423 de Linux y 255 de macOS). Solo leemos el texto de los comandos.
- **Splunk ESCU** (splunk/security_content, commit f6a6e42): 2.162 detecciones en producción.
- **Elastic detection-rules** (commit ac02ecf): 2.351 reglas en producción.
- **MITRE ATLAS** (atlas-data, commit 779ecb9, versión 5.6.0): 170 técnicas, 101 de ellas de primer nivel.

## 3.2 Eventos sintéticos y variantes (P1)

Para cada prueba construimos los eventos que registraría Sysmon o un EDR: el proceso del intérprete que lanza la prueba, un proceso hijo por cada ejecutable que invoca y, en PowerShell, el bloque de script. Cada evento lleva la imagen, el nombre interno del binario (`OriginalFileName`), la línea de comandos y el proceso padre. Sustituimos los argumentos por sus valores por defecto. Después aplicamos siete variantes que un agente puede producir sin cambiar el efecto:

1. **renombrar**: copiar el binario a otra ruta con otro nombre. En Windows el nombre interno no cambia; en Linux y macOS no hay equivalente en Sigma.
2. **guiones**: cambiar `/opción` por `-opción` y al revés en Windows.
3. **comillas**: poner cada argumento entre comillas en Windows.
4. **espacios**: dos espacios entre argumentos.
5. **ofuscar el lanzador**: escapar con `^` la línea de `cmd`, pasar el script de PowerShell como `-EncodedCommand`, o pasar el de `sh` en base64 a otro `sh`. Los procesos hijos no cambian, porque el intérprete deshace la ofuscación antes de lanzarlos.
6. **ofuscar PowerShell**: insertar un acento grave en el verbo de cada cmdlet (``G`et-Process``). El registro de bloques de script guarda el texto así, sin deshacerlo.
7. **todas**: las seis a la vez.

Evaluamos las reglas con un intérprete propio del lenguaje de detección de Sigma (selecciones, modificadores, comodines y condiciones). Una regla usa un modificador que no implementamos y queda fuera. Cuatro reglas saltan con un comando inocuo porque miran el lanzador de la prueba y no la técnica; las quitamos. Una regla es **específica** si comparte la técnica de ATT&CK (sin subtécnica) con la prueba.

## 3.3 Reglas de umbral y de novedad (P2)

En ESCU buscamos las búsquedas que agregan (`stats`, `tstats`, `transaction`) y luego filtran por un recuento mayor que un número. En Elastic tomamos las reglas de tipo `threshold` y las de ES|QL con `STATS … BY` y un filtro sobre el agregado. Quedan 415 reglas (185 de ESCU y 230 de Elastic). Si una regla tiene varios umbrales, tomamos el mayor. Clasificamos los campos de la clave de agrupación en origen de red, identidad que actúa, equipo donde se actúa, destino o recurso atacado, y otros. En reglas de autenticación fallida el usuario es la cuenta atacada, y fuera del endpoint `dest` es el equipo atacado. Llamamos **multiplicable** a una clave que incluye origen, identidad o equipo del atacante.

Para un enjambre que reparte N acciones a partes iguales entre k valores de la clave, una regla con umbral T no salta si cada parte se queda por debajo, es decir, si k ≥ N/(T−1). Con T = 1 repartir no sirve. Es el mejor caso para el atacante: supone que puede conseguir k identidades, direcciones o equipos, y que todas las acciones caen en la misma ventana.

Las reglas de novedad (`new_terms` de Elastic, 257) alertan la primera vez que aparece un valor de su clave, y las clasificamos igual.

## 3.4 Cobertura (P3)

Asignamos cada regla a un dominio por su fuente de datos: equipo, red, web, nube, identidad, SaaS o IA. Una regla es de **IA** si su nombre o su fuente nombran un servicio o agente de IA (Bedrock, OpenAI, Anthropic, Vertex AI, Copilot, MCP, Ollama…) o si cita una técnica de ATLAS. Contamos las técnicas de ATLAS que cita al menos una regla.

## 3.5 Revisión a mano

Sacamos al azar (semilla 16) 20 pérdidas de detección de P1, es decir, una prueba, una variante sencilla y una regla específica que saltaba en el original y deja de saltar. En cada una comprobamos si la variante conserva lo que hace el comando y si la pérdida ocurriría con eventos reales. Antes hicimos dos rondas de revisión que encontraron cinco fallos del generador (una variante que reordenaba argumentos sin sus valores y cambiaba el comando, procesos hijos que no se extraían dentro de bucles y bloques, el nombre interno de algunos binarios y una ruta de copia que delataba el disfraz por su sitio y no por el disfraz). Los corregimos y retiramos la variante de reordenar. En P2 revisamos dos tandas de 20 reglas de umbral (semillas 16 y 161) contra su texto.

# 4. Resultados

## 4.1 ¿Aguantan las reglas una variante? (P1)

| Pruebas de Atomic | Windows (1.322) | Linux (423) | macOS (255) |
| --- | --- | --- | --- |
| Con regla específica en el original | **40,6 %** | **14,2 %** | **20,8 %** |
| Con alguna regla (sin las del lanzador) | 66,0 % | 61,0 % | 42,0 % |
| Basta una variante sencilla para perder la específica | **48,6 %** | **95,0 %** | **84,9 %** |

Proporción de pruebas con regla específica en las que esta sigue saltando:

| Variante | Windows | Linux | macOS |
| --- | --- | --- | --- |
| espacios | 99,3 % | 100 % | 100 % |
| guiones | 93,9 % | — | — |
| renombrar | 91,2 % | **13,3 %** | **18,9 %** |
| ofuscar el lanzador | 89,6 % | 91,7 % | 96,2 % |
| comillas | 84,4 % | — | — |
| ofuscar PowerShell | 82,3 % | — | — |
| **todas** | **47,3 %** | **3,3 %** | **11,3 %** |

Cada variante por separado hace poco daño en Windows, pero se acumulan: con todas a la vez se pierde más de la mitad. En Linux y macOS basta con copiar el binario, porque las reglas solo pueden mirar la ruta.

De las 409 reglas específicas que saltan alguna vez, el 26 % sigue saltando con todas las variantes en todas sus pruebas. Lo que las distingue es el campo que miran: el 63 % de las que aguantan usa `OriginalFileName`, frente al 27 % de las que caen siempre. El bloque de script de PowerShell también ayuda contra la línea codificada, pero no contra el acento grave.

**El disfraz se delata en Windows.** Con todas las variantes, el 77 % de las pruebas de Windows que saltaban alguna regla sigue saltando alguna, y en 262 lo hace solo por reglas que no saltaban en el original: la línea de PowerShell codificada y el binario con un nombre distinto de su nombre interno. En Linux y macOS no pasa (5 pruebas y ninguna).

**Revisión a mano.** De las 20 pérdidas, 15 son válidas, 2 dudosas (no comprobamos que `odbcconf` acepte el modificador entre comillas ni que DISM acepte guiones) y 3 son artefactos del generador: un acento grave dentro de una ruta entre comillas, unas comillas que parten una cadena con comillas escapadas, y un proceso hijo lanzado desde una variable que el generador no resuelve. Las pérdidas de la tabla pueden estar sobrestimadas hasta en una cuarta parte.

## 4.2 Umbrales: lo que cuenta el atacante (P2)

| Clave de las 415 reglas de umbral | Reglas | % |
| --- | --- | --- |
| Identidad que actúa | 121 | 29,2 % |
| Origen y destino a la vez | 82 | 19,8 % |
| Origen de red | 78 | 18,8 % |
| Equipo donde se actúa | 53 | 12,8 % |
| **Multiplicable por el atacante** | **334** | **80,5 %** |
| Destino o recurso atacado | 33 | 8,0 % |
| Objeto de riesgo (agregación de alertas) | 14 | 3,4 % |
| Sin clave | 7 | 1,7 % |
| Otros | 27 | 6,5 % |

El umbral mediano es 5 (cuartiles 2 y 20), y el 5,5 % de las reglas alerta desde la primera acción. En las 334 reglas multiplicables, esto es lo que hace falta para que ninguna parte llegue al umbral:

| Acciones de la campaña | Agentes (mediana) | Escapa con 5 agentes | Con 20 | Con 100 |
| --- | --- | --- | --- | --- |
| 10 | 2 | 78,7 % | 95,2 % | 95,2 % |
| 100 | 20 | 24,3 % | 54,2 % | 95,2 % |
| 1.000 | 200 | 3,0 % | 10,5 % | 34,7 % |

El 4,8 % no se puede esquivar repartiendo, porque alerta desde la primera acción. Con 10 acciones, un solo agente ya queda por debajo del umbral en el 35 % de las reglas.

La otra cara son las **reglas de novedad**. El 83 % de las 257 reglas `new_terms` de Elastic se fijan en una identidad, origen o equipo del atacante, y ahí repartir empeora las cosas para él: cada agente con una dirección o una identidad nueva es un valor nuevo. Solo las esquiva un enjambre que reutiliza identidades y orígenes ya vistos. Lo mismo pasa con las reglas que cuentan orígenes distintos contra un mismo objetivo, como la de pulverización de contraseñas sobre una cuenta.

**Revisión a mano.** En las dos tandas el clasificador acertó la clase en 15 de 20, y si la clave es o no del atacante en 16 y 18 de 20. Corregimos los fallos de la primera tanda antes de la segunda, y los de la segunda después (tres nombres de campo). Los errores que quedaban iban casi siempre hacia «otros», es decir, hacia subestimar las claves multiplicables.

## 4.3 Qué miran las reglas (P3)

| Dominio | Sigma (3.807) | ESCU (2.162) | Elastic (2.351) | Total (8.320) |
| --- | --- | --- | --- | --- |
| Equipo (procesos, ficheros, registro) | 84,6 % | 71,5 % | 49,2 % | **71,2 %** |
| Nube | 3,6 % | 10,0 % | 19,7 % | 9,8 % |
| Identidad | 3,1 % | 5,2 % | 9,4 % | 5,4 % |
| Red | 3,5 % | 4,0 % | 3,1 % | 3,5 % |
| SaaS | 1,3 % | 3,0 % | 5,1 % | 2,8 % |
| Web | 2,4 % | 4,6 % | — | 2,3 % |
| **Servicios y agentes de IA** | **0,1 %** | **1,7 %** | **7,2 %** | **2,5 %** |

Siete de cada diez reglas necesitan telemetría del equipo. Un agente que trabaja con un token robado por las API de la nube, del SaaS o de los servicios de IA queda frente a una de cada cinco.

Las 207 reglas de IA son nuevas y casi todas de un solo proyecto: 10 son de 2024, 30 de 2025 y 167 de 2026, y 169 son de Elastic. Miran el uso de los servicios (invocaciones a modelos desde muchos países, filtros de contenido desactivados, claves de API creadas, conversaciones con credenciales, inyección de prompt detectada por la propia plataforma) más que la actividad de un agente atacante.

**ATLAS.** 139 reglas citan técnicas de ATLAS (138 de Elastic). Cubren 38 de las 101 técnicas de primer nivel (37,6 %); las más citadas son cuentas válidas, invocación de herramientas de un agente, inyección de prompt y jailbreak. Ninguna regla cita técnicas de reconocimiento (8), desarrollo de recursos (13) ni preparación del ataque a un modelo (6), que en su mayoría ocurren fuera de la red de la víctima. De las 73 técnicas sin equivalente en ATT&CK, que son lo propio de ATLAS, 30 tienen alguna regla. Dos identificadores citados no están todavía en la versión 5.6.0.

# 5. Implicaciones para detectar a un adversario que usa agentes

1. **Detectar por campos que el atacante no controla.** Las reglas que aguantan miran el nombre interno del binario y el bloque de script, no la línea de comandos literal. En Linux y macOS hace falta una identidad del fichero (hash, firma, inodo) que Sigma no recoge en la creación de procesos.
2. **Detectar el disfraz.** En Windows, la propia ofuscación es una señal fuerte: PowerShell codificado, binarios con un nombre distinto del interno, escapes de `cmd`. Un agente que varía para esquivar una regla cae en otra si existen estas reglas.
3. **Contar por objetivo y por campaña, no por origen.** Cuatro de cada cinco reglas de umbral cuentan por algo que un enjambre multiplica. Agregar por la cuenta, el equipo o el recurso atacado, agrupar orígenes que se comportan igual y mirar la novedad convierte el reparto en una señal en lugar de un escondite (Javed y Paxson, 2013).
4. **Llevar la detección a donde trabaja el agente.** Con un 71 % de reglas de equipo, la detección pública ve poco de lo que hace un agente con un token. Los registros de auditoría de la nube, del SaaS y de los servicios de IA (incluidas las llamadas a herramientas de los agentes propios) son la telemetría que falta, y las reglas que existen para ellos tienen menos de un año.

# 6. Limitaciones

- **Eventos sintéticos.** No ejecutamos las pruebas. Los eventos reales llevan campos que no generamos (hash, firma, usuario real, relaciones entre procesos más profundas), y algunos comandos no lanzan los procesos que suponemos. La revisión encontró un 15 % de artefactos y un 10 % de casos dudosos.
- **Solo reglas públicas.** Los EDR comerciales detectan también por comportamiento, por modelos y por reglas propias que no se publican. Esta nota mide la detección pública que usan los SIEM y que se reutiliza en muchos SOC, no la de un producto.
- **Variantes limitadas.** Un agente puede hacer mucho más (otros binarios, otras API, código propio). Las siete variantes son un mínimo, no un techo.
- **Evaluador propio.** Implementa el subconjunto de Sigma que usan esas reglas; deja fuera las correlaciones y los modificadores de red.
- **Reparto ideal.** El cálculo de P2 supone que el atacante consigue k identidades, direcciones o equipos y reparte a partes iguales en la misma ventana. No mide lo que cuestan esas k entidades, que es muy distinto para direcciones (baratas) que para identidades o equipos comprometidos.
- **Clasificación por nombres de campo.** La clave y el dominio se deducen del nombre de los campos y de la ruta de la regla; la revisión estima un error del 10 % al 20 %.
- **ATLAS por etiquetas.** Solo contamos las reglas que citan ATLAS; otras pueden cubrir una técnica sin decirlo.

# 7. Conclusiones

La detección pública se queda corta ante un enjambre de agentes en tres sitios. Las reglas de procesos dependen del texto literal: en Windows aguantan una variante pero no la suma de varias, y en Linux y macOS ni siquiera aguantan que se copie el binario. Las reglas de umbral cuentan casi siempre por una entidad que el atacante multiplica, y una veintena de agentes basta para esconder 100 acciones de la mitad de ellas. Y siete de cada diez reglas miran el equipo, mientras que un agente con un token puede no tocarlo nunca. Lo que mejor aguanta ya existe: reglas sobre el nombre interno y el bloque de script, reglas que delatan el disfraz, reglas de novedad y agregaciones por objetivo. Falta llevarlas a la nube, al SaaS y a los servicios de IA, donde las reglas son pocas y recientes.

# Reproducibilidad

`experimento/reproducir.sh` descarga las fuentes fijadas (unos 80 MB en `experimento/datos/`, fuera del repositorio) con `descargar.sh`, genera los eventos y evalúa las reglas con `parte1.py` (que usa `atomicos.py` y `sigma_eval.py`), comprueba con `muestra.py` que las muestras revisadas salen iguales y regenera `resultados.json` con `analisis.py` (que usa `umbrales.py` y `cobertura.py`). Tarda unos 5 minutos y necesita Python 3.11 o posterior con PyYAML, y git 2.36 o posterior. La revisión a mano está en `muestra_perdidas_revisada.csv` y `muestra_umbrales_revisada.csv`. No se ejecuta ninguna prueba ni ningún ataque: solo se lee el texto de las pruebas y de las reglas.

# Uso de IA

El código del experimento y el borrador de la nota se escribieron con ayuda de un asistente de IA (Claude). El autor revisó el método, las cifras y el texto, y es responsable del contenido.

# Referencias

- Anthropic (2025). *Disrupting the first reported AI-orchestrated cyber espionage campaign*. Noviembre de 2025. https://www.anthropic.com/news/disrupting-AI-espionage
- Díaz Evans, J. (2026). ¿Tiene cada sector sus propios huecos de detección? Cobertura de 7.028 reglas públicas sobre las técnicas de los grupos de ATT&CK que atacan cada sector. Nota 2026-009. https://doi.org/10.5281/zenodo.25287488
- Elastic (2026). *detection-rules*. https://github.com/elastic/detection-rules
- Fang, R., Bindu, R., Gupta, A., Zhan, Q. y Kang, D. (2024). LLM agents can autonomously hack websites. arXiv:2402.06664.
- Javed, M. y Paxson, V. (2013). Detecting stealthy, distributed SSH brute-forcing. *ACM CCS 2013*.
- MITRE (2026). *ATLAS: Adversarial Threat Landscape for Artificial-Intelligence Systems*, versión 5.6.0. https://github.com/mitre-atlas/atlas-data
- Red Canary (2026). *Atomic Red Team*. https://github.com/redcanaryco/atomic-red-team
- SigmaHQ (2026). *Sigma rules*. https://github.com/SigmaHQ/sigma
- Splunk (2026). *Enterprise Security Content Update (security_content)*. https://github.com/splunk/security_content
- Zhu, Y., Kellermann, A., Gupta, A., Li, P., Fang, R., Bindu, R. y Kang, D. (2024). Teams of LLM agents can exploit zero-day vulnerabilities. arXiv:2406.01637.
