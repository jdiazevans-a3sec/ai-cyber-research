---
title: "Cuando el fallo parece un «no hay nada»: qué recibe un agente si su herramienta falla, y un contrato de salida que lo distingue"
author: "Javier Díaz Evans"
date: "2026-12-23"
lang: es
abstract: |
  Un agente de seguridad que consulta un SIEM o un EDR y no encuentra nada suele concluir que no hay nada: cierra la alerta, descarta el indicador o da el equipo por limpio. Esa conclusión solo vale si la consulta se hizo entera. Esta nota mide qué recibe el modelo cuando la herramienta falla, sin ningún modelo de por medio. Un servidor MCP sintético responde de ocho maneras: con resultados, vacío real, excepción, error devuelto como texto, vacío por falta de permiso, tiempo agotado, resultado truncado y error en un campo. Capturamos lo que seis clientes públicos entregarían al modelo (el SDK de MCP, LangChain, OpenAI Agents, Pydantic AI, LlamaIndex y smolagents), con su configuración por defecto. Solo tres llevan una marca de error, y solo para la excepción. El vacío por permiso y el resultado truncado llegan con la misma forma que un éxito en los seis. Cuatro clientes esperan 45 segundos o más a una herramienta colgada. Un lector que solo concluye «no hay nada» si no hay marca de error ni resultados toma por ausencia entre 3 y 5 de los 6 fallos, según el cliente. Detectar el fallo por las palabras tampoco sirve en seguridad: en los registros públicos de OpenSSH de Loghub, el 100 % de las páginas de diez líneas contiene «failed», «error» o «invalid» como dato legítimo. Proponemos un contrato de salida, «salida/1»: un sobre con estado (ok, vacío, parcial, error, no medible), motivo de una lista cerrada y cobertura, con una regla para el anfitrión: solo se afirma la ausencia si el estado es «vacío». El sobre llega intacto por los seis clientes, ningún fallo se lee como ausencia y el tiempo agotado se resuelve en 2 segundos. En una simulación de triaje con un 5 % de consultas fallidas, el 15 % de los cierres «sin evidencia» se apoya en un fallo si el cliente solo pasa texto, el 9 % si respeta la marca de error y ninguno con el contrato. A cambio, las escaladas suben del 17 % al 29 % de las alertas, y esa carga mide la salud de las herramientas.
---

# 1. Introducción y preguntas

En un SOC, «no hay nada» es una conclusión que pesa. Un agente de triaje que consulta los inicios de sesión de un usuario, los procesos de un equipo y las conexiones de una IP, y no encuentra nada en ninguna de las tres, cierra la alerta como benigna. Esa ausencia solo es evidencia si las tres consultas se hicieron enteras: con permiso sobre los índices correctos, sin cortar por tiempo y sin truncar los resultados. Si una falló y el fallo llegó al agente con la forma de una lista vacía, el cierre no tiene fundamento, aunque el registro de la decisión diga «consultado SIEM, sin resultados».

El problema no es nuevo en los sistemas distribuidos: es la distinción entre «no existe» y «no lo sé». Pero los agentes de IA lo agravan, porque la respuesta de la herramienta la interpreta un modelo de lenguaje a partir de lo que el marco de agentes le entrega. Esta nota responde a cuatro preguntas:

1. **Qué llega.** Cuando una herramienta falla de las maneras habituales, ¿qué entrega cada cliente público al modelo? ¿Se distingue del éxito?
2. **Palabras.** ¿Sirve buscar palabras como «error» o «failed» en la respuesta para detectar el fallo?
3. **Contrato.** ¿Qué tiene que llevar la salida de una herramienta para que la ausencia sea demostrable, y sobrevive a los clientes existentes?
4. **Efecto.** En un triaje, ¿cuántos cierres «sin evidencia» se apoyan en un fallo con cada forma de leer, y cuánto cuesta evitarlo?

# 2. Trabajo relacionado

La especificación del Model Context Protocol (MCP, revisión 2025-11-25) separa dos clases de error: los de protocolo, que viajan como errores JSON-RPC, y los de ejecución, que se devuelven como resultado con `isError: true` para que el modelo pueda corregirse. Dice que los clientes *deberían* entregar los segundos al modelo y aplicar tiempos de espera, y permite declarar un `outputSchema` para los resultados estructurados. No define resultados parciales, cobertura ni la diferencia entre «vacío» y «no medible». En las API de los proveedores de modelos, el bloque `tool_result` de Anthropic tiene un campo `is_error`. La salida de función de OpenAI es solo texto.

Desde la seguridad, la salida de las herramientas se ha estudiado sobre todo como vía de ataque: la inyección indirecta de instrucciones (Greshake et al., 2023) y lo que después se ha llamado *promptware* (Nassi et al., 2025) muestran que el texto que devuelve una herramienta puede gobernar al agente. Un contrato de salida con campos cerrados reduce ese canal, pero esta nota se centra en el otro riesgo: que la salida diga la verdad en un formato que se lee mal. El principio de diseño es antiguo: ante la duda, fallar cerrado (*fail-safe defaults*, Saltzer y Schroeder, 1975). Loghub (Zhu et al., 2023) es la colección pública de registros que usamos para medir el vocabulario de los datos de seguridad. No conocemos trabajos que midan qué entregan los marcos de agentes al modelo cuando una herramienta falla ni que propongan un contrato que haga demostrable la ausencia.

# 3. Método

## 3.1 Un servidor con ocho respuestas

Escribimos un servidor MCP sintético con el SDK oficial de Python. Tiene ocho herramientas de búsqueda sobre un SIEM ficticio, una por caso:

| Caso | Qué pasa en el servidor |
| --- | --- |
| con resultados | devuelve dos eventos |
| vacío real | la búsqueda se hace entera y no hay nada: `[]` |
| excepción | la herramienta lanza una excepción (un 403 del proveedor); el SDK responde con `isError: true` |
| error como texto | la herramienta captura el 403 y devuelve «Error: upstream HTTP 403 Forbidden» como resultado normal |
| vacío por permiso | el índice no está permitido y el filtro devuelve `[]` sin avisar |
| tiempo agotado | el proveedor tarda 45 s |
| truncado | hay 5.000 coincidencias y se devuelven dos, sin marca |
| error en campo | devuelve `{"resultados": [], "error": "rate_limited"}` |

Los seis últimos son fallos. Ninguno es exótico: son las formas en que fallan los conectores reales cuando cambian las credenciales, los permisos o la carga del proveedor.

## 3.2 Seis clientes, configuración por defecto

Conectamos el servidor por stdio a seis clientes públicos, con las versiones fijadas en el experimento: el SDK de MCP para Python 1.30.0, `langchain-mcp-adapters` 0.3.2, OpenAI Agents SDK 0.29.0, Pydantic AI 2.84.0, `llama-index-tools-mcp` 0.4.8 y smolagents 1.26.1. Para cada caso capturamos el objeto que el cliente pondría en la conversación del modelo, si lleva una marca de error explícita y cuánto tarda. No hay ningún modelo en el bucle: medimos la entrada del modelo, no su respuesta.

## 3.3 Dos lectores

Para traducir lo que llega a una decisión usamos dos lectores deterministas. El **literal** concluye «no hay nada» si no hay marca de error y no se puede extraer ningún resultado. El **del contrato** solo concluye «no hay nada» si llega un sobre «salida/1» válido con estado «vacío». Cualquier otra cosa, incluido un sobre ausente o mal formado, es «no medible».

## 3.4 Registros públicos

Para la pregunta de las palabras usamos las 16 muestras de 2.000 líneas de Loghub (commit dd61d09). Medimos, por conjunto, qué proporción de líneas, y de páginas de diez líneas seguidas, casa con dos detectores: uno amplio (error, failed, failure, denied, forbidden, unauthorized, refused, timeout, exception, invalid) y otro que solo mira si el mensaje *empieza* por error, failed, failure o exception, que es como empieza el texto de error de una herramienta.

## 3.5 Simulación de triaje

Cada alerta se investiga con tres consultas. Una alerta maliciosa (el 5 %) deja rastro en cada consulta que funciona con probabilidad 0,5, y una benigna da ruido con probabilidad 0,05. Cada consulta falla con probabilidad *f* (1 %, 5 %, 10 % o 20 %), repartida entre los seis modos: excepción 30 %, tiempo agotado 15 %, error como texto 15 %, vacío por permiso 15 %, error en campo 15 % y truncado 10 %. Un truncado oculta el rastro la mitad de las veces. El agente cierra como benigna si ninguna consulta muestra nada y, si no, escala. Comparamos cuatro regímenes de lectura, tomados de la medición de los clientes: solo texto, respeto de la marca de error, marca más detector de palabras, y contrato. Son 200.000 alertas por configuración, con la semilla 20261223.

# 4. Resultados

## 4.1 Qué recibe el modelo

| Caso | SDK de MCP | LangChain | OpenAI Agents | Pydantic AI | LlamaIndex | smolagents |
| --- | --- | --- | --- | --- | --- | --- |
| excepción | marca | marca (`status=error`) | solo texto | marca (reintento) | texto (repr con `isError=True`) | solo texto |
| error como texto | texto | texto | texto | texto | texto | texto |
| vacío por permiso | como éxito | como éxito | como éxito | como éxito | como éxito | como éxito |
| tiempo agotado | espera 45 s | espera 45 s | mensaje genérico a los 5 s | espera 45 s (límite de 300 s) | excepción al anfitrión a los 30 s | espera 45 s |
| truncado | como éxito | como éxito | como éxito | como éxito | como éxito | como éxito |
| error en campo | como dato | como dato | como dato | como dato | como dato | como dato |

Tres observaciones:

- **La marca de error es la excepción, no la regla.** Solo tres clientes llevan `isError` hasta el modelo, y solo en el caso que el servidor marcó. OpenAI Agents, LlamaIndex y smolagents lo convierten en texto. Además, aunque el cliente conserve la marca, solo llega al modelo si la API del proveedor la tiene: el `is_error` de Anthropic sí, la salida de función de OpenAI no.
- **Dos fallos son invisibles por construcción.** El vacío por permiso y el truncado no tienen ninguna forma de distinguirse en el protocolo: el servidor no dijo nada y ningún cliente puede inventarlo.
- **El tiempo de espera casi nunca está puesto.** La especificación pide a los clientes que limiten el tiempo de las llamadas. Por defecto, cuatro de los seis esperan los 45 segundos completos (Pydantic AI tiene un límite, pero de 300 s). OpenAI Agents corta a los 5 s, pero entrega al modelo un mensaje genérico, «An error occurred while running the tool.», sin decir qué falló. LlamaIndex lanza la excepción al código anfitrión.

Con el lector literal, los fallos que se leen como «no hay nada» son:

| Cliente | Fallos leídos como ausencia (de 6) |
| --- | --- |
| SDK de MCP | 3 |
| LangChain | 3 |
| Pydantic AI | 3 |
| LlamaIndex | 4 |
| smolagents | 4 |
| OpenAI Agents | 5 |

En los seis clientes, el error como texto, el vacío por permiso y el error en campo se leen como ausencia. El truncado se lee como evidencia completa.

## 4.2 Las palabras de error son datos en seguridad

| Conjunto | Líneas con palabra de error | Páginas de 10 con alguna | Páginas con un mensaje que empieza por error/failed |
| --- | --- | --- | --- |
| OpenSSH | 70 % | 100 % | 99,5 % |
| Apache | 30 % | 95 % | 0 % |
| Zookeeper | 24 % | 91 % | 0 % |
| BGL | 29 % | 60 % | 16 % |
| Hadoop | 25 % | 59 % | 57 % |
| Mac | 14 % | 59 % | 8 % |
| Linux | 27 % | 51 % | 0,5 % |
| Windows | 13 % | 42 % | 1 % |

En 7 de los 16 conjuntos, la mitad o más de las páginas de resultados contiene una palabra de error como dato legítimo. En los registros de autenticación es casi siempre: «Failed password for invalid user» es exactamente lo que un analista busca. Un anfitrión, o un modelo, que trate «la respuesta habla de errores» como «la herramienta falló» tomará la evidencia por un fallo. Uno que no lo haga tomará el fallo por dato. Las palabras no separan las dos cosas, y en seguridad menos que en ningún otro sitio.

## 4.3 El contrato «salida/1»

Toda herramienta responde con un sobre:

```json
{"contrato": "salida/1",
 "estado": "ok | vacio | parcial | error | no_medible",
 "motivo": null | "permiso | tiempo_agotado | limite | proveedor | cuota | sin_fuente | argumentos",
 "cobertura": {"fuentes_consultadas": [...], "fuentes_omitidas": [...], "devueltos": 2, "total": 5000},
 "resultados": [...]}
```

Con cinco invariantes que valida el anfitrión:

1. «vacío» exige cero resultados, ninguna fuente omitida y total cero. Es la única forma de afirmar la ausencia.
2. «ok» exige resultados, ninguna fuente omitida y que lo devuelto sea el total.
3. «parcial», «error» y «no medible» exigen un motivo de la lista cerrada. El texto libre del proveedor no viaja al modelo, lo que de paso cierra un canal de inyección.
4. Lo devuelto cuadra con el número de resultados.
5. Un sobre ausente o inválido cuenta como «no medible»: se falla cerrado.

Además, el servidor impone su propio plazo al proveedor (2 s en el experimento) y devuelve «error / tiempo_agotado» en lugar de colgarse. El tiempo de espera del cliente queda como red de seguridad.

Repetimos la medición con el servidor respondiendo con el contrato. El sobre llega intacto por los seis clientes, porque viaja como contenido de texto, que todos entregan. Con el lector del contrato, **ningún fallo se lee como ausencia en ninguno de los seis**. El vacío real se sigue leyendo como ausencia, el truncado llega como «evidencia parcial» y el tiempo agotado se resuelve en 2 segundos en todos los clientes, frente a 5–45 sin contrato.

## 4.4 Efecto en el triaje

Por cada 10.000 alertas. Sin ningún fallo, se cierran 8.203 y quedan cerradas por error 59,6 maliciosas, por las que no dejan rastro en ninguna consulta.

| Fallo por consulta | Lectura | Cierres con un fallo detrás | Maliciosas cerradas | Escaladas | Escaladas sin evidencia a la vista |
| --- | --- | --- | --- | --- | --- |
| 1 % | solo texto | 3,1 % | 62 | 1.781 | 0 |
| 1 % | marca de error | 1,7 % | 61 | 1.896 | 115 |
| 1 % | contrato | 0 % | 59 | 2.037 | 256 |
| 5 % | solo texto | 15,0 % | 76 | 1.707 | 0 |
| 5 % | marca de error | 8,6 % | 67 | 2.283 | 577 |
| 5 % | marca + palabras (Linux) | 4,0 % | 59 | 2.659 | 1.718 |
| 5 % | contrato | 0 % | 57 | 2.949 | 1.243 |
| 10 % | solo texto | 28,2 % | 82 | 1.650 | 0 |
| 10 % | marca de error | 16,9 % | 63 | 2.780 | 1.131 |
| 10 % | contrato | 0 % | 45 | 4.002 | 2.352 |
| 20 % | solo texto | 50,2 % | 102 | 1.497 | 0 |
| 20 % | marca de error | 33,0 % | 62 | 3.686 | 2.190 |
| 20 % | contrato | 0 % | 31 | 5.768 | 4.272 |

Con un 5 % de consultas fallidas, uno de cada siete cierres de un cliente que solo pasa texto descansa en una consulta que no se hizo, y las maliciosas cerradas suben un 28 % sobre la referencia. Respetar la marca de error lo reduce a la mitad, pero no lo elimina, porque tres de los seis modos no llevan marca. El detector de palabras baja los cierres sin fundamento al 4 %, pero con registros como los de Linux convierte la evidencia real en «fallo de herramienta»: 1.718 escaladas por cada 10.000 llegan sin evidencia a la vista. Con registros como los de OpenSSH, son prácticamente todas. Con el contrato no queda ningún cierre sin fundamento, y las maliciosas cerradas bajan incluso de la referencia, porque una consulta no medible escala la alerta en lugar de cerrarla.

El precio es visible. Con un 5 % de fallos, las escaladas pasan de 1.707 a 2.949 por cada 10.000, y 1.243 de ellas llegan al analista solo porque una herramienta no respondió. Esa carga no es un defecto del contrato: es el coste real de unas herramientas que fallan, que antes se pagaba en cierres sin fundamento que nadie veía. Contada por motivo, es el mejor indicador de salud de los conectores.

# 5. Recomendaciones

1. **En el servidor, el estado de la consulta forma parte de la respuesta.** Toda herramienta de lectura declara si la búsqueda fue completa, parcial, fallida o no medible, con un motivo de una lista cerrada y la cobertura (qué fuentes se consultaron y cuáles no). El vacío por permiso y el truncado solo los puede declarar el servidor.
2. **En el anfitrión, la ausencia se demuestra.** El agente solo puede afirmar «no hay nada» con estado «vacío». Todo lo demás, incluido un sobre que no valida, es «no medible» y se escala o se reintenta. El registro de la decisión guarda el estado de cada consulta, no solo su resultado.
3. **Plazos en los dos lados.** El servidor limita su espera al proveedor y lo dice. El cliente pone su propio tiempo de espera, porque cuatro de los seis no lo traen.
4. **No detectar fallos por palabras.** En datos de seguridad, «failed» y «denied» son la evidencia.
5. **Medir la carga «no medible» por herramienta y motivo.** Es el síntoma de credenciales caducadas, permisos retirados y cuotas agotadas, que de otro modo solo se ve como una caída silenciosa de detecciones.
6. **En MCP, el contrato cabe hoy.** Se puede declarar como `outputSchema` y marcar `isError: true` en los estados «error» y «no medible», para los clientes que conservan la marca. Extender el protocolo con un estado de cobertura estándar haría innecesario el sobre.

# 6. Limitaciones

- **Sin modelo en el bucle.** Medimos lo que el modelo recibe, no cómo lo interpreta. Un modelo puede leer «Error: 403» como fallo, aunque §4.2 muestra que fiarse de las palabras tiene un coste alto en datos de seguridad. Evaluar modelos con estas mismas ocho respuestas es el siguiente paso.
- **Configuración por defecto.** Todos los clientes permiten configurar tiempos de espera y funciones de error. Medimos lo que sale sin tocar nada, que es lo más frecuente en un primer despliegue.
- **Versiones.** Los clientes cambian rápido. Las versiones están fijadas en `requisitos-a.txt` y `requisitos-b.txt`, y otras versiones pueden comportarse de forma distinta.
- **Simulación.** Las tasas de rastro, ruido y fallo son supuestos, y el reparto entre modos es una elección. Los órdenes de magnitud son estables al variarlos, pero las cifras exactas no son de ningún entorno real.
- **Un lector literal.** Es una cota: un anfitrión más cuidadoso puede reconocer el error en campo, pero no el vacío por permiso ni el truncado, que no dejan rastro.

# 7. Conclusiones

En los clientes MCP públicos más usados, la mayoría de los fallos de una herramienta llega al modelo con la misma forma que «no hay nada» o que un dato. Solo la excepción lleva marca, y solo en la mitad de los clientes. El vacío por falta de permiso y el resultado truncado son invisibles en el protocolo. Buscar palabras de error no lo arregla, porque en seguridad esas palabras son la evidencia. Un contrato de salida con estado, motivo y cobertura, y una regla que solo admite la ausencia con estado «vacío», elimina los cierres sin fundamento en la simulación. Funciona hoy con los seis clientes, sin cambiar ninguno. El precio son más escaladas, y esas escaladas dicen exactamente qué herramienta está fallando.

# Reproducibilidad

`experimento/reproducir.sh` crea dos entornos con las versiones fijadas (los clientes piden versiones incompatibles del SDK de MCP), lanza el servidor sintético contra los seis clientes con y sin contrato (`sondear.py`), aplica los lectores (`lectura.py`), descarga Loghub y cuenta las palabras (`registros.py`), y simula el triaje (`simular.py`, solo biblioteca estándar). Tarda unos 8 minutos, porque varios clientes esperan los 45 s del tiempo agotado. Los tiempos medidos varían unas décimas entre ejecuciones; las lecturas, los recuentos y la simulación salen idénticos. De Loghub solo se publican recuentos.

# Uso de IA

El código del experimento y el borrador de la nota se escribieron con ayuda de un asistente de IA (Claude). El autor revisó el método, las cifras y el texto, y es responsable del contenido.

# Referencias

- Anthropic (2026). *Tool use: tool_result content blocks* (campo `is_error`). Documentación de la API de Messages.
- Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T. y Fritz, M. (2023). Not what you've signed up for: compromising real-world LLM-integrated applications with indirect prompt injection. *AISec '23*. arXiv:2302.12173.
- Model Context Protocol (2025). *Specification, revision 2025-11-25: Tools* (gestión de errores, `isError`, `outputSchema`). https://modelcontextprotocol.io/specification/2025-11-25/server/tools
- Nassi, B., Cohen, S. y Yair, O. (2025). Invitation is all you need! Promptware attacks against LLM-powered assistants in production are practical and dangerous. arXiv:2508.12175.
- Saltzer, J. H. y Schroeder, M. D. (1975). The protection of information in computer systems. *Proceedings of the IEEE*, 63(9), 1278–1308.
- Zhu, J., He, S., He, P., Liu, J. y Lyu, M. R. (2023). Loghub: a large collection of system log datasets for AI-driven log analytics. *ISSRE 2023*. https://github.com/logpai/loghub
