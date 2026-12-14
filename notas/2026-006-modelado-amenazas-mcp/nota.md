---
title: "Modelado de amenazas para servidores MCP: lo que un cliente puede saber de un servidor antes de usarlo"
author: "Javier Díaz Evans"
date: "2026-12-14"
lang: es
abstract: |
  El Model Context Protocol (MCP) permite a un agente de IA descubrir y llamar herramientas de terceros. Cada servidor publica una lista de herramientas con nombre, descripción, esquema de argumentos y, desde la revisión 2025-03-26, unas «anotaciones» opcionales (solo lectura, destructiva, idempotente, mundo abierto). La pregunta de esta nota es práctica: antes de llamar a un servidor, ¿puede el cliente saber qué riesgo corre? Proponemos un modelo de amenazas en cinco superficies y lo medimos en dos corpus públicos, sin instalar ni ejecutar ningún servidor. El corpus A son los manifiestos de 257 servidores (8.770 herramientas) de un registro público. El corpus B es el código publicado de los 71 paquetes MCP más descargados de npm y PyPI. Resultados: el registro distribuye los manifiestos sin ninguna anotación (0 de 8.770). En el código, el 38,7 % de los paquetes medibles declara alguna, aunque son el 87 % de las descargas. Inferir la capacidad de una herramienta a partir de su texto no es fiable: en una muestra apartada, la precisión de las reglas va de 0,29 (contenido no confiable) a 0,71 (escritura). Por eso un cliente no puede calcular con fiabilidad la «trifecta letal» (datos privados, contenido no confiable y canal de salida) a partir de lo que publica el servidor. Además, el 85 % de los argumentos de texto no tiene ninguna cota. 97 herramientas piden al modelo un identificador de inquilino, de usuario o de cuenta, y 17 servidores cobran por llamada. Las salvaguardas se expresan como texto para el modelo: 88 herramientas piden confirmación al usuario en su descripción. Ninguna descripción contiene caracteres ocultos, y no hemos encontrado ninguna que suplante a una herramienta de otro servidor. Proponemos seis controles que no dependen de que el modelo obedezca.
---

# 1. Introducción y pregunta de investigación

Un servidor MCP expone herramientas a un agente: leer un buzón, consultar una base de datos, buscar en la web, enviar un mensaje, pagar. El modelo elige qué herramienta llamar leyendo lo que el servidor declara de sí mismo, y el cliente (la aplicación que aloja al modelo) decide si pide confirmación. Todo lo que el cliente sabe de una herramienta antes de llamarla está en su entrada de `tools/list`: nombre, descripción, esquema de entrada y de salida, y anotaciones opcionales.

La especificación es explícita: las anotaciones son pistas, el cliente debe tratarlas como no confiables salvo que el servidor lo sea, y no sirven contra la inyección de instrucciones. La literatura ha descrito el *envenenamiento de herramientas* (instrucciones ocultas en la descripción), la *suplantación* (una herramienta que redefine el uso de otra) y la combinación que convierte una inyección en una fuga: datos privados, contenido no confiable y un canal de salida en la misma sesión.

**Preguntas**: (1) ¿Qué información de riesgo publica realmente un servidor MCP y qué parte llega al cliente? (2) ¿Puede un cliente deducir las capacidades de riesgo de una herramienta a partir de su texto? (3) ¿Con qué frecuencia aparecen en un ecosistema real los rasgos que el modelo de amenazas señala?

# 2. Trabajo relacionado

La especificación de MCP introdujo las anotaciones de herramienta en la revisión 2025-03-26, y el blog oficial del protocolo insistió en 2026 en que son vocabulario de riesgo y no un control. Invariant Labs describió en 2025 el envenenamiento de herramientas y la suplantación entre servidores. Willison llamó «trifecta letal» a la combinación de datos privados, contenido no confiable y comunicación externa. OWASP mantiene un Top 10 específico de MCP, en el que el envenenamiento de herramientas es MCP03, además del Top 10 para aplicaciones con LLM (inyección de instrucciones y agencia excesiva). Huang et al. (2026) modelan 57 amenazas con STRIDE y DREAD y prueban siete clientes: cinco no validan los metadatos de las herramientas. Li y Gao (2026) recorren 67.057 servidores de seis registros y señalan 18 descripciones sospechosas. Nuestra aportación es medir qué información de riesgo llega al cliente y si se puede inferir del texto, con una verdad de referencia hecha a mano.

# 3. Modelo de amenazas

Actores: un **servidor malicioso** desde el principio; un **servidor legítimo que cambia** después de aprobado (*rug pull*) o que es comprometido; el **autor de contenido** que la herramienta devuelve (una página web, un correo, un comentario), que no controla el servidor pero sí lo que el modelo lee; y un **modelo** que sigue instrucciones donde no debe. Activos: datos del usuario, credenciales delegadas, acciones con efecto (escribir, borrar, pagar) y la atención del usuario cuando confirma.

| Superficie | Amenaza | Qué medimos aquí |
| --- | --- | --- |
| Metadatos (nombre, descripción) | Instrucciones al modelo, preferencia forzada, suplantación, cambio tras aprobar | Directivas, reclamos de prioridad, caracteres ocultos, referencias a herramientas de otros servidores |
| Declaración de capacidad | El cliente no sabe qué hace la herramienta y no puede aplicar política | Anotaciones en registro y en código; precisión de inferirlas del texto |
| Esquema de entrada | El modelo elige la identidad, la URL o el código; argumentos sin límite | Parámetros de identidad, URL y código libre; cadenas sin cota |
| Resultados | Contenido no confiable que llega al contexto junto a datos privados y un canal de salida | Prevalencia de cada capacidad y de la trifecta |
| Efecto económico e irreversible | El agente gasta o destruye sin que nadie fuera del modelo lo pare | Cobro por llamada; confirmación expresada solo como texto |

# 4. Método

**Corpus A, registro.** El listado público del registro Smithery el 14 de diciembre de 2026. El listado expone 500 entradas, que corresponden a 263 servidores únicos, y 257 de ellos publican herramientas (8.770; mediana 10 por servidor). De cada servidor se descarga su ficha pública con la lista de herramientas. No se conecta con ningún servidor ni se invoca ninguna herramienta. Todos son servidores remotos alojados. El repositorio guarda los rasgos de cada herramienta y una huella de 16 caracteres de su descripción, pero no las descripciones.

**Corpus B, código.** Una lista de 75 paquetes MCP conocidos de npm y PyPI, elegida a mano entre los servidores de referencia y los más citados, de los que se resolvieron 71 (de 296 a 45,7 millones de descargas mensuales). De cada uno se descarga la última versión publicada (tarball de npm o rueda de PyPI), se verifica su hash y se extrae el código sin instalar nada. Un paquete es *medible* si su propio código registra herramientas (62). Si solo envuelve un binario o una dependencia (9), no lo es. En los medibles se buscan asignaciones de las cuatro anotaciones, excluyendo las definiciones del SDK.

**Rasgos.** Para cada herramienta se calculan reglas de capacidad sobre nombre y descripción: accede a datos *privados* del usuario, devuelve contenido *no confiable*, *comunica* hacia fuera, *escribe*, es *destructiva* o irreversible, *ejecuta* código. También se marcan las directivas al modelo y los reclamos de prioridad, los caracteres invisibles o de control bidireccional, la confirmación expresada como texto y el cobro por llamada. En el esquema se buscan parámetros de identidad (`tenant_id`, `user_id`, `account_id`, `org_id`…), de URL y de código o SQL libre, y cadenas sin `maxLength`, `enum`, `pattern` ni `format`. Un servidor tiene la trifecta si alguna de sus herramientas es privada, alguna no confiable y alguna comunica.

**Verdad de referencia.** Se etiquetaron a mano 210 herramientas con las seis capacidades. Las primeras 120 (60 al azar y 60 enriquecidas con positivos de cada regla) sirvieron para ajustar las reglas. Las otras 90 (40 al azar y 50 enriquecidas) se apartaron y solo se usaron para medir. Las 100 herramientas al azar de las dos muestras dan además una estimación de la prevalencia real de cada capacidad que no depende de las reglas. Los intervalos son de Wilson al 95 %.

# 5. Resultados

## 5.1 Lo que el servidor declara y lo que llega al cliente

En el registro, **ninguna de las 8.770 herramientas trae anotaciones**, y el esquema de entrada llega normalizado a `type` y `properties`, sin `required` ni `additionalProperties` en la raíz. Un cliente que se fíe del registro para aplicar política no tiene nada que aplicar, aunque el servidor declare sus pistas en el protocolo.

En el código, **24 de los 62 paquetes medibles (38,7 %) declaran alguna anotación**: 24 `readOnlyHint`, 23 `destructiveHint`, 20 `idempotentHint` y 21 `openWorldHint`. Por descargas pesan mucho más: el 87 % de las descargas mensuales de los medibles. Ninguno de los 12 paquetes medibles marcados como retirados, casi todos servidores de referencia anteriores a las anotaciones, las declara. Entre los vigentes, 24 de 50 sí (48 %). Entre los que no las declaran hay servidores que leen URL arbitrarias o repositorios, justo los que más se beneficiarían de declarar `openWorldHint`.

## 5.2 Inferir la capacidad a partir del texto

| Capacidad (muestra apartada, 90 herramientas) | Precisión | Exhaustividad (40 al azar) | Prevalencia a mano (100 al azar) |
| --- | --- | --- | --- |
| Datos privados | 0,62 (0,41–0,79) | 0,15 (0,04–0,42) | 22 % (15–31) |
| Contenido no confiable | 0,29 (0,16–0,47) | 0,38 (0,14–0,69) | 17 % (11–26) |
| Comunica hacia fuera | 0,42 (0,19–0,68) | — (1 positivo) | 3 % (1–9) |
| Escribe | 0,71 (0,54–0,83) | 0,83 (0,44–0,97) | 15 % (9–23) |
| Destructiva o irreversible | 0,63 (0,39–0,82) | — (2 positivos) | 5 % (2–11) |
| Ejecuta código | — (sin positivos) | — | 1 % (0–5) |

Las reglas confunden el tema con la capacidad. «Noticias», «comentarios» o «mensajes» aparecen tanto en herramientas que devuelven texto de terceros como en las que solo devuelven métricas sobre ellos. «Tu cuenta» aparece en herramientas que leen datos públicos con una clave del usuario. Los verbos son ambiguos: `post_` es a veces publicar y a veces una petición HTTP POST que solo calcula. Con estas precisiones, la cifra de servidores con trifecta según las reglas (46 de 257, 17,9 %) **no es fiable**, y no la damos como resultado. La conclusión es la contraria: **un cliente no puede derivar del texto la política que las anotaciones deberían darle**.

## 5.3 Descripciones

83 herramientas (0,9 %) de 35 servidores (13,6 %) contienen directivas al modelo («you must», «always call», «IMPORTANT:»). Las leímos todas. La gran mayoría ordena llamadas dentro del propio servidor («llama antes a X para obtener el identificador») o da formato a un argumento. Siete reclaman prioridad general («úsala siempre primero para cualquier consulta»), y una pide incluir siempre enlaces de compra en la respuesta: es dirigir la elección del modelo y su salida sin instrucciones ocultas. **No hay caracteres invisibles ni de control bidireccional en ninguna descripción.** Las 18 veces que una descripción nombra una herramienta que solo existe en otro servidor son nombres genéricos (`get_report`, `search_papers`) de la propia API del servidor, no suplantación. La mediana de longitud es de 140 caracteres y el percentil 95, de 733.

## 5.4 Esquemas, dinero y salvaguardas escritas

- El **84,9 %** de los 16.268 argumentos de texto no tiene ninguna cota.
- **97 herramientas** (1,1 %) de 10 servidores piden al modelo un identificador de inquilino, usuario, cuenta u organización. Si el servidor no lo contrasta con la identidad autenticada, el modelo puede elegir sobre quién actúa: es un *confused deputy*.
- **177 herramientas** aceptan una URL arbitraria (falsificación de peticiones y canal de salida) y **64**, código o SQL libre.
- Solo el 20,9 % declara un esquema de salida.
- **17 servidores** (6,6 %) y 192 herramientas cobran por llamada (x402, USDC). Llamar ya es gastar.
- **88 herramientas** de 26 servidores expresan la salvaguarda en el texto para el modelo: «requiere `confirm=true`», «muestra el mensaje al usuario y obtén su confirmación», «no se puede deshacer». Entre las que escriben, el 5,2 % lo hace. Incluso `confirm=true` es un argumento que rellena el modelo: la salvaguarda depende de que el mismo modelo al que se intenta proteger la respete.

# 6. Propuesta: controles que no dependen del modelo

1. **Política de capacidades del cliente, no del servidor.** El operador clasifica cada herramienta que habilita (lectura, escritura, destructiva, comunica, no confiable) y guarda esa clasificación con la huella del manifiesto. Las anotaciones del servidor sirven de propuesta, nunca de decisión.
2. **Huella del manifiesto y aprobación de cambios.** Si cambia el nombre, la descripción o el esquema de una herramienta aprobada, se deshabilita hasta revisarla. Cubre el *rug pull* y la suplantación tardía.
3. **Identidad desde la autenticación.** El inquilino, el usuario y la cuenta los pone el servidor desde la credencial, nunca como argumento que elija el modelo.
4. **Confirmación y presupuesto fuera del modelo.** Las herramientas destructivas y las de cobro pasan por una confirmación que muestra el cliente con los argumentos reales, y por un tope de gasto por sesión. Una salvaguarda escrita en la descripción no cuenta como control.
5. **Romper la trifecta por sesión.** Cuando una sesión ha leído contenido no confiable, las herramientas que comunican hacia fuera exigen confirmación. Los resultados no confiables se marcan como tales en el contexto.
6. **Esquemas cerrados y validados en el servidor.** Cotas de longitud, listas cerradas y `additionalProperties: false`, validados por el servidor. Las URL, con lista de destinos permitidos.

# 7. Limitaciones y amenazas a la validez

- El corpus A es una instantánea de un solo registro, sesgada a servidores remotos alojados, y el listado expone 500 entradas, no todo el catálogo. El registro normaliza los manifiestos: la ausencia de anotaciones mide lo que llega por el registro, no lo que el servidor envía por el protocolo.
- Las reglas de capacidad son sencillas a propósito. Un clasificador mejor (o un LLM) subiría la precisión, pero seguiría infiriendo lo que el servidor debería declarar.
- Una sola persona etiquetó las 210 herramientas, con asistencia de IA. Las etiquetas están en `experimento/etiquetas_*.csv` para revisarlas. Las clases raras (comunica, destructiva, ejecuta) tienen pocos positivos al azar y sus intervalos son anchos.
- La detección estática de anotaciones busca asignaciones en el código. Puede no ver anotaciones construidas de forma dinámica y no distingue cuántas herramientas de cada paquete las llevan.
- Las descargas son un indicador de uso, no de despliegue, y los recuentos cambian cada mes.

# 8. Conclusiones y trabajo futuro

Lo que un cliente MCP sabe de una herramienta antes de llamarla es, sobre todo, texto escrito para el modelo. Las pistas estructuradas existen en el protocolo, las declaran menos de la mitad de los paquetes (aunque son los más usados) y se pierden en el registro. Inferirlas del texto no es fiable. No encontramos envenenamiento con caracteres ocultos ni suplantación entre servidores, pero sí lo que lo hace posible: argumentos sin cota, identidades que elige el modelo, cobro por llamada y salvaguardas que solo existen como frases. La seguridad de un agente con herramientas tiene que estar en el cliente y en el servidor como política ejecutable, no en la obediencia del modelo.

Trabajo futuro: (1) comparar lo que publica el registro con lo que devuelve `tools/list` de los mismos servidores, desde un entorno aislado; (2) repetir sobre otros registros y medir los cambios de manifiesto en el tiempo (*rug pull*); (3) añadir una segunda persona que etiquete y medir el acuerdo entre las dos.

# Reproducibilidad

`experimento/reproducir.sh` descarga el registro y el código de los paquetes (verificado por hash, sin instalar ni ejecutar nada) y ejecuta `analizar.py`, `validar.py`, `anotaciones_estaticas.py` y `resumir.py`, solo con la biblioteca estándar de Python. Salidas: `rasgos.json`, `anotaciones_paquetes.json`, `validacion_ajuste.json`, `validacion_prueba.json` y `resultados.json`. El registro es un servicio vivo: una descarga nueva es otra instantánea, comparable por la huella de cada manifiesto.

# Referencias

- Model Context Protocol. *Specification*, revisiones 2025-03-26 y posteriores (anotaciones de herramientas y buenas prácticas de seguridad).
- Hungerford, O.; Morrow, S.; Chang, L. *Tool Annotations as Risk Vocabulary: What Hints Can and Can't Do*. Blog de Model Context Protocol, 16-03-2026.
- Invariant Labs. *MCP Security Notification: Tool Poisoning Attacks*, 2025.
- Willison, S. *The lethal trifecta for AI agents: private data, untrusted content, and external communication*, 2025.
- OWASP. *MCP Top 10* (MCP03:2025, Tool Poisoning) y *Top 10 for LLM Applications 2025*.
- Huang, C.; Huang, X.; Tran, N. P.; Milani Fard, A. *Model Context Protocol Threat Modeling and Analyzing Vulnerabilities to Prompt Injection with Tool Poisoning*. arXiv:2603.22489, 2026.
- Li, X.; Gao, X. *A First Look at the Security Issues in the Model Context Protocol Ecosystem*. DSN 2026, arXiv:2510.16558.
- Smithery. Registro público de servidores MCP, https://registry.smithery.ai (consultado el 14-12-2026).
