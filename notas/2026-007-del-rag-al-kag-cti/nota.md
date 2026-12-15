---
title: "Del RAG al KAG en inteligencia de amenazas: qué preguntas responde un grafo que no responde la búsqueda de pasajes"
author: "Javier Díaz Evans"
date: "2026-12-15"
lang: es
abstract: |
  Los asistentes de ciberseguridad con LLM suelen apoyarse en RAG: trocean documentos, recuperan los fragmentos más parecidos a la pregunta y se los pasan al modelo. La alternativa es un KAG, generación aumentada con un grafo de conocimiento: hechos tipados con su fuente, consultados con operadores. Comparamos los dos enfoques sobre el mismo conocimiento público: MITRE ATT&CK 20.1, CAPEC 3.9, CWE 5.0 y el catálogo KEV de CISA. Con esas fuentes se construyó un grafo de 5.874 nodos y 24.856 aristas, y un corpus de 12.886 fragmentos generado a partir de él. Planteamos 350 preguntas de siete tipos, cuya respuesta de referencia sale de los datos estructurados, sin etiquetado manual. Medimos qué parte de la respuesta llega al contexto del modelo con 8.000 tokens. El RAG (léxico, por vectores o híbrido) recupera el 90-93 % en preguntas de un salto, pero baja al 28-55 % cuando hay que encadenar dos relaciones (las mitigaciones de las técnicas de un grupo) y al 29-54 % en la cadena CVE→CWE→CAPEC→ATT&CK. Además, casi nunca reúne la respuesta completa: lo logra en 0-1 de 50 preguntas de varios saltos. Los operadores del grafo, con la consulta bien planificada, devuelven la respuesta exacta en 298 de las 300 preguntas relacionales, con una mediana de 73 a 950 tokens y una fuente para cada hecho. Pero no responden nada fuera de su esquema: en preguntas por descripción aciertan 0 de 50. La propuesta es un sistema híbrido: hechos y relaciones en el grafo, texto en vectores anclado a los identificadores del grafo, y la planificación de la consulta como el problema abierto.
---

# 1. Introducción y pregunta de investigación

Un analista pregunta: «¿qué mitigaciones cubren las técnicas que usa este grupo?», «¿cuántos grupos usan esta técnica?», «¿qué técnicas ATT&CK se relacionan con esta CVE?». Son preguntas sobre relaciones entre entidades que ya están estructuradas en fuentes públicas. Un asistente basado en RAG las responde con la misma maquinaria que usa para un texto libre: busca fragmentos parecidos a la pregunta y confía en que la respuesta entera esté en ellos.

**Preguntas**: (1) ¿Para qué tipos de pregunta basta el RAG y para cuáles no? (2) ¿Qué gana un grafo con operadores, en recuperación, en tokens y en trazabilidad? (3) ¿Qué pierde?

# 2. Trabajo relacionado

RAG (Lewis et al., 2020) combina un recuperador con un generador. GraphRAG (Edge et al., 2024) construye un grafo de entidades con un LLM para responder preguntas globales sobre un corpus. KAG (Liang et al., 2024) propone razonar sobre un grafo de conocimiento con operadores lógicos y alinear el texto con el grafo. En ciberseguridad, CTIBench (Alam et al., 2024) evalúa LLM en tareas de inteligencia de amenazas, y ATT&CK, CAPEC, CWE y KEV son las fuentes estructuradas de referencia. Esta nota no propone un sistema nuevo. Mide, con respuestas de referencia derivadas de los propios datos, qué tipos de pregunta separan los dos enfoques.

# 3. Método

**Conocimiento.** ATT&CK Enterprise 20.1 (técnicas, grupos, software, campañas, mitigaciones y estrategias de detección, sin objetos revocados ni obsoletos), CAPEC 3.9, CWE 5.0 y KEV (versión 2026.12.11, 1.826 vulnerabilidades). Todas las versiones están fijadas, con huella SHA-256 en `descargar.sh`.

**Grafo (KAG).** 5.874 nodos y 24.856 aristas, cada una con su fuente: el identificador de la relación STIX, la entrada de CAPEC o la de KEV. Las relaciones son:

- `uses`, `mitigates`, `subtechnique-of`, `attributed-to` y `detects` (ATT&CK);
- `explota_debilidad` y `corresponde_a` (CAPEC→CWE y CAPEC→ATT&CK);
- `tiene_debilidad` (KEV→CWE).

Los operadores son funciones tipadas sobre el grafo y devuelven hechos con su cita: técnicas o software que usa un grupo, mitigaciones de una técnica, grupos que usan una técnica, la cadena de una CVE, las entradas de KEV por proveedor y mes, y la búsqueda por nombre. La resolución de entidades busca coincidencias exactas de nombre o alias y, si no hay, la más parecida.

**Corpus (RAG).** Una página de texto por entidad, como la que publica cada fuente en su web: descripción y relaciones escritas con nombre e identificador («Uses Mimikatz (S0002)»), más los ejemplos de procedimiento. Las páginas se trocean en fragmentos de 150 palabras con 30 de solape, lo que da 12.886 fragmentos y unos 2,7 millones de tokens. El corpus contiene la misma información que el grafo, de modo que la comparación mide la recuperación, no el conocimiento disponible. Se evalúan tres recuperadores:

- BM25 (k1 = 1,2, b = 0,75);
- vectores densos con BAAI/bge-small-en-v1.5, ejecutado en local;
- un híbrido por fusión de rangos recíproca (RRF).

**Preguntas.** 350 preguntas, 50 de cada tipo, generadas con semilla fija. La respuesta de referencia es un conjunto de identificadores sacado de los datos estructurados:

1. *hecho*: técnicas que usa un grupo;
2. *saltos*: mitigaciones de las técnicas que usa un grupo;
3. *cadena*: técnicas ATT&CK relacionadas con las debilidades de una CVE (CVE→CWE→CAPEC→ATT&CK);
4. *conteo*: cuántos grupos usan una técnica;
5. *ausencia*: técnicas de un grupo sin ninguna mitigación;
6. *tiempo*: vulnerabilidades de un proveedor añadidas a KEV en un mes;
7. *descriptiva*: qué técnica corresponde a una descripción (primera frase de la técnica, sin su nombre).

En los tipos que nombran un grupo, el 15 % de las preguntas usa un alias del grupo en lugar de su nombre principal.

**Medidas.** Para el RAG: la fracción de la respuesta de referencia cuyos identificadores aparecen en los fragmentos recuperados dentro de un presupuesto de 2.000 y 8.000 tokens, cuántas preguntas quedan cubiertas por completo y cuántos tokens hacen falta para cubrirlas, con un tope de 64.000. Para el KAG: la respuesta exacta de los operadores, sus tokens y la fuente de cada hecho. El generador (el LLM) no se evalúa: medimos si la respuesta *llega* al contexto, una condición necesaria para que el modelo pueda darla.

**Planificación de la consulta.** El KAG recibe la consulta ya planificada: a cada tipo de pregunta le corresponde una composición fija de operadores. Es un *techo*: en un sistema real, un LLM tiene que traducir la pregunta a esa consulta, y ahí falla. Lo único real dentro del KAG es la resolución de entidades (nombres y alias).

# 4. Resultados

## 4.1 Recuperación por tipo de pregunta

| Tipo (50 preguntas cada uno) | BM25 | Vectores | Híbrido | KAG (exactas) | Tokens KAG (mediana) |
| --- | --- | --- | --- | --- | --- |
| Hecho (1 salto) | 0,90 (37) | 0,81 (33) | 0,93 (40) | 50 | 259 |
| Saltos (2 saltos) | 0,28 (0) | 0,55 (0) | 0,42 (1) | 50 | 950 |
| Cadena CVE→ATT&CK | 0,29 (5) | 0,42 (10) | 0,54 (13) | 50 | 363 |
| Conteo | 0,58 (11) | 0,74 (20) | 0,74 (22) | 48 | 211 |
| Ausencia | 0,92 (43) | 0,90 (40) | 0,94 (46) | 50 | 357 |
| Tiempo (KEV por mes) | 1,00 (50) | 0,80 (37) | 1,00 (50) | 50 | 73 |
| Descriptiva | 1,00 (50) | 0,70 (35) | 0,96 (48) | 0 | 111 |

En las columnas del RAG figura la fracción media de la respuesta recuperada con 8.000 tokens y, entre paréntesis, las preguntas cubiertas por completo.

**Un salto.** El RAG funciona: la página del grupo enumera sus técnicas, y el híbrido recupera el 93 % de la respuesta. Le hace falta una mediana de 586 tokens para cubrirla entera.

**Varios saltos.** El RAG no reúne la respuesta. Para las mitigaciones de las técnicas de un grupo (mediana de 13 mitigaciones), ningún recuperador la completa en 8.000 tokens. Con 64.000 tokens, el BM25 lo logra en 4 de 50 preguntas, los vectores en 39 y el híbrido en 30, con una mediana de 27.000 a 41.000 tokens. La cadena CVE→CWE→CAPEC→ATT&CK se queda en el 29-54 %. El grafo responde las 100 preguntas de estos dos tipos con una mediana de 950 y 363 tokens.

**Conteo.** Contar exige ver todos los elementos. El mejor recuperador cubre la lista entera en 22 de 50 preguntas. El KAG falla 2 de 50, y por la misma causa que confundiría a un analista: dos técnicas se llaman igual que otra técnica distinta («Malware», «Server»), y la pregunta solo da el nombre.

**Ausencia.** La cifra del RAG (94 %) es optimista. Que los identificadores de la respuesta aparezcan en el contexto no prueba que esas técnicas *no tengan* mitigación: ningún fragmento dice «esta técnica no tiene mitigación», y el modelo tendría que deducirlo de no ver ninguna, con un contexto parcial. El grafo lo responde con una consulta.

**Tiempo.** El BM25 acierta siempre, porque proveedor y fecha aparecen literales en la página de KEV. Los vectores pierden un 20 %: las fechas y los nombres de proveedor se parecen poco en el espacio semántico.

**Descriptiva.** Aquí gana el texto. El KAG solo busca por nombre y no acierta ninguna, porque no tiene operador para el significado. Si se añaden vectores anclados al grafo (fragmentos densos convertidos en el identificador de su página, filtrados a técnicas), la técnica correcta queda entre las cinco primeras en el 54 % de los casos. El BM25 da 1,00, pero es una cota inflada: la pregunta copia la primera frase de la descripción.

## 4.2 Alias y procedencia

Cuando la pregunta nombra al grupo por un alias («Cozy Bear» en lugar de «APT29»), la recuperación del híbrido cae del 80 % al 55 %, y la de los vectores, del 80 % al 46 % (22 preguntas con alias). El grafo resuelve el alias con la tabla de alias de la fuente y no cambia. Los 1.418 hechos que devuelve el KAG en las preguntas de varios saltos llevan cada uno su fuente. El RAG solo puede citar el fragmento, no la relación concreta que sostiene la respuesta.

# 5. Discusión: cuándo grafo y cuándo texto

1. **Las relaciones van en el grafo.** Si la pregunta encadena, cuenta, filtra por ausencia o por fecha, la respuesta está en la estructura, no en un pasaje. El RAG la reconstruye mal, y gasta decenas de miles de tokens en intentarlo.
2. **El texto va en vectores, anclado al grafo.** Las preguntas por significado son del texto. Si cada fragmento lleva el identificador de su entidad, el resultado de la búsqueda entra al grafo y se puede seguir consultando.
3. **La procedencia por hecho es lo que permite actuar.** En un sistema que decide o actúa (cerrar una alerta, priorizar una exposición), cada afirmación tiene que poder citar su fuente. Un fragmento parecido no basta como justificación.
4. **La planificación es el cuello de botella.** Nuestro KAG recibe la consulta hecha. En la práctica, un LLM traduce la pregunta a operadores, y el grafo solo responde lo que su esquema prevé. Por eso el diseño incluye operadores pequeños, tipados y documentados como herramientas, en lugar de un lenguaje de consulta abierto.

**Lecciones de un despliegue** (cualitativas, sin cifras). Hemos aprendido cuatro cosas al llevar este diseño a producción:

- un grafo de inteligencia sin llamantes no aporta nada: hay que medir el uso, no el volumen;
- los indicadores de compromiso envejecen, y sin caducidad el grafo responde con hechos ciertos pero inútiles;
- los nombres colisionan, así que la resolución de entidades necesita tipo y alias;
- si los productores no declaran el sustento de cada hecho, el grafo informa pero no puede justificar una acción.

# 6. Limitaciones y amenazas a la validez

- El corpus del RAG se generó a partir de los datos estructurados, con nombres e identificadores escritos. Es favorable al RAG frente a documentos reales, como informes en PDF o blogs, donde las relaciones son implícitas.
- La medida es la recuperación, no la respuesta final. Un LLM puede fallar con el contexto correcto, o acertar con uno incompleto si ya conoce ATT&CK por su entrenamiento.
- El KAG recibe la consulta planificada (techo). No medimos la traducción de la pregunta a operadores.
- Las preguntas salen de plantillas en inglés. Las preguntas reales son más variadas y a menudo mezclan tipos.
- Usamos un solo modelo de vectores, pequeño y local, sin reordenador (*reranker*). Un modelo mayor o un reordenador mejorarían los vectores en los tipos de un salto, pero no cambian la necesidad de reunir conjuntos completos.
- El tipo descriptivo copia texto de la fuente, lo que infla el BM25.

# 7. Conclusiones y trabajo futuro

En inteligencia de amenazas, muchas de las preguntas útiles son relacionales. Para ellas, el RAG recupera bien un salto y mal todo lo demás, y nunca dice de dónde sale cada relación. Un grafo con operadores responde esas preguntas de forma exacta, barata y con cita, pero solo dentro de su esquema y solo si la consulta está bien planificada. La arquitectura razonable es híbrida: el grafo para hechos y relaciones, vectores anclados a sus identificadores para el texto, y operadores pequeños y tipados para que el LLM los use como herramientas.

Trabajo futuro: (1) cerrar el bucle con un LLM que planifique la consulta y genere la respuesta, midiendo exactitud y alucinación; (2) repetir con informes de amenazas reales en lugar de páginas generadas; (3) medir la frescura: cómo envejecen las respuestas cuando cambian las fuentes.

# Reproducibilidad

`experimento/reproducir.sh` descarga las fuentes con versión y huella fijadas (`descargar.sh`) y ejecuta en orden:

1. `grafo.py`;
2. `paginas.py`;
3. `embeber.py` (fastembed 0.7.3 con bge-small, en CPU);
4. `preguntas.py`;
5. `evaluar.py`;
6. `resumir.py`.

`preguntas.json` incluye las 350 preguntas con su respuesta de referencia, `evaluacion.json` el resultado de cada pregunta y `resultados.json` la tabla.

# Referencias

- Lewis, P. et al. *Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks*. NeurIPS 2020.
- Edge, D. et al. *From Local to Global: A Graph RAG Approach to Query-Focused Summarization*. arXiv:2404.16130, 2024.
- Liang, L. et al. *KAG: Boosting LLMs in Professional Domains via Knowledge Augmented Generation*. arXiv:2409.13731, 2024.
- Alam, M. T. et al. *CTIBench: A Benchmark for Evaluating LLMs in Cyber Threat Intelligence*. arXiv:2406.07599, 2024.
- Robertson, S.; Zaragoza, H. *The Probabilistic Relevance Framework: BM25 and Beyond*, 2009.
- Xiao, S. et al. *C-Pack: Packaged Resources To Advance General Chinese Embedding* (modelos BGE). arXiv:2309.07597, 2023.
- Cormack, G.; Clarke, C.; Büttcher, S. *Reciprocal Rank Fusion outperforms Condorcet and individual Rank Learning Methods*. SIGIR 2009.
- MITRE. *ATT&CK Enterprise* v20.1 (STIX 2.1); *CAPEC* v3.9; *CWE* v5.0.
- CISA. *Known Exploited Vulnerabilities Catalog*, versión 2026.12.11.
