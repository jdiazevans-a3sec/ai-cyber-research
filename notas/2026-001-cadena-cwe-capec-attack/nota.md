---
title: "¿Sirve la cadena CWE→CAPEC→ATT&CK para atribuir técnicas a una vulnerabilidad? Una evaluación con datos abiertos"
author: "Javier Díaz Evans"
date: "2026-12-07"
lang: es
abstract: |
  Las plataformas de gestión de la exposición necesitan saber qué técnica de MITRE ATT&CK habilita cada vulnerabilidad (CVE) para cruzarla con la cobertura de detección y con la inteligencia de amenazas. Una vía propuesta con frecuencia es encadenar catálogos públicos: CVE → CWE → CAPEC → ATT&CK. Evaluamos esa cadena con datos abiertos sobre dos conjuntos: el catálogo KEV de CISA (1.814 CVE explotadas) y los 827 CVE con técnicas asignadas a mano por el Center for Threat-Informed Defense (CTID). La cadena solo produce alguna técnica para el 30 % de los CVE de KEV, y cuando lo hace entrega una nube de 7 técnicas de mediana (25 en el percentil 90). Frente a los mapeos del CTID, acierta al menos una técnica padre en el 17,7 % de los CVE para los que produce resultado, con precisión media de 0,09 y exhaustividad de 0,11; una línea base trivial que predice siempre T1190 acierta el 32,9 % en ese mismo subconjunto. La cadena describe lo que un atacante puede hacer con una *clase* de debilidad, sobre todo evasión y persistencia, no cómo se explota un CVE concreto. Concluimos que no debe usarse para afirmar la técnica de un CVE, solo como pista de baja confianza marcada con su procedencia.
---

# 1. Introducción y pregunta de investigación

Priorizar vulnerabilidades por CVSS o EPSS no dice si la organización podría *detectar* su explotación. Para eso hay que traducir cada CVE a técnicas de ATT&CK y cruzarlas con la cobertura de las reglas de detección. La traducción es el eslabón débil: los mapeos manuales de calidad cubren pocos CVE, y muchas herramientas recurren a modelos de lenguaje, que no son reproducibles ni declaran procedencia.

Una alternativa atractiva es usar solo catálogos públicos de MITRE y NIST: NVD o el CVE List asignan una o varias debilidades (CWE) a cada CVE; el catálogo CWE las relaciona con patrones de ataque (CAPEC); y CAPEC incluye, para parte de sus patrones, un mapeo a técnicas de ATT&CK. Hay servicios comerciales que anuncian grafos de cientos de miles de enlaces construidos así.

**Pregunta**: ¿la cadena CVE → CWE → CAPEC → ATT&CK atribuye las técnicas correctas a un CVE?

Hipótesis, formuladas antes de medir:

- **H1 (cobertura)**: la cadena produce al menos una técnica para la mayoría de los CVE explotados.
- **H2 (acierto)**: cuando produce técnicas, incluye al menos una de las asignadas por expertos en la mayoría de los casos.
- **H3 (utilidad)**: supera a una línea base trivial.

# 2. Trabajo relacionado

El CTID publicó una metodología para mapear CVE a ATT&CK según la técnica de explotación y el impacto, con un conjunto de unos 840 CVE etiquetados a mano, y más tarde mapeos del catálogo KEV en Mappings Explorer. Varios trabajos usan modelos de lenguaje o clasificadores de texto sobre la descripción del CVE para predecir técnicas. CAPEC documenta sus mapeos a ATT&CK como relaciones de patrón, no de vulnerabilidad. Esta nota no propone un método nuevo: mide, con datos públicos, una práctica extendida que no hemos encontrado evaluada de forma explícita.

# 3. Método

**Datos** (todos públicos, descargados el 7 de diciembre de 2026; huellas SHA-256 en `meta.yaml`):

| Fuente | Uso | Tamaño |
| --- | --- | --- |
| CISA KEV (réplica oficial en GitHub, columna `cwes`) | Cobertura de la cadena | 1.814 CVE |
| Catálogo CWE (vista 1000, CSV) | CWE → CAPEC (`Related Attack Patterns`) | — |
| Catálogo CAPEC (vista 1000, CSV) | CAPEC → CWE (`Related Weaknesses`) y CAPEC → ATT&CK (`Taxonomy Mappings`) | 559 patrones, 177 con ATT&CK |
| CTID `attack_to_cve` | Referencia: técnicas asignadas por expertos | 827 CVE con técnica |
| CVE List v5 (registros JSON) | CWE de los CVE del CTID (contenedores CNA y ADP) | 836 registros |

**Procedimiento**. Para cada CVE se toman sus CWE específicas (se descartan `NVD-CWE-Other` y `NVD-CWE-noinfo`), se obtienen los CAPEC relacionados en cualquiera de los dos sentidos y se reúnen las técnicas ATT&CK de esos CAPEC. Como referencia se usa la unión de las columnas de impacto primario, secundario, técnica de explotación y sin categorizar del CTID.

**Métricas**. Cobertura (fracción de CVE con al menos una técnica); tamaño del conjunto predicho; acierto (al menos una técnica en común); precisión y exhaustividad medias. Se comparan técnicas *padre* (T1574.010 cuenta como T1574) para no penalizar diferencias de granularidad; también se informa el acierto exacto.

**Línea base**. Predecir siempre la técnica más frecuente en la referencia (T1190, *Exploit Public-Facing Application*).

# 4. Resultados

**Cobertura sobre KEV**. El 90 % de los CVE de KEV tiene una CWE específica y el 68 % llega a algún CAPEC, pero solo el **30 %** (543 de 1.814) llega a alguna técnica, porque solo el 32 % de los patrones CAPEC tiene mapeo a ATT&CK. Cuando hay resultado, la cadena devuelve una mediana de **7 técnicas** por CVE, y 25 en el percentil 90. **H1 refutada.**

**Acierto frente al CTID**. De los 827 CVE con técnica de referencia, 457 (55 %) tienen una CWE específica en el CVE List y 158 obtienen alguna técnica por la cadena.

| Métrica (n = 158) | Cadena CWE→CAPEC→ATT&CK | Línea base «siempre T1190» |
| --- | --- | --- |
| Al menos una técnica padre en común | 28 (17,7 %) | 52 (32,9 %) |
| Al menos una técnica exacta en común | 9 (5,7 %) | — |
| Precisión media (técnica padre) | 0,09 | — |
| Exhaustividad media (técnica padre) | 0,11 | — |
| Técnicas padre por CVE (mediana) | 6 | 1 |

Sobre el total de 827, la cadena acierta en el 3,4 % de los CVE y la línea base en el 23,9 %. **H2 y H3 refutadas.**

**Por qué falla**. Las técnicas que más produce la cadena son T1574 (*Hijack Execution Flow*), T1027 (*Obfuscated Files or Information*), T1562 (*Impair Defenses*), T1553 y T1036: evasión y persistencia. Las más frecuentes en la referencia son T1190, T1203 (*Exploitation for Client Execution*), T1059, T1068 y T1499: acceso inicial, ejecución, escalada e impacto. La cadena responde a «¿qué puede hacer un atacante con esta clase de debilidad?», mientras que la pregunta operativa es «¿cómo se explota este CVE y qué consigue?».

# 5. Discusión

El resultado tiene una consecuencia práctica: un grafo de cientos de miles de enlaces CVE→ATT&CK construido por esta vía tiene mucho volumen y poca señal. Usado para priorizar contra la cobertura de detección, marcaría como «sin detección» técnicas que no intervienen en la explotación y dejaría fuera las que sí.

La cadena conserva valor en dos usos: describir la *clase* de ataque en la ficha de remediación («arregla la clase, no el CVE») y servir como pista de baja confianza para CVE sin mejor fuente. En ambos casos el enlace debe guardar su procedencia, con un orden de confianza del tipo: mapeo experto > inteligencia de amenazas > modelo de lenguaje > cadena de catálogos.

# 6. Limitaciones y amenazas a la validez

- La referencia del CTID es de 2021 y está sesgada hacia ciertos productos y años; la versión actual de ATT&CK puede haber renombrado o dividido técnicas.
- Las CWE de los CVE del CTID se toman del CVE List, no de NVD. NVD asigna CWE a más CVE, así que la cobertura medida aquí es una cota inferior; el acierto *condicionado* a tener resultado no debería cambiar por ese motivo, pero no lo hemos comprobado.
- Los conjuntos KEV y CTID apenas se solapan, así que cobertura y acierto se miden sobre poblaciones distintas.
- Comparar a nivel de técnica padre favorece a la cadena; aun así, queda por debajo de la línea base.
- No se evalúa todavía la alternativa por modelo de lenguaje (ver trabajo futuro).

# 7. Conclusiones y trabajo futuro

La cadena CVE→CWE→CAPEC→ATT&CK no atribuye correctamente las técnicas de un CVE: cubre a una minoría de los CVE explotados, devuelve conjuntos grandes y acierta menos que predecir siempre la técnica más común. No debe usarse para afirmar la técnica de un CVE.

Trabajo futuro: (1) repetir con las CWE de NVD y con los mapeos KEV más recientes del CTID; (2) evaluar con el mismo protocolo la predicción por modelos de lenguaje abiertos ejecutados en local, midiendo acierto, variabilidad entre ejecuciones y alucinación de técnicas inexistentes; (3) medir si un modelo que combine la descripción del CVE con la cadena como contexto supera a ambos.

# Reproducibilidad

`experimento/reproducir.sh` descarga los datos y ejecuta `cadena.py`. Los resultados de esta versión están en `experimento/resultados.json`. Los catálogos se actualizan con frecuencia; para obtener exactamente estas cifras hay que usar los ficheros con las huellas indicadas en `meta.yaml`.

# Referencias

- CISA. *Known Exploited Vulnerabilities Catalog*. https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- MITRE. *Common Weakness Enumeration (CWE)*. https://cwe.mitre.org/
- MITRE. *Common Attack Pattern Enumeration and Classification (CAPEC)*. https://capec.mitre.org/
- MITRE. *ATT&CK*. https://attack.mitre.org/
- Center for Threat-Informed Defense. *Mapping ATT&CK to CVE for Impact*. https://ctid.mitre.org/projects/mapping-attck-to-cve-for-impact/
- Center for Threat-Informed Defense. *attack_to_cve* (conjunto de datos). https://github.com/center-for-threat-informed-defense/attack_to_cve
- Center for Threat-Informed Defense. *Mappings Explorer: KEV*. https://center-for-threat-informed-defense.github.io/mappings-explorer/external/kev
- CVE Program. *cvelistV5*. https://github.com/CVEProject/cvelistV5
