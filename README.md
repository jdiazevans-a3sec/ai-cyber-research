# Notas de investigación: IA aplicada a la ciberseguridad

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25042356.svg)](https://doi.org/10.5281/zenodo.25042356)

**English:** short technical notes, in preprint format, on evaluating AI systems in security operations, structured knowledge for security and governance of AI itself. Every note is published in Spanish (`nota.md`, the original) and in English (`nota.en.md`). Cite with the DOI below.

Notas técnicas cortas, con formato de preprint, en español y en inglés, sobre evaluación de sistemas de IA en operaciones de seguridad, conocimiento estructurado para seguridad y gobierno de la propia IA. Cada nota plantea una pregunta, describe un método reproducible, informa de los resultados (también los negativos) y declara sus límites.

Autor: Javier Díaz Evans · ORCID: [0009-0009-1798-947X](https://orcid.org/0009-0009-1798-947X)

## Cómo citar

Díaz Evans, J. (2026). *Notas de investigación: IA aplicada a la ciberseguridad* (v0.1.18). Zenodo. https://doi.org/10.5281/zenodo.25831175

Para citar siempre la última versión, usa el DOI del conjunto: https://doi.org/10.5281/zenodo.25042356. GitHub ofrece también la cita en «Cite this repository» a partir de `CITATION.cff`.

## Líneas de investigación

1. **Evaluación y confianza en decisiones de IA**: cómo medir si un sistema automático de triaje o cierre de alertas es fiable antes de darle autonomía.
2. **Conocimiento estructurado para seguridad**: grafos, ontologías y catálogos (CVE, CWE, CAPEC, ATT&CK, D3FEND) como base para agentes.
3. **Gobierno y seguridad de la IA**: control de agentes con herramientas, soberanía de modelos y criptografía postcuántica.

## Notas

| Id | Título | English | Estado | DOI |
| --- | --- | --- | --- | --- |
| [2026-001](notas/2026-001-cadena-cwe-capec-attack/nota.md) | ¿Sirve la cadena CWE→CAPEC→ATT&CK para atribuir técnicas a una vulnerabilidad? Una evaluación con datos abiertos | [Does the CWE→CAPEC→ATT&CK chain attribute techniques to a vulnerability? An evaluation with open data](notas/2026-001-cadena-cwe-capec-attack/nota.en.md) | revisada | [10.5281/zenodo.25042357](https://doi.org/10.5281/zenodo.25042357) |
| [2026-002](notas/2026-002-concordancia-cierres-ia/nota.md) | Medir antes de delegar: un protocolo para evaluar la concordancia entre el cierre de alertas por IA y el veredicto de los analistas | [Measure before delegating: a protocol to evaluate agreement between AI alert closure and analyst verdicts](notas/2026-002-concordancia-cierres-ia/nota.en.md) | revisada | [10.5281/zenodo.25042357](https://doi.org/10.5281/zenodo.25042357) |
| [2026-003](notas/2026-003-ontologias-grafos-exposicion/nota.md) | Lo que los estándares no dicen de la superficie de ataque: cobertura de STIX, OCSF, D3FEND, UCO y CycloneDX para grafos de exposición | [What standards do not say about the attack surface: coverage of STIX, OCSF, D3FEND, UCO and CycloneDX for exposure graphs](notas/2026-003-ontologias-grafos-exposicion/nota.en.md) | revisada | [10.5281/zenodo.25042357](https://doi.org/10.5281/zenodo.25042357) |
| [2026-004](notas/2026-004-soberania-ia-soc/nota.md) | Soberanía de la IA en un SOC: qué sale en un prompt de triaje y cuánto se puede retener | [AI sovereignty in a SOC: what leaves in a triage prompt and how much can be held back](notas/2026-004-soberania-ia-soc/nota.en.md) | revisada | [10.5281/zenodo.25042357](https://doi.org/10.5281/zenodo.25042357) |
| [2026-005](notas/2026-005-inventario-criptografico-pqc/nota.md) | Inventario criptográfico para migrar a poscuántica: qué ve la búsqueda de texto, qué ve el AST y qué no ve ninguno | [Cryptographic inventory for the post-quantum migration: what text search sees, what the AST sees, and what neither sees](notas/2026-005-inventario-criptografico-pqc/nota.en.md) | revisada | [10.5281/zenodo.25042357](https://doi.org/10.5281/zenodo.25042357) |
| [2026-006](notas/2026-006-modelado-amenazas-mcp/nota.md) | Modelado de amenazas para servidores MCP: lo que un cliente puede saber de un servidor antes de usarlo | [Threat modeling MCP servers: what a client can know about a server before using it](notas/2026-006-modelado-amenazas-mcp/nota.en.md) | revisada | [10.5281/zenodo.25190359](https://doi.org/10.5281/zenodo.25190359) |
| [2026-007](notas/2026-007-del-rag-al-kag-cti/nota.md) | Del RAG al KAG en inteligencia de amenazas: qué preguntas responde un grafo que no responde la búsqueda de pasajes | [From RAG to KAG in threat intelligence: which questions a graph answers that passage retrieval does not](notas/2026-007-del-rag-al-kag-cti/nota.en.md) | revisada | [10.5281/zenodo.25232933](https://doi.org/10.5281/zenodo.25232933) |
| [2026-008](notas/2026-008-odm-operacion-unificada/nota.md) | ¿Miden trece métricas de resultado una operación de ciberseguridad unificada? Validez de contenido y de comportamiento de un índice compuesto para transformar un SOC | [Do thirteen outcome metrics measure a unified cybersecurity operation? Content and behavioral validity of a composite index for transforming a SOC](notas/2026-008-odm-operacion-unificada/nota.en.md) | borrador (v0.2) | [10.5281/zenodo.25285643](https://doi.org/10.5281/zenodo.25285643) |
| [2026-009](notas/2026-009-huecos-deteccion-por-sector/nota.md) | ¿Tiene cada sector sus propios huecos de detección? Cobertura de 7.028 reglas públicas sobre las técnicas de los grupos de ATT&CK que atacan cada sector | [Does each sector have its own detection gaps? Coverage of 7,028 public rules over the techniques of the ATT&CK groups that target each sector](notas/2026-009-huecos-deteccion-por-sector/nota.en.md) | revisada | [10.5281/zenodo.25287488](https://doi.org/10.5281/zenodo.25287488) |
| [2026-010](notas/2026-010-autonomia-verificable/nota.md) | Autonomía verificable: cuántos casos y qué prueba hacen falta para dar (y quitar) autonomía a un agente de seguridad | [Verifiable autonomy: how many cases and which test it takes to grant (and revoke) autonomy to a security agent](notas/2026-010-autonomia-verificable/nota.en.md) | revisada | [10.5281/zenodo.25480035](https://doi.org/10.5281/zenodo.25480035) |
| [2026-011](notas/2026-011-epss-frente-a-kev/nota.md) | EPSS frente a KEV: ¿avisa la probabilidad de explotación antes de que una vulnerabilidad entre en el catálogo de explotadas? | [EPSS versus KEV: does the exploitation probability warn before a vulnerability enters the catalog of exploited ones?](notas/2026-011-epss-frente-a-kev/nota.en.md) | revisada | [10.5281/zenodo.25528782](https://doi.org/10.5281/zenodo.25528782) |
| [2026-012](notas/2026-012-contratos-de-salida/nota.md) | Cuando el fallo parece un «no hay nada»: qué recibe un agente si su herramienta falla, y un contrato de salida que lo distingue | [When failure looks like "nothing found": what an agent receives when its tool fails, and an output contract that tells them apart](notas/2026-012-contratos-de-salida/nota.en.md) | revisada | [10.5281/zenodo.25576078](https://doi.org/10.5281/zenodo.25576078) |
| [2026-013](notas/2026-013-remediar-sin-romper/nota.md) | Cerrar sin romper: cuánta autonomía admite la remediación de vulnerabilidades en servidores, puestos, nube y OT | [Closing without breaking: how much autonomy vulnerability remediation can take on servers, endpoints, cloud and OT](notas/2026-013-remediar-sin-romper/nota.en.md) | revisada | [10.5281/zenodo.25596383](https://doi.org/10.5281/zenodo.25596383) |
| [2026-014](notas/2026-014-controles-compensatorios/nota.md) | ¿Cortan el vector o solo lo aparentan? Los controles compensatorios que publican los fabricantes, en sistemas industriales y en TI | [Do they cut the attack vector or only appear to? The compensating controls vendors publish, in industrial systems and in IT](notas/2026-014-controles-compensatorios/nota.en.md) | revisada | [10.5281/zenodo.25715445](https://doi.org/10.5281/zenodo.25715445) |
| [2026-015](notas/2026-015-exploit-publico-antes-del-kev/nota.md) | ¿Llega antes el exploit o el catálogo? Código de explotación público y entradas en KEV | [Which comes first, the exploit or the catalog? Public exploit code and KEV entries](notas/2026-015-exploit-publico-antes-del-kev/nota.en.md) | revisada | [10.5281/zenodo.25744766](https://doi.org/10.5281/zenodo.25744766) |
| [2026-016](notas/2026-016-deteccion-frente-a-enjambre/nota.md) | ¿Se queda corta la detección ante un enjambre de agentes? Fragilidad, umbrales y visibilidad de 8.320 reglas públicas de SIEM y EDR | [Does detection fall short against a swarm of agents? Fragility, thresholds and visibility of 8,320 public SIEM and EDR rules](notas/2026-016-deteccion-frente-a-enjambre/nota.en.md) | revisada | [10.5281/zenodo.25752555](https://doi.org/10.5281/zenodo.25752555) |
| [2026-017](notas/2026-017-velocidad-del-agente-frente-al-siem/nota.md) | ¿Llega a tiempo el SIEM? La velocidad de un atacante con agentes frente a la programación de 4.314 reglas públicas | [Does the SIEM arrive in time? The speed of an agent-driven attacker against the scheduling of 4,314 public rules](notas/2026-017-velocidad-del-agente-frente-al-siem/nota.en.md) | revisada | [10.5281/zenodo.25759372](https://doi.org/10.5281/zenodo.25759372) |
| [2026-018](notas/2026-018-el-edr-frente-a-la-fase-rapida/nota.md) | ¿Para el EDR la fase rápida? Lo que bloquean Elastic Defend, CrowdStrike y SentinelOne según sus reglas públicas y las evaluaciones ATT&CK | [Does the EDR stop the fast phase? What Elastic Defend, CrowdStrike and SentinelOne block, according to their public rules and the ATT&CK evaluations](notas/2026-018-el-edr-frente-a-la-fase-rapida/nota.en.md) | revisada | [10.5281/zenodo.25788963](https://doi.org/10.5281/zenodo.25788963) |
| [2026-019](notas/2026-019-el-ndr-frente-al-agente/nota.md) | ¿Ve el NDR al agente? Lo que miran las 53.332 reglas activas de ET Open para Suricata y las detecciones de Zeek | [Does the NDR see the agent? What the 53,332 active ET Open rules for Suricata and Zeek's detections look at](notas/2026-019-el-ndr-frente-al-agente/nota.en.md) | revisada | [10.5281/zenodo.25829459](https://doi.org/10.5281/zenodo.25829459) |
| [2026-020](notas/2026-020-ciclo-de-vida-de-una-regla/nota.md) | ¿Cuánto dura una regla? El ciclo de vida de 11.560 reglas públicas de detección en Sigma, Splunk ESCU y Elastic | [How long does a rule last? The life cycle of 11,560 public detection rules in Sigma, Splunk ESCU and Elastic](notas/2026-020-ciclo-de-vida-de-una-regla/nota.en.md) | revisada | [10.5281/zenodo.25831175](https://doi.org/10.5281/zenodo.25831175) |

## Licencias

- Texto y figuras: [CC BY 4.0](LICENSE).
- Código de experimentos: [Apache-2.0](LICENSE-CODE).
- Los datos de terceros conservan su licencia original; cada nota indica de dónde se descargan.

## Reglas de este repositorio

Solo contiene datos públicos o sintéticos. Ninguna nota identifica organizaciones, infraestructuras ni sistemas concretos. Antes de fusionar, cada cambio pasa un filtro automático y una revisión humana: ver [`sanitizacion/`](sanitizacion/).
