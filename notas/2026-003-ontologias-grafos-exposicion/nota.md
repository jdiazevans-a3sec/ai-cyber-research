---
title: "Lo que los estándares no dicen de la superficie de ataque: cobertura de STIX, OCSF, D3FEND, UCO y CycloneDX para grafos de exposición"
author: "Javier Díaz Evans"
date: "2026-12-07"
lang: es
abstract: |
  Los grafos de exposición unen inventario, identidades, vulnerabilidades, controles e inteligencia de amenazas para razonar sobre rutas de ataque. Para que esos grafos sean portables y puedan intercambiarse, deberían apoyarse en estándares abiertos. Definimos un esquema de referencia mínimo de 16 entidades, 13 relaciones y 4 propiedades transversales, y medimos cuánto cubre cada uno de cinco estándares: STIX 2.1, OCSF 1.6, D3FEND 1.6, UCO y CycloneDX 1.6. Cada correspondencia se verifica automáticamente contra el fichero oficial del estándar (81 términos verificados). Ningún estándar cubre más del 70 % por sí solo (OCSF 0,70; STIX 0,58; D3FEND 0,36; CycloneDX 0,24; UCO 0,15). Combinándolos se llega al 92 %, pero cinco conceptos no tienen equivalente exacto en ninguno: alcanzabilidad entre activos, pertenencia a zona de red, capacidad de una identidad para autenticarse en un activo, validez temporal de un hecho y agentes de IA. Son precisamente los conceptos que construyen las rutas de ataque del defensor. Proponemos tratarlos como una extensión común, alineada con los estándares existentes.
---

# 1. Introducción y pregunta de investigación

La gestión continua de la exposición necesita un modelo del entorno: qué activos hay, quién puede entrar en ellos, qué software ejecutan, qué vulnerabilidades tienen, qué controles los protegen y qué amenazas usan esas debilidades. Muchas plataformas construyen ese modelo como un grafo, pero cada una con un esquema propio, lo que impide comparar, auditar o mover los datos entre herramientas.

Existen estándares abiertos maduros para partes del problema: STIX para inteligencia de amenazas, OCSF para eventos y hallazgos, D3FEND para técnicas defensivas, UCO para observables forenses y CycloneDX para listas de componentes. **Pregunta**: ¿cubren, solos o combinados, lo que necesita un grafo de exposición? ¿Qué falta?

# 2. Trabajo relacionado

STIX 2.1 (OASIS) modela objetos de dominio de inteligencia y sus relaciones. OCSF define un esquema de eventos y hallazgos, con objetos de grafo desde la versión 1.5. D3FEND es una ontología OWL de contramedidas enlazada con ATT&CK. UCO es una ontología para investigación forense y ciberseguridad. CycloneDX describe componentes de software, servicios y vulnerabilidades. Herramientas de rutas de ataque como BloodHound publican esquemas propios con relaciones de capacidad (por ejemplo, poder iniciar sesión o administrar un equipo). Hasta donde sabemos, no hay una medida publicada de cuánto cubren estos estándares un grafo de exposición completo.

# 3. Método

**Esquema de referencia**. Se definió a partir de la literatura de gestión de la exposición y de rutas de ataque, sin seguir ningún producto concreto:

- *16 entidades*: activo, identidad, componente de software, vulnerabilidad, debilidad (CWE), exposición (vulnerabilidad presente en un activo), control de seguridad, técnica de ataque, actor de amenaza, campaña, indicador, alerta, incidente, zona de red, cuenta cloud y agente de IA.
- *13 relaciones*: activo ejecuta software; software tiene vulnerabilidad; vulnerabilidad instancia de debilidad; identidad puede autenticarse en activo; identidad miembro de grupo; activo alcanza activo; activo en zona; control mitiga técnica; actor usa técnica; actor o campaña apunta a objetivo; indicador señala amenaza; campaña atribuida a actor; alerta sobre activo y caso.
- *4 propiedades transversales*: procedencia, confianza, validez temporal (desde/hasta) y momento de observación de cada hecho.

**Correspondencias**. Para cada concepto y estándar se asigna un ajuste: exacto (E, 1 punto), parcial (C, 0,5) o ninguno (N, 0). Es parcial si el término existe pero con otra semántica: por ejemplo, un evento observado frente a una capacidad persistente, o un atributo de texto frente a una entidad. Cada término E o C se acompaña de una cadena de evidencia que un script busca en el fichero oficial descargado (esquemas JSON de STIX y CycloneDX, especificación HTML de STIX, API pública de OCSF, JSON-LD de D3FEND, Turtle de UCO).

**Métricas**. Cobertura por estándar (media de puntos por clase de concepto) y cobertura de la unión (mejor ajuste de cualquier estándar para cada concepto).

# 4. Resultados

Los 81 términos asignados aparecen en los ficheros oficiales.

| Estándar | Entidades | Relaciones | Propiedades | Total |
| --- | --- | --- | --- | --- |
| OCSF 1.6 | 0,88 | 0,46 | 0,75 | **0,70** |
| STIX 2.1 | 0,56 | 0,50 | 0,88 | 0,58 |
| D3FEND 1.6 | 0,50 | 0,31 | 0,00 | 0,36 |
| CycloneDX 1.6 | 0,25 | 0,19 | 0,38 | 0,24 |
| UCO | 0,22 | 0,00 | 0,38 | 0,15 |
| **Unión de los cinco** | 0,97 | 0,88 | 0,88 | **0,92** |

**Cada estándar ve una parte.** OCSF es el más completo en entidades, porque describe lo que los sensores observan (equipos, usuarios, hallazgos, nube). STIX domina las relaciones de inteligencia: usa, apunta a, señala, atribuida a, mitiga. D3FEND aporta la topología de conocimiento (ejecuta, miembro de, conecta) y los controles, pero como ontología de clases, no de instancias. CycloneDX cubre bien la cadena componente → vulnerabilidad → CWE. UCO, orientado a forense, apenas cubre relaciones de exposición.

**Lo que no cubre ninguno.** Cinco conceptos no tienen equivalente exacto en ningún estándar:

1. **Activo alcanza activo**: OCSF registra conexiones observadas y D3FEND tiene `connects`, pero nadie modela la alcanzabilidad posible, que es la base de una ruta de ataque.
2. **Activo en zona**: solo existe como atributo de texto (`zone` en OCSF).
3. **Identidad puede autenticarse en activo**: OCSF registra autenticaciones ocurridas; la capacidad de hacerlo no está modelada.
4. **Validez temporal de un hecho**: STIX la tiene solo para indicadores; ningún estándar permite decir «esta relación fue cierta entre tal y tal fecha».
5. **Agente de IA**: ninguno lo modela como actor que decide y actúa en la versión analizada.

# 5. Discusión

Los huecos no son aleatorios. Los estándares existentes describen *lo que pasó* (eventos, hallazgos, inteligencia) o *lo que se sabe en general* (técnicas, contramedidas, componentes). Lo que falta es *lo que podría pasar en este entorno*: capacidades de acceso, alcanzabilidad y segmentación, con su vigencia en el tiempo. Eso es justo lo que diferencia un grafo de exposición de un repositorio de eventos o de inteligencia, y explica por qué cada producto de rutas de ataque inventa su propio esquema.

La propuesta práctica es no crear un estándar nuevo, sino una extensión pequeña, con IRIs propias y alineada con los cinco: entidades de los estándares donde existen (`device` de OCSF, `attack-pattern` de STIX, `DefensiveTechnique` de D3FEND, `component` de CycloneDX) y cinco elementos nuevos con semántica de capacidad (`puede_alcanzar`, `en_zona`, `puede_autenticarse_en`), validez temporal por hecho (`valido_desde`, `valido_hasta`) y una clase para agentes de IA. Expresada en LinkML o SHACL, permitiría validar e intercambiar grafos de exposición sin depender de un proveedor.

# 6. Limitaciones y amenazas a la validez

- El esquema de referencia y los ajustes son juicio experto de un solo autor. El script verifica que los términos *existen*, no que la asignación E/C/N sea la correcta; una segunda evaluación independiente con medida de acuerdo reforzaría el resultado.
- Pesar todos los conceptos por igual es una simplificación; en un grafo de rutas de ataque, las relaciones de capacidad pesan más.
- Se analizan versiones concretas. OCSF 1.9, posterior a la 1.6 usada aquí, añade objetos para agentes de IA, lo que reduciría a cuatro los conceptos sin cubrir.
- No se incluyen otros esquemas relevantes, como el de BloodHound o los de proveedores de nube, por ser de producto o de dominio limitado.

# 7. Conclusiones y trabajo futuro

Ningún estándar abierto cubre por sí solo un grafo de exposición, y su unión deja fuera las relaciones de capacidad y la validez temporal, que son el núcleo de las rutas de ataque. Proponemos una extensión mínima alineada con los estándares existentes.

Trabajo futuro: (1) segunda evaluación independiente del mapeo; (2) publicar la extensión en LinkML con validación SHACL y un conjunto de grafos sintéticos de ejemplo; (3) repetir la medida con OCSF 1.9 y la próxima versión de STIX.

# Reproducibilidad

`experimento/mapeo.csv` contiene las 165 asignaciones con su evidencia. `experimento/reproducir.sh` descarga los ficheros oficiales y ejecuta `cobertura.py`, que falla si algún término no aparece. Resultados de esta versión en `experimento/resultados.json`.

# Referencias

- OASIS. *STIX Version 2.1*. https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html
- OCSF. *Open Cybersecurity Schema Framework, 1.6.0*. https://schema.ocsf.io/
- MITRE. *D3FEND 1.6.0*. https://d3fend.mitre.org/
- Cyber Domain Ontology. *Unified Cyber Ontology (UCO)*. https://github.com/ucoProject/UCO
- OWASP. *CycloneDX 1.6*. https://cyclonedx.org/specification/overview/
- SpecterOps. *BloodHound*. https://github.com/SpecterOps/BloodHound
- LinkML. https://linkml.io/
- W3C. *Shapes Constraint Language (SHACL)*. https://www.w3.org/TR/shacl/
