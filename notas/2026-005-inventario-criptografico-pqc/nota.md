---
title: "Inventario criptográfico para migrar a poscuántica: qué ve la búsqueda de texto, qué ve el AST y qué no ve ninguno"
author: "Javier Díaz Evans"
date: "2026-12-10"
lang: es
abstract: |
  Migrar a criptografía poscuántica empieza por saber dónde se usa criptografía de clave pública vulnerable a un ordenador cuántico (RSA, curvas elípticas, Diffie-Hellman). En código fuente, ese inventario se hace casi siempre con búsquedas de texto. Comparamos esa técnica con un análisis del árbol sintáctico (AST) que resuelve importaciones y llamadas a API criptográficas conocidas. El corpus son los 100 paquetes más descargados de PyPI (8.798 ficheros), y la validación, 173 líneas etiquetadas a mano. La búsqueda de texto encuentra casi todo (exhaustividad ≤ 0,93), pero solo el 58 % de lo que marca es real (73 % si se descartan comentarios y docstrings). El AST no da falsos positivos, pero recupera como mucho el 37 %. La criptografía vulnerable propia se concentra en 5 de los 100 paquetes. Ninguno elige los grupos de intercambio de clave de TLS: esa parte, la más expuesta a «recoger ahora y descifrar después», la decide la biblioteca OpenSSL en ejecución. En 20 puntos el algoritmo lo determina la clave o el certificado, no el código. Además, la biblioteca base ya ofrece ML-KEM y ML-DSA, pero ninguno de sus consumidores los usa. Proponemos un inventario en tres capas (código, ejecución y datos) y lo expresamos como un CBOM en CycloneDX 1.6.
---

# 1. Introducción y pregunta de investigación

Los algoritmos de clave pública que protegen hoy el intercambio de claves y las firmas (RSA, ECDSA, ECDH, EdDSA, X25519, DH) quedarán rotos por un ordenador cuántico suficientemente grande. El NIST publicó en 2024 los primeros estándares poscuánticos (FIPS 203 ML-KEM, FIPS 204 ML-DSA y FIPS 205 SLH-DSA). En su calendario de transición (NIST IR 8547), los algoritmos vulnerables de 112 bits de seguridad quedan obsoletos después de 2030 y todos ellos quedan prohibidos después de 2035. El riesgo es inmediato para el intercambio de claves: un tráfico cifrado hoy se puede guardar y descifrar cuando exista la máquina («recoger ahora, descifrar después»).

Todas las guías de migración empiezan igual: hacer inventario. En código fuente, la práctica habitual es buscar nombres de algoritmos con expresiones regulares.

**Preguntas**: (1) ¿Qué precisión y qué exhaustividad tiene la búsqueda de texto frente a un análisis sintáctico? (2) ¿Dónde está la criptografía vulnerable en un árbol de dependencias típico? (3) ¿Qué parte del inventario no se puede sacar del código?

# 2. Trabajo relacionado

El NCCoE del NIST (SP 1800-38) y la CISA describen el descubrimiento criptográfico automatizado como primer paso de la migración, y CycloneDX 1.6 añadió los activos criptográficos (CBOM) para expresar su resultado. Existen herramientas de análisis estático que generan CBOM a partir del código (por ejemplo, las basadas en reglas de SonarQube) y escáneres de texto más simples. No hemos encontrado una medida publicada, sobre un corpus abierto y con verdad de referencia, de qué recupera y qué confunde cada técnica.

# 3. Método

**Corpus**. Los 100 paquetes más descargados de PyPI según la lista pública de top-pypi-packages del 1 de diciembre de 2026. De cada uno se usa la última versión publicada, con la URL y el sha256 fijados en `corpus.json`. Solo se extraen ficheros `.py`, sin instalar ni ejecutar nada: 8.798 ficheros. Se excluyen los tests y las copias embebidas (*vendored*) de otros paquetes, que están en pip, setuptools y openai y duplicarían hallazgos.

**Técnica A, búsqueda de texto**. Dieciocho expresiones regulares, una por familia de algoritmos, al estilo de un `grep` sin distinguir mayúsculas. Cada coincidencia se clasifica con el tokenizador de Python según la zona en la que cae: código, cadena, docstring o comentario.

**Técnica B, AST**. Se parsea cada fichero, se resuelven los alias de importación y se buscan referencias a API criptográficas conocidas: `cryptography.hazmat`, PyCryptodome, `ecdsa`, `rsa`, PyNaCl, paramiko, pyOpenSSL, `hashlib`, `hmac` y `ssl`. También se buscan identificadores de algoritmo en literales (`"RS256"`, `"ES384"`, `"ssh-ed25519"`…). Además, cada punto de decisión criptográfica se clasifica según su agilidad:

- *fijo*: el algoritmo está escrito en el código;
- *parametrizado*: llega en una variable, como en `hashlib.new(nombre)` o `getattr(hashes, alg)`;
- *agnóstico*: lo determina el dato, como en `load_pem_private_key` o al cargar un certificado X.509.

**Verdad de referencia**. Una línea es positiva si nombra o usa un algoritmo de clave pública vulnerable en código o en datos ejecutables: tipo, llamada, OID, nombre de curva o identificador de algoritmo. Comentarios, docstrings, mensajes de error y homónimos son negativos. Los algoritmos híbridos poscuánticos (ML-DSA-44 con Ed25519) también se etiquetan como negativos. Se etiquetaron a mano 173 líneas en tres estratos: 80 al azar de las que solo marca el texto (956), 40 al azar de las que marcan las dos técnicas (218) y las 53 que solo marca el AST. Las cifras se extrapolan con el peso de cada estrato. La verdad es la unión de lo que marcan las dos técnicas: lo que no marca ninguna queda fuera, así que **la exhaustividad es una cota superior** para ambas.

# 4. Resultados

## 4.1 Precisión y exhaustividad

| Técnica (líneas con algoritmo vulnerable) | Marcadas | Reales (est.) | Precisión | Exhaustividad (cota sup.) |
| --- | --- | --- | --- | --- |
| Texto | 1.174 | 684 | 0,58 (0,50–0,67) | 0,93 |
| Texto sin comentarios ni docstrings | 935 | 684 | 0,73 | 0,93 |
| AST | 271 | 271 | 1,00 | 0,37 (0,32–0,43) |

Los intervalos salen del intervalo de Wilson al 95 % de la proporción de positivos reales en el estrato que solo marca el texto (39 de 80; 0,38–0,60). En los otros dos estratos, todas las líneas etiquetadas resultaron reales (40 de 40 y 53 de 53).

**Por qué falla el texto.** Los falsos positivos son prosa y homónimos. La prosa está en comentarios, docstrings y mensajes de error («Only RSA keys are supported»). Los homónimos vienen de otros dominios: integrales y filtros *elípticos* en SciPy, `dh=` como derivada en una distribución, patrones de nombres de fichero (`id_ecdsa`) en un resaltador de sintaxis y un identificador de licencia SPDX. Cuatro de los ocho paquetes que marca el texto son falsos positivos completos.

**Por qué falla el AST.** Sus fallos son definiciones, no usos. La biblioteca base define sus propias clases (`class Ed25519PrivateKey`) sobre enlaces nativos que el AST no ve como API criptográfica, y mantiene tablas de OID y nombres de curva como datos (`name = "secp521r1"`, `RSA_WITH_SHA256 = ObjectIdentifier(...)`). Las definiciones ASN.1 de `pyasn1-modules` solo las encuentra el texto. Una tabla de API es precisa porque es estrecha: cada símbolo que se añade sube la exhaustividad.

## 4.2 Dónde está la criptografía vulnerable

| Paquete | Algoritmos vulnerables | Puntos fijos | Parametrizados | Agnósticos | Ofrece poscuántica |
| --- | --- | --- | --- | --- | --- |
| cryptography 51.0.1 | RSA, DSA, EC, ECDSA, ECDH, EdDSA, X25519/X448, DH | 234 | 0 | 0 | sí (ML-KEM, ML-DSA) |
| pyjwt 2.15.1 | RSA, EC, ECDSA, EdDSA | 68 | 1 | 5 | no |
| google-auth 2.63.4 | RSA, EC, ECDSA | 34 | 3 | 14 | no |
| botocore 1.44.22 | ECDSA | 1 | 4 | 0 | no |
| urllib3 2.8.0 | (depende del certificado) | 0 | 6 | 1 | no |

Además, `pyasn1-modules` define estructuras y OID de RSA y curvas elípticas que solo detecta el texto. En total, **5 de los 100 paquetes** contienen criptografía de clave pública vulnerable propia. Los consumidores (JWT, OAuth, firma de URL) la usan para **firmar**, no para establecer claves. El establecimiento de claves vive en TLS: **19 paquetes** abren conexiones con el módulo `ssl`, y **ninguno elige los grupos de intercambio de clave**, porque no hay ninguna llamada a `set_ecdh_curve` ni equivalente. Que una conexión negocie un intercambio híbrido poscuántico (X25519MLKEM768) depende entonces de la versión de OpenSSL con la que se ejecute Python, no del código.

**Oferta frente a adopción.** La biblioteca base ya expone ML-KEM y ML-DSA (36 líneas), pero ninguno de los cuatro consumidores la referencia todavía. La migración de un árbol de dependencias Python depende de unas pocas bibliotecas intermedias y del entorno de ejecución.

**Agilidad.** En el código propio hay 337 puntos fijos, 18 parametrizados y 20 agnósticos. En los agnósticos, el algoritmo lo trae la clave privada, el certificado o el JWKS que se cargue en ejecución: ningún análisis del código lo puede ver.

## 4.3 Hashes débiles

MD5 y SHA-1 aparecen en 17 paquetes, pero no tienen que ver con la amenaza cuántica, y en su mayoría no son usos de seguridad. Son autenticación HTTP *digest*, el *handshake* de WebSocket que exige el RFC 6455, claves de caché o sumas de integridad de descargas. Seis paquetes marcan explícitamente `usedforsecurity=False`. Un inventario que no distinga el uso convierte cada aparición en una alerta y entierra lo importante.

# 5. Propuesta: inventario en tres capas

1. **Código**: unión de las dos técnicas. El AST da los positivos seguros. El texto, filtrado por zona de token (fuera comentarios y docstrings), da los candidatos, que se revisan por fichero, no por línea. Cada hallazgo se atribuye al paquete que lo contiene, para saber qué biblioteca hay que actualizar y cuál es solo consumidora.
2. **Ejecución**: versión de OpenSSL (u otra biblioteca TLS) de cada imagen y grupos que negocia de verdad cada servicio, medidos desde fuera. Es donde se decide el intercambio de claves.
3. **Datos**: claves, certificados y JWKS en uso, con su algoritmo, tamaño y caducidad. Cubre los puntos agnósticos.

**Prioridad**: primero el establecimiento de claves (TLS, cifrado de claves con RSA), por el riesgo de recoger ahora y descifrar después. Después, las firmas de larga vida (firma de código, certificados raíz, evidencias). Por último, las firmas efímeras (tokens de minutos). Dentro de cada grupo, los puntos fijos cuestan un cambio de código, los parametrizados un cambio de configuración, y los agnósticos una rotación de claves o de certificados. El resultado se expresa como CBOM (CycloneDX 1.6, `assetType: algorithm`, `nistQuantumSecurityLevel: 0` para los vulnerables), con la ocurrencia de cada algoritmo y la dependencia de cada biblioteca respecto a él. El CBOM generado para este corpus (`experimento/cbom.json`) valida contra el esquema oficial.

# 6. Limitaciones y amenazas a la validez

- La verdad de referencia es la unión de las dos técnicas: lo que no detecta ninguna no se cuenta, así que ambas exhaustividades son cotas superiores.
- Una sola persona etiquetó la muestra, con asistencia de IA, y el autor la revisó. Las etiquetas están en `experimento/etiquetas.csv` para que se puedan revisar. El estrato que solo marca el texto (80 líneas) es el que más pesa en las cifras.
- El corpus son bibliotecas, no aplicaciones. Una aplicación añade su propio código y sus propias claves, y el reparto entre capas puede cambiar.
- Solo Python, y una única instantánea (diciembre de 2026). Las versiones de cada paquete están fijadas, pero el ranking de descargas cambia cada mes.
- La tabla de API del AST es manual. Ampliarla subiría su exhaustividad, aunque nunca cubriría los puntos agnósticos.

# 7. Conclusiones y trabajo futuro

La búsqueda de texto es exhaustiva pero ruidosa, y el AST es preciso pero miope: un inventario útil necesita las dos técnicas, y aun así solo ve el código. En un árbol de dependencias Python típico, la criptografía de clave pública vulnerable propia se concentra en cinco bibliotecas y se usa sobre todo para firmar. El intercambio de claves, que es lo urgente, lo decide la biblioteca TLS en ejecución, y una parte de los algoritmos la decide el dato. Por eso el inventario poscuántico es un problema de código, de ejecución y de datos a la vez, y el CBOM es el formato que permite unir las tres capas.

Trabajo futuro: (1) repetir el estudio con aplicaciones reales de código abierto y con otros lenguajes (Java, Go); (2) medir desde fuera los grupos TLS que negocian servicios públicos frente a la versión de OpenSSL declarada en su imagen; (3) añadir una segunda persona que etiquete y medir el acuerdo entre las dos.

# Reproducibilidad

`experimento/reproducir.sh` descarga los 100 paquetes con sha256 fijado (`descargar.py`) y ejecuta `inventario.py`, `medir.py`, `validar.py` y `cbom.py`, solo con la biblioteca estándar de Python. Salidas: `resultados.json`, `validacion.json`, `prioridad.csv` y `cbom.json`.

# Referencias

- NIST. *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*; *FIPS 204: Module-Lattice-Based Digital Signature Standard*; *FIPS 205: Stateless Hash-Based Digital Signature Standard*, 2024.
- NIST. *IR 8547: Transition to Post-Quantum Cryptography Standards*.
- NIST NCCoE. *SP 1800-38: Migration to Post-Quantum Cryptography*.
- CISA. *Strategy for Migrating to Automated Post-Quantum Cryptography Discovery and Inventory Tools*, 2024.
- OWASP CycloneDX. *Specification 1.6: Cryptography Bill of Materials (CBOM)*, 2024.
- Fette, I.; Melnikov, A. *RFC 6455: The WebSocket Protocol*, 2011.
- van Kemenade, H. *top-pypi-packages*. https://hugovk.github.io/top-pypi-packages/
