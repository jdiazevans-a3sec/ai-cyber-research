---
title: "¿Tiene cada sector sus propios huecos de detección? Cobertura de 7.028 reglas públicas sobre las técnicas de los grupos de ATT&CK que atacan cada sector"
author: "Javier Díaz Evans"
date: "2026-12-16"
lang: es
abstract: |
  Es habitual priorizar la ingeniería de detección por sector: «a la banca la atacan estos grupos, que usan estas técnicas, y para estas nos faltan reglas». Esta nota comprueba si los huecos de las reglas públicas cambian de verdad con el sector. Cruzamos los 178 grupos de MITRE ATT&CK Enterprise 20.1 y sus técnicas con 7.028 reglas maduras de tres repositorios abiertos (SigmaHQ, Splunk ESCU y Elastic detection-rules), y asignamos a cada grupo los sectores que nombra su descripción, con un extractor por palabras clave que acierta en 38 de 40 pares revisados a mano. Las técnicas que alguna regla madura declara cubrir son el 90–94 % de las de cada sector, y el 96–98 % si se pondera por el número de grupos que las usan. Ningún sector se aleja de lo que daría un conjunto de grupos elegidos al azar del mismo tamaño (percentiles entre 0,04 y 0,96 en 60 comparaciones). Solo energía tiene un repertorio propio robusto (24 técnicas usadas más que por el resto aun quitando su grupo más activo); en los demás sectores el perfil propio es nulo o depende de un solo grupo. El sector, por tanto, no explica los huecos. Lo que sí los explica es la plataforma y la antigüedad de la técnica. Por plataforma, la cobertura exacta va del 79 % en Windows al 54 % en macOS y al 29 % en ESXi. Por antigüedad, las técnicas dadas de alta en ATT&CK desde 2023 están cubiertas en un 57 %, frente al 92 % de las anteriores. Además, uno de los tres repositorios etiqueta 411 reglas con 12 identificadores que ATT&CK ya revocó. Concluimos que un mapa de huecos útil se construye por plataforma del parque propio y por versión de ATT&CK, y que el sector sirve, como mucho, para ordenar dentro de lo que ya falta. También advertimos que una etiqueta en una regla pública no es una detección funcionando.
---

# 1. Introducción y preguntas

Un servicio de detección no puede escribir reglas para las más de 700 técnicas y subtécnicas de ATT&CK a la vez. Una forma habitual de priorizar es por amenaza: se buscan los grupos que atacan al sector del cliente, se reúnen las técnicas que usan y se comprueba cuáles no tienen regla. El resultado se suele presentar como «los huecos de detección del sector financiero» o «del sector salud».

Esa práctica supone dos cosas: que los grupos de cada sector usan técnicas distintas, y que las reglas disponibles cubren unas técnicas mejor que otras de forma que el sector importe. Esta nota pone a prueba las dos suposiciones con datos abiertos. Responde a tres preguntas:

1. **Cobertura.** ¿Qué fracción de las técnicas que usan los grupos de cada sector tiene al menos una regla pública madura?
2. **Diferencia.** ¿Cambia esa fracción con el sector más de lo que cambiaría con un conjunto de grupos elegido al azar?
3. **Causa.** Si los huecos no dependen del sector, ¿de qué dependen?

# 2. Trabajo relacionado

ATT&CK (Strom et al., 2018) describe las técnicas de los adversarios y, en sus páginas de grupo, los procedimientos observados en informes públicos. DeTT&CT (Bakker y Bouman, 2019–) propone puntuar por separado la visibilidad (qué datos se recogen) y la detección (qué reglas hay) por técnica, y priorizar con los grupos que importan a la organización. El proyecto Sightings del Center for Threat-Informed Defense (MITRE CTID, 2021) estima la frecuencia de cada técnica a partir de observaciones reales. Virkud et al. (2024) comparan cómo etiquetan ATT&CK las reglas de Sigma, Splunk, Elastic y Carbon Black. Encuentran coberturas compartidas, zonas de la matriz poco usadas y técnicas que no parecen implementables como regla, y concluyen que la cobertura de ATT&CK es una medida limitada de la postura. En la práctica, CardinalOps (2025) informa de que los SIEM en producción que analiza cubren de media el 21 % de las técnicas de ATT&CK. Esa cifra mide reglas desplegadas, no reglas disponibles, y es la distancia que esta nota no puede medir. No conocemos un trabajo que contraste la priorización *por sector* con una referencia aleatoria.

# 3. Datos

Todas las fuentes son públicas y tienen versión fijada (`experimento/descargar.sh`):

| Fuente | Versión | Reglas sin retirar | Maduras con técnica |
| --- | --- | --- | --- |
| SigmaHQ (`rules`, `rules-emerging-threats`, `rules-threat-hunting`) | r2026-07-01 (552f3fe) | 3.749 | 2.874 |
| Splunk Security Content (ESCU) | v6.12.0 (e8453b2) | 2.234 | 1.919 |
| Elastic detection-rules | `main` del 2026-12-16 (3588ec2) | 2.323 | 2.235 |
| MITRE ATT&CK Enterprise | 20.1 | 178 grupos, 706 técnicas y subtécnicas vigentes | — |

Una regla es **madura** si su fuente la declara lista para producción: en Sigma, estado `stable` o `test` y fuera de la carpeta de caza; en ESCU, estado `production` y tipo distinto de `Hunting`; en Elastic, `maturity = production` y que no sea un *building block*. Las retiradas o en carpetas de obsoletas no se cuentan.

No se usa ningún dato de clientes ni de ninguna organización.

# 4. Método

## 4.1 Técnicas de cada grupo

Para cada grupo vigente tomamos las técnicas que ATT&CK le asocia con una relación `uses` directa. Como análisis de sensibilidad usamos también un conjunto **ampliado**: las técnicas del software que usa el grupo y de las campañas que se le atribuyen. Dejamos fuera de la medida las técnicas cuyas únicas tácticas son Reconocimiento o Desarrollo de recursos, porque ocurren fuera de la red de la víctima y la telemetría propia no las ve. Con relaciones directas quedan 435 técnicas visibles usadas por algún grupo; con el conjunto ampliado, 509.

## 4.2 Sector de cada grupo

ATT&CK no tiene un campo de sector. Lo extraemos de la descripción de cada grupo con un diccionario de palabras clave para 12 sectores: financiero, telecomunicaciones, salud, gobierno, defensa, energía, educación e investigación, industria, tecnología, transporte, comercio y hostelería, y medios. Antes de buscar, quitamos frases que nombran a quien ataca o a una técnica y no a la víctima, como «patrocinado por el gobierno de», «Ministerio de Seguridad del Estado», «ingeniería social» o «tecnología operacional».

El diccionario y las frases excluidas se ajustaron sobre una primera muestra de 40 pares (grupo, sector), en la que 33 eran correctos. Después lo comprobamos sobre una muestra nueva de 40 pares, con otra semilla: 38 correctos, una precisión del 95 % (IC 95 %, Wilson: 83–99 %). Los dos errores asignan un sector a partir de lo que el grupo roba o del vector que usa, no de a quién ataca. La muestra está en `experimento/muestra_sectores.csv`. El juicio de cada par lo hizo el asistente de IA; el autor lo revisa antes de pasar la nota a revisada. No medimos la exhaustividad: 49 de los 178 grupos (28 %) quedan sin sector porque su descripción no lo nombra.

## 4.3 Cobertura

Una técnica está **cubierta** si al menos una regla madura de cualquiera de las tres fuentes la declara en sus etiquetas. Usamos dos criterios:

- **Exacta**: la regla etiqueta esa misma técnica o subtécnica.
- **Por familia**: basta con que etiquete la técnica madre o una subtécnica hermana.

Las etiquetas que apuntan a identificadores revocados se traducen a su sustituto con la relación `revoked-by` de ATT&CK 20.1. Para cada sector damos la fracción de técnicas cubiertas y una versión **ponderada**, en la que cada técnica pesa tanto como el número de grupos del sector que la usan.

Para la **plataforma**, cada regla recibe las plataformas de ATT&CK que corresponden a lo que declara leer: el `logsource` en Sigma, `data_source` en ESCU y las etiquetas `OS:`, `Data Source:` y `Domain:` en Elastic. Una técnica cuenta como cubierta en una plataforma solo si la etiqueta una regla de esa plataforma.

## 4.4 Comparación con el azar

Para saber si un sector se distingue, comparamos su cobertura ponderada con la de 2.000 conjuntos de grupos elegidos al azar, del mismo tamaño que el sector (semilla fija). El resultado es el percentil del sector en esa distribución, para el total y por plataforma (Windows, Linux, macOS, ESXi). Un sector con huecos propios saldría en un extremo.

Para ver si un sector tiene un repertorio propio, comparamos, técnica por técnica, cuántos grupos del sector la usan frente al resto de grupos (prueba exacta de Fisher unilateral, solo técnicas usadas por al menos 3 grupos del sector, corrección de Benjamini-Hochberg al 5 % dentro de cada sector). Como sensibilidad repetimos la prueba quitando el grupo del sector con más técnicas.

# 5. Resultados

## 5.1 Cobertura por sector

| Sector | Grupos | Técnicas visibles | Cubiertas, exacta (IC 95 %) | Ponderada | Por familia | Percentil frente al azar |
| --- | --- | --- | --- | --- | --- | --- |
| Todos los grupos | 178 | 435 | 86,9 % (83,4–89,8) | 96,9 % | 96,5 % | — |
| Gobierno | 70 | 313 | 90,7 % (87,0–93,5) | 97,2 % | 97,8 % | 0,72 |
| Defensa | 42 | 292 | 92,5 % (88,9–95,0) | 97,5 % | 98,0 % | 0,79 |
| Financiero | 26 | 259 | 93,0 % (89,3–95,6) | 97,0 % | 98,5 % | 0,50 |
| Industria | 25 | 236 | 92,4 % (88,3–95,1) | 97,1 % | 99,2 % | 0,52 |
| Educación e investigación | 24 | 274 | 91,2 % (87,3–94,0) | 96,5 % | 98,5 % | 0,31 |
| Tecnología | 24 | 256 | 92,6 % (88,7–95,2) | 96,9 % | 97,7 % | 0,48 |
| Telecomunicaciones | 23 | 262 | 93,5 % (89,9–95,9) | 97,1 % | 98,9 % | 0,54 |
| Energía | 19 | 262 | 90,1 % (85,9–93,1) | 96,0 % | 97,3 % | 0,19 |
| Salud | 19 | 218 | 94,0 % (90,1–96,5) | 97,7 % | 98,6 % | 0,74 |
| Medios | 16 | 209 | 92,3 % (87,9–95,2) | 96,2 % | 98,6 % | 0,26 |
| Comercio y hostelería | 11 | 228 | 92,5 % (88,4–95,3) | 96,1 % | 98,2 % | 0,25 |
| Transporte | 11 | 178 | 93,8 % (89,3–96,5) | 97,2 % | 98,3 % | 0,50 |

Los intervalos de confianza de los doce sectores se solapan. La cobertura ponderada va del 96,0 % al 97,7 %. Ningún sector cae en un extremo de la distribución aleatoria: en las 60 comparaciones (12 sectores por 5 cortes) el percentil está entre 0,04 y 0,96, y solo dos quedan fuera del intervalo 0,05–0,95, que es lo que cabe esperar por azar en 60 pruebas. «Todos los grupos» sale más bajo que cualquier sector porque reúne más técnicas raras (435, frente a 178–313 por sector), que son las que menos reglas tienen.

El conjunto ampliado (software y campañas) no cambia la conclusión: 509 técnicas visibles, 86,8 % cubiertas con criterio exacto y 93,7 % ponderado.

**Respuesta a las preguntas 1 y 2:** las reglas públicas maduras declaran cubrir casi todo lo que usan los grupos de cada sector, y el sector no cambia la cifra más que el azar.

## 5.2 Qué falta: plataforma

| Plataforma | Técnicas visibles | Cubiertas, exacta (IC 95 %) | Por familia | Ponderada | Huecos más usados |
| --- | --- | --- | --- | --- | --- |
| Windows | 370 | 79,2 % (74,8–83,0) | 92,4 % | 93,3 % | T1657 Robo financiero, T1566.003 *Spearphishing* por servicio, T1199 Relación de confianza |
| Linux | 280 | 64,6 % (58,9–70,0) | 82,9 % | 85,3 % | T1087.002 Cuentas de dominio, T1027.002 Empaquetado, T1564.003 Ventana oculta |
| macOS | 280 | 53,6 % (47,7–59,3) | 72,5 % | 74,4 % | T1057 Descubrimiento de procesos, T1041 Exfiltración por el canal C2, T1056.001 Registro de teclas |
| ESXi | 107 | 29,0 % (21,2–38,2) | 37,4 % | 40,8 % | T1036.005 Nombre o ruta legítimos, T1071.001 Protocolos web, T1190 Explotación de aplicación expuesta |
| IaaS | 78 | 83,3 % (73,5–90,0) | 88,5 % | 85,1 % | T1049 Conexiones de red, T1518.001 Software de seguridad, T1654 Enumeración de registros |
| SaaS | 58 | 70,7 % (58,0–80,8) | 84,5 % | 75,3 % | T1119 Recolección automatizada, T1213.006 Bases de datos |
| Office Suite | 67 | 64,2 % (52,2–74,6) | 83,6 % | 73,9 % | T1119 Recolección automatizada, T1534 *Spearphishing* interno |
| Identity Provider | 44 | 79,5 % (65,5–88,8) | 90,9 % | 83,0 % | T1189 Descarga al navegar, T1036.010 Nombre de cuenta engañoso |
| Contenedores | 38 | 65,8 % (49,9–78,8) | 76,3 % | 75,6 % | T1068 Escalada por vulnerabilidad, T1110 Fuerza bruta |
| Equipos de red | 78 | 65,4 % (54,3–75,0) | 80,8 % | 88,7 % | T1056.001 Registro de teclas, T1059.004 Shell de Unix, T1072 Herramientas de despliegue |

La plataforma separa mucho más que el sector. Entre Windows y ESXi hay 50 puntos de cobertura exacta y los intervalos no se tocan. Dentro de cada plataforma, el sector tampoco cambia la cifra: en ESXi, por ejemplo, la cobertura ponderada de los sectores va del 37 % al 47 %, y todos sus percentiles frente al azar quedan entre 0,04 y 0,96.

## 5.3 Qué falta: antigüedad y versión de ATT&CK

| Alta de la técnica en ATT&CK | Técnicas visibles | Cubiertas, exacta |
| --- | --- | --- |
| Hasta 2022 | 370 | 92,2 % (89,0–94,5) |
| 2023–2026 | 65 | 56,9 % (44,8–68,2) |

Las técnicas recientes son la mayor fuente de huecos. Seis de los quince huecos más usados por todos los grupos se dieron de alta desde 2023, como T1680 Descubrimiento de almacenamiento local (2025), T1027.016 Inserción de código basura (2025) y T1678 Retraso de ejecución (2025).

En abril de 2026, ATT&CK creó la táctica Debilitamiento de defensas (*Defense Impairment*) y revocó T1562, sus subtécnicas y dos subtécnicas de T1070, que pasaron a T1685, T1686 y T1689. SigmaHQ y ESCU ya usan los identificadores nuevos. Elastic, en su rama principal de diciembre de 2026, sigue etiquetando 411 reglas con 12 identificadores revocados. Sin traducirlos, la cobertura agregada baja solo del 86,9 % al 86,7 %, pero quien cruce las reglas de esa fuente con ATT&CK 20.1 sin la tabla `revoked-by` verá como huecos técnicas que sí tienen regla.

## 5.4 Qué falta: profundidad y táctica

De las 435 técnicas visibles, 57 (13 %) no tienen ninguna regla madura exacta, 72 (17 %) la tienen en una sola de las tres fuentes, 94 en dos y 212 (49 %) en las tres. Cada fuente por separado cubre bastante menos que la unión: SigmaHQ el 67,6 %, ESCU el 62,3 % y Elastic el 76,1 %. Quien use una sola fuente tiene entre 11 y 25 puntos menos que la unión.

Por táctica, la parte sin cubrir del uso ponderado se concentra en Mando y control (7,3 %), Exfiltración (7,3 %), Recolección (5,5 %) y Sigilo (4,7 %). En Movimiento lateral y Escalada de privilegios es cero.

## 5.5 ¿Tiene cada sector técnicas propias?

| Sector | Técnicas probadas | Propias del sector | Sin el grupo con más técnicas | Ejemplos (grupos del sector; veces más que el resto) |
| --- | --- | --- | --- | --- |
| Energía | 120 | 35 | 24 | T1210 Explotación de servicios remotos (7; 5,5), T1003.004 Secretos LSA (6; 5,6), T1040 Captura de red (5; 5,9), T1056.001 Registro de teclas (9; 3,2) |
| Transporte | 62 | 10 | 1 | T1071.004 DNS (4; 5,9), T1110.003 *Password spraying* (4; 5,4), T1583.001 Dominios (8; 2,7) |
| Comercio y hostelería | 68 | 6 | 3 | T1569.002 Ejecución de servicios (5; 5,1), T1553.002 Firma de código (6; 3,5), T1486 Cifrado para impacto (5; 4,1) |
| Educación e investigación | 124 | 4 | 0 | T1586.002 Cuentas de correo (7; 3,7), T1114.003 Reglas de reenvío (4; 5,9) |
| Salud | 86 | 2 | 0 | T1087.002 Cuentas de dominio (9; 2,8), T1547.004 DLL de Winlogon (3; 9,4) |
| Financiero, industria, telecomunicaciones | 98–109 | 1 cada uno | 0–1 | T1543.002 Servicio systemd (financiero; 4; 6,9) |
| Gobierno, defensa, tecnología, medios | 79–200 | 0 | 0–2 | — |

Solo energía tiene un repertorio propio que resiste quitar su grupo con más técnicas: sigue con 24 técnicas, sobre todo de movimiento lateral, robo de credenciales y captura en red, coherentes con intrusiones que buscan llegar a sistemas industriales. En transporte, educación y salud el perfil depende de un solo grupo: sin él queda en 0 o 1. Los grandes sectores (gobierno, defensa) no tienen ninguna técnica propia porque sus grupos son casi la población entera.

Que un sector tenga técnicas propias no cambia su cobertura: de las 35 técnicas propias de energía, las 29 que deja ver la telemetría tienen todas alguna regla madura (las otras 6 son de Reconocimiento o Desarrollo de recursos). Sirven para otra cosa: para elegir qué técnicas emular o cazar primero en un cliente de ese sector.

**Respuesta a la pregunta 3:** los huecos dependen de la plataforma, de la antigüedad de la técnica y de la fuente de reglas que se use, no del sector.

# 6. Discusión: ¿cómo priorizar entonces?

**El sector no basta para ordenar el trabajo.** Los grupos que ATT&CK documenta comparten la mayor parte de su repertorio, y las técnicas más usadas (las que dominan cualquier ponderación por grupos) son también las más cubiertas. El resultado es que un «mapa de huecos del sector financiero» hecho con reglas públicas se parece mucho al de cualquier otro sector. El sector puede servir para ordenar dentro de lo que ya falta, o para elegir qué emular o cazar primero (en energía, con su repertorio propio, más que en ningún otro), pero no para decidir qué falta.

**El parque decide.** Un cliente con hipervisores ESXi, equipos macOS o servidores Linux expuestos tiene huecos de 30 a 50 puntos más grandes que uno solo con Windows, y eso no lo cambia su sector. Por eso el primer corte de un mapa de huecos útil es el inventario: qué plataformas hay, y si llega su telemetría al SIEM. Ese inventario es lo que DeTT&CT llama visibilidad.

**La versión de ATT&CK es parte del dato.** Una tabla de cobertura sin la versión de ATT&CK y sin traducir los identificadores revocados mezcla huecos reales con huecos de etiquetado. Las técnicas nuevas tardan años en recibir reglas. Revisar cada nueva versión de ATT&CK es, por tanto, una tarea de ingeniería de detección con fecha, no un detalle de mantenimiento.

**Una etiqueta no es una detección.** Todas estas cifras son cotas superiores. Una regla pública que etiqueta una técnica puede cubrir un solo procedimiento de muchos (Virkud et al., 2024), puede no estar desplegada, y puede no tener los datos que necesita. La distancia entre el 87–97 % de esta nota y el 21 % que informa CardinalOps (2025) para SIEM en producción muestra que el cuello de botella no es encontrar reglas, sino desplegarlas con su telemetría y comprobar que disparan. Una medida operativa, como la visibilidad de detección validada por emulación, debería contar solo técnicas con una detección que haya disparado o se haya validado, nunca reglas disponibles.

# 7. Limitaciones

- **Sesgo de ATT&CK.** Las páginas de grupo recogen lo que se ha publicado, con más espionaje estatal (gobierno, 70 grupos) que crimen financiero, y sus técnicas son las observadas en informes, no el repertorio completo.
- **Circularidad.** Las reglas públicas y las páginas de ATT&CK beben de los mismos informes, lo que puede inflar la cobertura de las técnicas documentadas.
- **Sector heurístico.** El extractor acierta en el 95 % de una muestra, pero no medimos la exhaustividad, y el 28 % de los grupos queda sin sector.
- **Etiquetas, no comportamiento.** No ejecutamos ninguna regla ni comprobamos que su lógica detecte la técnica que declara.
- **Madurez declarada.** Cada fuente define «madura» a su manera.
- **Plataforma inferida.** La plataforma de cada regla sale de palabras clave en lo que declara leer. Un 7 % de las reglas maduras no recibe ninguna.
- **Instantáneas distintas.** SigmaHQ es de julio de 2026 y las otras dos fuentes de diciembre. Una versión posterior de SigmaHQ podría cubrir más técnicas recientes.

# 8. Conclusiones

Con reglas públicas y ATT&CK 20.1, el sector no explica los huecos de detección: las técnicas de los grupos de cada sector están cubiertas al 90–94 % (96–98 % ponderado) y ningún sector se distingue de un conjunto de grupos elegido al azar. Lo que sí explica los huecos es la plataforma (de 79 % en Windows a 29 % en ESXi), la antigüedad de la técnica (57 % para las dadas de alta desde 2023) y la fuente de reglas (de 11 a 25 puntos menos usando una sola). Para priorizar la ingeniería de detección recomendamos empezar por el inventario de plataformas y su telemetría, fijar la versión de ATT&CK y traducir los identificadores revocados, y usar el sector solo para ordenar dentro de lo que falta. Toda cifra de cobertura basada en etiquetas es una cota superior. Lo que importa medir es la detección desplegada y validada.

# Reproducibilidad

`experimento/reproducir.sh` descarga las cuatro fuentes con versión fijada (`descargar.sh`, con comprobación SHA-256 de ATT&CK) y regenera `reglas.json`, `sectores.json`, `muestra_sectores.csv` y `resultados.json`. Necesita Python 3.11 o posterior y PyYAML (`requisitos.txt`), y tarda unos 30 segundos sin contar la descarga. La comparación con el azar usa la semilla 20261216.

# Uso de IA

El código del experimento y el borrador de la nota se escribieron con ayuda de un asistente de IA (Claude). El asistente juzgó la muestra de sectores. El autor revisa ese juicio, el método, las cifras y el texto antes de pasar la nota a revisada, y es responsable del contenido.

# Referencias

- Bakker, M. y Bouman, R. (2019–). *DeTT&CT: Detect Tactics, Techniques & Combat Threats*. https://github.com/rabobank-cdc/DeTTECT
- CardinalOps (2025). *State of SIEM Detection Risk*. Resumen en Help Net Security, 9 de junio de 2025: https://www.helpnetsecurity.com/2025/06/09/siem-detection-coverage/
- Elastic (2026). *detection-rules*, commit 3588ec2. https://github.com/elastic/detection-rules
- MITRE (2026). *ATT&CK Enterprise* v20.1. https://github.com/mitre-attack/attack-stix-data
- MITRE Center for Threat-Informed Defense (2021). *Sightings Ecosystem*. https://ctid.mitre.org/
- SigmaHQ (2026). *Sigma rules*, release r2026-07-01. https://github.com/SigmaHQ/sigma
- Splunk (2026). *Security Content (ESCU)* v6.12.0. https://github.com/splunk/security_content
- Strom, B. E. et al. (2018). *MITRE ATT&CK: Design and Philosophy*. MITRE Technical Report MTR180360.
- Virkud, A., Inam, M. A., Riddle, A., Liu, J., Wang, G. y Bates, A. (2024). How does Endpoint Detection use the MITRE ATT&CK Framework? *33rd USENIX Security Symposium*.
