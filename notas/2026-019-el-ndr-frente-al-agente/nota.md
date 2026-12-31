---
title: "¿Ve el NDR al agente? Lo que miran las 53.332 reglas activas de ET Open para Suricata y las detecciones de Zeek"
author: "Javier Díaz Evans"
date: "2026-12-31"
lang: es
abstract: |
  Las notas 2026-017 y 2026-018 concluyeron que el SIEM llega tarde a la fase rápida de un ataque, y que el EDR la para sobre todo cuando el atacante trae su propio binario. Ambas apuntaban al NDR, la detección en la red, como pieza para ver lo que un agente hace entre equipos y despacio. Esta nota mide qué mira hoy el contenido público de NDR, sin capturar tráfico ni ejecutar nada. Estudiamos las 53.332 reglas activas de ET Open para Suricata (versión 11367) y las detecciones que trae Zeek en su distribución. El 52 % de las reglas solo busca un indicador conocido: un dominio en DNS o en el SNI, una dirección o una huella TLS. Otro 52 % necesita leer la carga en claro (HTTP, protocolos propios en TCP) y deja de ver el tráfico si va cifrado sin descifrarlo. De las reglas que declaran táctica de ATT&CK, el 54 % es de mando y control y el 36 % de acceso inicial; descubrimiento es el 1 %, movimiento lateral el 0,6 % y acceso a credenciales casi el 0 %. Solo 25 reglas exigen que origen y destino sean equipos internos, y 186 miran protocolos de movimiento lateral (SMB, RDP, SSH, DCE/RPC). Las 382 reglas de ritmo cuentan en una ventana de 2 minutos de mediana y nunca de más de una hora, así que, en la mediana, una misma clave puede hacer 120 acciones por hora sin alerta. Zeek trae tres detecciones de ritmo (SSH, FTP e inyección SQL), que toleran de 58 a 588 intentos por hora, y ninguna de escaneo ni de balizas. Solo 3 reglas señalan el uso de un servicio legítimo de IA, y una sola la consulta DNS a la API de un proveedor de modelos. Concluimos que el NDR público mira sobre todo el canal de mando y control conocido de malware conocido: ve poco del tráfico entre equipos internos, nada de la periodicidad y casi nada de un agente que usa la nube y la API de un modelo. Para que sea la pieza con memoria larga que piden las notas anteriores, hace falta detección por comportamiento: flujos este-oeste, balizas y ritmo acumulado por horas.
---

# 1. Introducción y preguntas

La nota 2026-017 midió que el SIEM, por su programación por lotes, llega tarde a la ruptura (el paso del primer equipo a los demás) y que sus ventanas son cortas para un atacante paciente. La nota 2026-018 midió que el EDR para la fase rápida en el momento, pero sobre todo cuando el atacante trae su propio binario, y que recuerda como mucho cinco minutos. Las dos dejaban el mismo hueco: lo que un agente hace entre equipos, con herramientas del sistema y sin prisa. La pieza que, en principio, ve ese tráfico es el NDR. Hacemos cuatro preguntas sobre el contenido público de NDR:

- **P1.** ¿Cuántas reglas buscan un indicador conocido y cuántas un comportamiento?
- **P2.** ¿Cuántas siguen viendo el tráfico si va cifrado y no se descifra?
- **P3.** ¿Qué fases del ataque cubren, y cuánto miran el tráfico entre equipos internos?
- **P4.** ¿A qué ritmo puede ir un atacante sin que salte una regla, y qué hay para balizas y para el uso de un modelo de IA?

# 2. Trabajo relacionado

Suricata y Zeek son los motores abiertos de detección en red más usados, y ET Open es el conjunto de reglas público de referencia para Suricata (Proofpoint, 2026). Es conocido que las firmas de red dependen de la carga en claro, y que el cifrado empuja la detección hacia los metadatos (DNS, SNI, huellas JA3 y JA4) y hacia el análisis de flujos. La detección de balizas por periodicidad existe en herramientas aparte, no en las reglas de firma. Esta nota no compara motores ni mide su acierto: cuenta qué miran las reglas que se publican, con la misma pregunta que las notas 2026-016 a 2026-018 hicieron al SIEM y al EDR.

# 3. Datos y método

## 3.1 Fuentes

- **ET Open para Suricata 7.0.3**, versión 11367 (publicada el 2026-12-30, descargada el 2026-12-31): 72.860 reglas, de las que 53.332 están activas por omisión. ET Open no versiona sus descargas, así que fijamos la huella sha256 del paquete.
- **Zeek** (`zeek/zeek`, commit 13366d6): los 499 scripts de su distribución.

## 3.2 Clasificación de las reglas de ET Open

Para cada regla activa leemos su protocolo, las direcciones de origen y destino, los buferes en los que busca contenido (por ejemplo `dns.query`, `tls.sni`, `http.uri`) y sus metadatos.

- **Anclaje (P1).** Es *indicador* si todo lo que busca es un nombre, una dirección o una huella (DNS, SNI, Host de HTTP, certificado, JA3/JA4, o direcciones IP en la cabecera); es *contenido* si busca algo más en la carga.
- **Visible con cifrado (P2).** Una regla sigue viendo el tráfico cifrado sin descifrarlo si su protocolo es DNS, TLS, QUIC, SSH o IP, o si solo mira metadatos de TLS o de DNS. Las que buscan en HTTP, en el contenido de TCP o en otros protocolos de aplicación necesitan la carga en claro.
- **Tácticas e interno (P3).** Usamos la táctica de ATT&CK que ET declara en sus metadatos (la trae el 53 % de las reglas). Contamos como interna la regla cuyo origen y destino son `$HOME_NET`, y como lateral la que mira SMB, DCE/RPC, RDP, Kerberos, LDAP, NTLM, NFS, Telnet, SNMP o SSH.
- **Ritmo (P4).** En las reglas con `threshold` de tipo umbral o con `detection_filter`, el ritmo máximo sin alerta es (N − 1) acciones por ventana, como en la nota 2026-017. Las de tipo `limit` solo limitan alertas repetidas y no cuentan.

Revisamos a mano 20 reglas activas sacadas al azar (semilla 19) para comprobar el anclaje y la visibilidad con cifrado.

## 3.3 Zeek

Leemos los umbrales de las detecciones de ritmo que trae Zeek y buscamos scripts de escaneo o que mencionen balizas.

# 4. Resultados

## 4.1 La mitad de las reglas busca un indicador conocido (P1)

El 52,0 % de las 53.332 reglas activas solo busca un indicador: casi siempre un dominio en una consulta DNS o en el SNI de TLS. El 26,2 % declara una familia de malware concreta. Por categorías, las reglas de malware (19.623), las de aplicaciones web concretas (6.117) y las de dominios dinámicos (6.107) son el 60 % del total. Un atacante con infraestructura nueva o que usa servicios legítimos en la nube no coincide con estas reglas hasta que alguien publica su indicador.

## 4.2 La otra mitad necesita la carga en claro (P2)

El 52,3 % de las reglas busca en la carga de HTTP, de TCP o de otro protocolo de aplicación, y deja de ver el tráfico si va cifrado y no se descifra. Solo el 47,7 % sigue viendo algo con cifrado, y el 96 % de esas reglas son indicadores en DNS o en el SNI. La revisión a mano confirmó la clasificación en las 20 reglas de la muestra.

## 4.3 Mando y control y acceso inicial; casi nada entre equipos (P3)

| Táctica (reglas que la declaran: 28.347) | % |
|---|---|
| Mando y control | 53,7 |
| Acceso inicial | 35,7 |
| Desarrollo de recursos | 2,6 |
| Evasión de defensas | 2,3 |
| Exfiltración | 2,3 |
| Descubrimiento | 1,0 |
| Movimiento lateral | 0,6 |
| Acceso a credenciales | 0,0 (2 reglas) |

Solo 25 reglas exigen que origen y destino sean equipos internos, y solo 186 miran protocolos de movimiento lateral. El NDR público mira la frontera: lo que entra y lo que sale hacia el mando y control. El tráfico este-oeste, que es por donde se mueve el atacante tras la ruptura, apenas tiene reglas.

## 4.4 Ritmo, balizas e IA (P4)

| Medida | Valor |
|---|---|
| Reglas de ritmo en ET Open | 382 |
| Ventana | mediana 2 min; 44,5 % de 1 min o menos; máximo 1 h |
| Acciones por hora sin alerta (mediana) | 120 |
| Zeek, fuerza bruta en SSH | 30 intentos en 30 min (58 por hora sin alerta) |
| Zeek, fuerza bruta en FTP | 20 en 15 min (76 por hora) |
| Zeek, inyección SQL en HTTP | 50 en 5 min (588 por hora) |
| Zeek, escaneo o balizas | ninguna detección en su distribución |
| Reglas sobre el uso de un servicio legítimo de IA | 3 (una, la consulta DNS a la API de un proveedor) |

Las reglas de ritmo de la red son todavía más cortas que las del SIEM (15 minutos de mediana en la nota 2026-017): con ventanas de dos minutos, basta espaciar las acciones para no llegar nunca al umbral. Ninguna regla mira la periodicidad: una baliza que llama cada diez minutos a un dominio sin historial no salta salvo que el dominio esté en una lista. De las 29 reglas que nombran un servicio de IA, 26 son malware, señuelos con nombre de IA, un exploit o coincidencias de nombre. Solo 3 señalan el uso de un servicio legítimo, y solo una mira la API de un proveedor de modelos (la consulta DNS a la de OpenAI); ninguna mira la de los demás.

# 5. Implicaciones para el NDR, el SIEM y el EDR

- **El NDR público es una lista de lo ya visto.** La mitad de sus reglas busca un indicador publicado. Contra un agente que monta infraestructura nueva o se esconde en servicios legítimos, esas reglas llegan después del primer informe. Hace falta detección por comportamiento: dominios jóvenes, destinos raros para ese equipo, volumen y horario.
- **Mirar este-oeste.** Lo que las notas 2026-017 y 2026-018 dejaban sin cubrir (descubrimiento, credenciales, movimiento lateral) es tráfico entre equipos internos, y es lo que menos reglas tiene aquí. Un NDR útil contra el agente tiene que ver ese tráfico y aprender qué es normal entre cada par de equipos.
- **Balizas y ritmo acumulado.** La memoria larga que el SIEM y el EDR no tienen tampoco está en las reglas de red. Hace falta una analítica aparte sobre los flujos: periodicidad por destino y recuento por horas o días, no por minutos.
- **La API del modelo como señal.** Un agente que actúa desde dentro llama a la API de un modelo. Saber qué equipos y qué cuentas hablan con qué proveedores de IA, y cuándo eso es nuevo, es hoy una regla aislada; puede ser una señal útil y barata.
- **Cifrado.** Sin descifrar, la red ve sobre todo DNS, SNI y flujos. Es otro argumento para que la detección en red se apoye en metadatos y comportamiento, no en la carga.

# 6. Limitaciones

- **Un solo conjunto de reglas.** ET Open es el conjunto público de referencia, pero los NDR comerciales usan sus propias firmas y, sobre todo, modelos de comportamiento que no se publican. No medimos lo que hacen.
- **Contar no es acertar.** No medimos si las reglas detectan bien, solo qué miran.
- **Clasificación por la forma de la regla.** Una regla con un dominio en el SNI cuenta como indicador aunque el dominio sea genérico; una con contenido en HTTP cuenta como en claro aunque ese tráfico vaya a menudo sin cifrar.
- **Tácticas declaradas.** Solo el 53 % de las reglas trae táctica de ATT&CK; las proporciones se refieren a ellas.
- **Datos que cambian a diario.** ET Open se publica cada día y no versiona sus descargas. Fijamos la huella del paquete del 2026-12-31 y el script avisa si cambia.

# 7. Conclusiones

El contenido público de NDR mira, sobre todo, la frontera y lo ya conocido: la mitad de sus reglas busca un indicador publicado, la mitad necesita la carga en claro, y más de la mitad de las que declaran táctica es de mando y control. Lo que un agente hace dentro, entre equipos y sin prisa, apenas tiene reglas, y ninguna mira la periodicidad ni acumula el ritmo más allá de una hora. Si el NDR ha de ser la pieza con memoria larga que el SIEM y el EDR no tienen, no lo será con firmas: necesita analítica de flujos este-oeste, de balizas y de ritmo acumulado, y vigilar qué equipos hablan con la API de un modelo.

# Reproducibilidad

`experimento/reproducir.sh` descarga ET Open y los scripts de Zeek en el commit fijado (unos 10 MB en `experimento/datos/`, fuera del repositorio), comprueba la huella de ET Open y regenera `resultados.json` con `ndr.py` y la muestra revisada con `muestra.py`, que compara con `muestra_reglas_revisada.csv`. Tarda menos de un minuto y necesita Python 3.11 o posterior, git 2.36 o posterior, curl y tar. No se ejecuta Suricata ni Zeek ni se captura tráfico.

# Uso de IA

El código del experimento y el borrador de la nota se escribieron con ayuda de un asistente de IA (Claude). El autor revisó el método, las cifras y el texto, y es responsable del contenido.

# Referencias

- Díaz Evans, J. (2026). ¿Llega a tiempo el SIEM? La velocidad de un atacante con agentes frente a la programación de 4.314 reglas públicas. Nota 2026-017. https://doi.org/10.5281/zenodo.25759372
- Díaz Evans, J. (2026). ¿Para el EDR la fase rápida? Lo que bloquean Elastic Defend, CrowdStrike y SentinelOne según sus reglas públicas y las evaluaciones ATT&CK. Nota 2026-018. https://doi.org/10.5281/zenodo.25788963
- Proofpoint (2026). *Emerging Threats Open ruleset* (ET Open). https://rules.emergingthreats.net/
- Zeek Project (2026). *Zeek network security monitor*. https://github.com/zeek/zeek
