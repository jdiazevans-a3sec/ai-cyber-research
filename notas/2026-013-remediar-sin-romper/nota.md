---
title: "Cerrar sin romper: cuánta autonomía admite la remediación de vulnerabilidades en servidores, puestos, nube y OT"
author: "Javier Díaz Evans"
date: "2026-12-24"
lang: es
abstract: |
  Automatizar el cierre de vulnerabilidades parece la parte fácil de la ciberseguridad autónoma: el arreglo ya existe y solo hay que aplicarlo. En la práctica, lo que frena la autonomía es el miedo a romper la operación, y ese miedo tiene base. Esta nota mide con datos públicos tres fuentes de ese riesgo y simula cómo repartirlo. En los avisos de seguridad de Debian de 2016 a 2026, el 2,3 % de los avisos de la versión estable (77 de 3.296) y el 3,4 % de los de soporte extendido (151 de 4.507) necesitaron después una «actualización por regresión». La corrección llegó en una mediana de 7 y 8 días, y el 10 % tardó más de 31 y 88 días. En los servidores de red, la tasa sube al 5–6 %. En los 2.862 avisos de sistemas industriales de CISA de 2020 a 2026, el 28 % de los productos afectados no tiene parche para todas sus vulnerabilidades, y la proporción ha subido del 13–17 % (2020–2022) al 46 % (2026). Lo que se recomienda en su lugar es, sobre todo, restringir el acceso por red. En las 1.421 remediaciones automáticas de configuración de ComplianceAsCode (sin contar booleanos de SELinux), sus autores declaran el 26 % con disrupción media o alta o con reinicio, y deshabilitar un servicio es lo más delicado (38 % con disrupción media). Una simulación con esas tasas muestra que desplegar por anillos cuesta unos 2,3 días más de exposición por equipo y parche que hacerlo de golpe, pero reduce los equipo-días rotos entre 6 y 77 veces. Esperar siete días a que otros lo prueben es peor en las dos cosas. Un anillo aleatorio deja pasar las regresiones que solo rompen una configuración poco común. Un anillo 0 con un equipo de cada configuración las para, si la flota tiene una señal de salud rápida. En OT, con ventanas mensuales, los anillos llevan la exposición a 66–87 días: ahí la autonomía razonable está en los controles compensatorios en la frontera de red, no en el parche. Proponemos un protocolo que decide qué se ejecuta solo, qué se ejecuta por anillos con freno automático y qué solo se propone.
---

# 1. Introducción y preguntas

Un programa de gestión de exposición encuentra más vulnerabilidades de las que un equipo humano puede cerrar. La salida natural es automatizar el cierre: aplicar el parche, cambiar la configuración o, si no hay parche, poner un control compensatorio. La tecnología para hacerlo existe desde hace años (gestores de parches, Ansible, políticas de nube como código). Lo que no existe es la confianza de los equipos de operación, porque cada cambio en un sistema vivo puede romperlo. En el libro de SRE de Google se estima que cerca del 70 % de las caídas se deben a cambios en sistemas vivos (Beyer et al., 2016). La caída mundial de julio de 2024, cuando una actualización de contenido de un agente de seguridad dejó inservibles unos 8,5 millones de equipos Windows (Weston, 2024; CrowdStrike, 2024), mostró que también un cambio hecho por seguridad, distribuido a toda la flota a la vez, puede convertirse en el incidente.

La tensión es real en los dos sentidos. Si el cierre espera a que alguien lo apruebe y lo programe, la exposición dura semanas. Si se automatiza sin freno, una regresión llega a toda la flota antes de que nadie la vea. Esta nota mide con datos públicos cuánto riesgo de romper hay en cada tipo de cierre y cómo repartirlo entre entornos. Responde a cuatro preguntas:

1. **Parches.** ¿Con qué frecuencia un parche de seguridad rompe algo, hasta el punto de que hay que publicar otro, y cuánto tarda la corrección?
2. **OT.** En los sistemas industriales, ¿cuántas vulnerabilidades no tienen parche, y qué se recomienda en su lugar?
3. **Configuración.** ¿Cuánto declaran sus propios autores que molestan las correcciones automáticas de configuración?
4. **Estrategia.** Con esas tasas, ¿cómo se compara desplegar de golpe, esperar o hacerlo por anillos, en días de exposición y en equipos rotos, en servidores propios, puestos de trabajo, nube y OT?

# 2. Trabajo relacionado

La guía de NIST sobre gestión de parches (Souppaya y Scarfone, 2022, SP 800-40 Rev. 4) trata el parcheo como mantenimiento preventivo planificado, por grupos de activos con su propio calendario, y contempla mitigar el riesgo cuando no se puede parchear. La guía de seguridad de OT (Stouffer et al., 2023, SP 800-82 Rev. 3) y el informe técnico IEC TR 62443-2-3 (2015) añaden lo propio de la industria: el parche lo tiene que validar el fabricante del sistema de control, se instala en paradas programadas y, mientras tanto, se protege la zona con controles de red. El libro de trabajo de SRE de Google (Beyer et al., 2018) describe el despliegue por anillos con canarios como la práctica de referencia para cambios en producción.

Sobre cuándo aplicar un parche, Beattie et al. (2002) estudiaron cuántos parches de seguridad se retiraban o corregían después de publicarse, y concluyeron que esperar unos 10 o 30 días tras la publicación equilibraba el riesgo de un parche malo con el de la exposición. Esa recomendación es anterior a la explotación masiva en días y a los despliegues por anillos, y la simulación de esta nota la revisa. La autonomía por niveles, con evidencia estadística antes de conceder cada nivel, es el tema de la nota 2026-010 de esta serie. La priorización por explotación conocida (KEV, EPSS) es el de la 2026-011, y el «no medible» como estado explícito de una herramienta, el de la 2026-012. No conocemos trabajos que midan a la vez la tasa de regresión de los parches de una distribución, la falta de parche en OT y la disrupción declarada de las remediaciones de configuración para derivar un protocolo de autonomía por entorno.

# 3. Método

## 3.1 Regresiones en los parches de Debian

El equipo de seguridad de Debian publica cada aviso en `data/DSA/list` (versión estable) y `data/DLA/list` (soporte extendido, LTS) de su repositorio público (commit 3ff14e7). Cada aviso tiene número y revisión: DSA-6727-1 es el aviso de seguridad y DSA-6727-2, si existe, una revisión. Tomamos como avisos base las revisiones -1 con título «security update» de 2016 a 2026. Contamos una regresión cuando una revisión posterior del mismo número lleva «regression» en el título, y medimos los días entre el aviso base y la primera regresión. Agrupamos los paquetes por función (navegadores, núcleo, criptografía, servidores de red, sistema base) con una lista de prefijos que está en el código.

## 3.2 Avisos industriales sin parche

CISA publica sus avisos de sistemas de control industrial (ICS) en formato CSAF en un repositorio público (commit e3f8515). Usamos los 2.862 avisos TLP:WHITE de 2020 a 2026. La unidad es el producto afectado dentro de un aviso, contado una vez aunque el aviso traiga cientos de CVE, porque algunos fabricantes agrupan en un aviso todas las vulnerabilidades de los componentes de terceros de un equipo. Un producto **tiene parche** si, para todas sus vulnerabilidades, hay una remediación `vendor_fix` o una `mitigation` que pide instalar una versión concreta (por ejemplo «update to version 3.2» o «implement release 5.35.2»), porque algunos avisos clasifican así la actualización. Si a alguna vulnerabilidad solo le quedan `none_available`, `no_fix_planned` o mitigaciones genéricas, el producto **no tiene parche**. En los avisos con algún producto sin parche, clasificamos con expresiones regulares el texto de las mitigaciones en siete familias de control compensatorio. Revisamos a mano 14 productos al azar (8 sin parche y 6 con parche por mitigación): 13 estaban bien clasificados, y el error fue un aviso que decía «corrected in Version 14.3» sin verbo de instalar.

## 3.3 Disrupción declarada de las remediaciones de configuración

ComplianceAsCode (el proyecto del SCAP Security Guide, commit d03edcc) mantiene más de dos mil reglas de configuración segura para Linux, muchas con remediación automática en Ansible o Bash. Cada remediación declara en su cabecera si exige reinicio (`reboot`), su estrategia (`restrict`, `configure`, `enable`, `disable`), su complejidad y su disrupción (`low`, `medium`, `high`), propias o heredadas de la plantilla que la genera. Contamos por regla. Excluimos las reglas de configuración de compilación del núcleo, que no se aplican en ejecución, y damos las cifras sin los 296 booleanos de SELinux, que son reglas casi idénticas y pesarían demasiado.

## 3.4 Simulación de estrategias de despliegue

Simulamos 100.000 parches por entorno y estrategia (semilla 20261224, solo biblioteca estándar). Un parche es malo con la tasa medida en Debian estable (2,34 %), y su corrección llega a los días sacados de la distribución medida en §3.1. La flota tiene 20 configuraciones de tamaño desigual, con una distribución de Zipf: unas pocas dominan y hay una cola larga. Un parche malo rompe cada configuración con probabilidad *q*, y al menos una. Probamos *q* = 0 (rompe una sola configuración, el caso más difícil de ver), 0,2 y 1 (rompe todo). Un equipo roto se nota cada día con una probabilidad que depende del entorno. Al notarlo se detiene el despliegue y se revierte lo desplegado. Cuando llega la corrección, lo pendiente se instala con la versión buena.

| Entorno | Equipos | Detección diaria de un equipo roto | Reversión | Cuándo se puede tocar |
| --- | --- | --- | --- | --- |
| servidores propios | 400 | 0,8 | 12 h | cualquier día |
| puestos de trabajo | 2.000 | 0,3 | 1 día | cualquier día |
| nube inmutable | 200 | 0,95 | ~1 h | cualquier día |
| OT | 60 | 0,5 | 3 días | ventana cada 30 días |

Las estrategias son: todo el día 0; esperar 7 días y desplegar todo; anillos del 1, 10, 50 y 100 % con un día entre ellos; anillos del 5, 25 y 100 % con dos días; y anillos estratificados, iguales al primero pero con un anillo 0 que lleva un equipo de cada configuración. En OT no probamos los estratificados, porque 20 equipos serían un tercio de la flota. Medimos los días de exposición por equipo y parche (sin el arreglo de seguridad, por no tenerlo o por haberlo revertido), los equipo-días rotos por cada 100 parches y 1.000 equipos, y la proporción de parches malos que llegan a más del 10 % de la flota.

# 4. Resultados

## 4.1 Uno de cada 30 a 40 parches necesita otro

| | Avisos base | Con regresión | Mediana (días) | p75 | p90 | Corregida en ≤ 7 días | en ≤ 30 días |
| --- | --- | --- | --- | --- | --- | --- | --- |
| DSA (estable) | 3.296 | 77 (2,3 %) | 7 | 14 | 31 | 51 % | 90 % |
| DLA (LTS) | 4.507 | 151 (3,4 %) | 8 | 24 | 88 | 49 % | 79 % |

La tasa depende de lo que se parchea. Los servidores de red (Apache, nginx, BIND, Samba, Postfix, Dovecot…) tienen un 5,7 % en estable y un 5,2 % en LTS. Los navegadores, que se actualizan a versiones nuevas enteras con mucha prueba previa, un 1,2 % y un 1,0 %. El núcleo, un 2,9 % y un 1,8 %. La criptografía y TLS, un 2,0 % y un 6,2 %. Es decir, lo que más regresiones da es justo lo que sirve a otros: un cambio en un servidor de red rompe a sus clientes, que no están en el mismo equipo.

Dos matices. Primero, es una cota inferior: solo cuenta las regresiones que Debian publicó como revisión del mismo aviso; las que se corrigieron en una actualización menor o en otro aviso no aparecen. Segundo, el volumen crece: en 2026 se publicaron 641 avisos estables, 2,4 veces la media de 2016–2025. Con una tasa parecida, eso son más regresiones en números absolutos, aunque la tasa de 2026 (1,7 %) esté por debajo de la media.

## 4.2 En OT, casi la mitad de los productos de 2026 no tiene parche

De 22.646 productos afectados en 2.862 avisos, 6.413 (28 %) no tienen parche para todas sus vulnerabilidades. Lo tiene el 29 % de los avisos (836) en al menos un producto. La tendencia es clara:

| Año | 2020 | 2021 | 2022 | 2023 | 2024 | 2025 | 2026 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Productos | 1.675 | 1.971 | 4.048 | 3.293 | 3.663 | 3.888 | 4.108 |
| Sin parche | 15 % | 13 % | 17 % | 34 % | 20 % | 38 % | 46 % |

Siemens aporta el 61 % de los productos (13.780) y tiene un 26 % sin parche. Mitsubishi Electric, que aparece con dos nombres, suma 2.257 productos con un 55 % sin parche. Parte de la subida se debe a cómo se escriben los avisos (más avisos de componentes de terceros con `none_available` explícito), pero la conclusión operativa no cambia: en OT, para casi un tercio de las vulnerabilidades, el cierre no puede ser un parche.

Lo que se recomienda en su lugar, en los avisos con algún producto sin parche:

| Control compensatorio | Avisos que lo mencionan |
| --- | --- |
| restringir el acceso (cortafuegos, listas de acceso, solo personal o redes de confianza) | 31 % |
| deshabilitar la función o el puerto | 15 % |
| credenciales y autenticación | 12 % |
| VPN o acceso remoto controlado | 11 % |
| segmentar o aislar | 9 % |
| protección física | 8 % |
| vigilar registros | 4 % |

El 8 % de esos avisos (68) no trae ningún texto de mitigación propio, solo las recomendaciones generales de CISA. Y cuando hay parche, el 5,9 % pide contactar con el fabricante para obtenerlo: no se puede descargar ni, por tanto, automatizar.

## 4.3 Una de cada cuatro correcciones de configuración molesta, según sus autores

| | Todas | Sin booleanos de SELinux |
| --- | --- | --- |
| Reglas | 2.080 | 1.784 |
| Con remediación automática | 1.717 (83 %) | 1.421 (80 %) |
| Disrupción baja / media / alta | 85 / 13 / 2 % | 82 / 15 / 2,5 % |
| Exige reinicio | 13 % | 16 % |
| Disrupción media o alta, o reinicio | 22 % | 26 % |

La estrategia importa más que el tema. Restringir (permisos, propietarios, parámetros más estrictos) tiene un 5,5 % de disrupción media o alta. Configurar, un 16 %. Deshabilitar un servicio o un módulo, un 38 %, que es la estrategia más delicada. Hay dos cosas que esta medida no dice. La «disrupción» la declara quien escribe la regla, pensando en el sistema operativo, no en la aplicación que corre encima: deshabilitar un servicio puede ser trivial para el sistema y romper el negocio. Y una de cada cinco reglas no tiene remediación automática: su cierre es necesariamente un ticket.

## 4.4 Anillos: unos días más de exposición, muchos menos equipos rotos

Días de exposición por equipo y parche (iguales con cualquier *q*, salvo décimas) y equipo-días rotos por 100 parches y 1.000 equipos, en servidores propios:

| Estrategia | Exposición (días) | Rotos, *q* = 0 | *q* = 0,2 | *q* = 1 | Parche malo en > 10 % de la flota (*q* = 0) |
| --- | --- | --- | --- | --- | --- |
| todo el día 0 | 0,3 | 60 | 230 | 1.169 | 99 % |
| esperar 7 días | 7,2 | 33 | 119 | 575 | 49 % |
| anillos 1-10-50-100 | 2,6 | 10 | 14 | 15 | 26 % |
| anillos 5-25-100 | 3,6 | 9 | 17 | 63 | 37 % |
| anillos estratificados | 2,6 | 7 | 15 | 61 | 1,8 % |

Tres resultados se repiten en los cuatro entornos.

**Los anillos compran estabilidad con poca exposición.** Frente a desplegar todo el día 0, cuestan unos 2,3 días más de exposición por equipo y parche, y reducen los equipo-días rotos entre 6 veces (si el parche malo rompe una sola configuración) y 77 veces (si rompe todo). En puestos de trabajo, la reducción va de 10 a 85 veces. En nube, de 2 a 24 veces, porque allí revertir es casi gratis y desplegar de golpe ya rompe poco.

**Esperar siete días es la peor opción.** Expone 7,2 días, casi el triple que los anillos, y deja la mitad de las roturas, porque la mitad de las correcciones tarda más de siete días. La recomendación de esperar de Beattie et al. (2002) tenía sentido sin anillos ni señales de salud. Con ellos, esperar solo es razonable donde no hay forma de saber si algo se rompió.

**El canario aleatorio no ve lo raro.** Cuando el parche malo solo rompe una configuración, un anillo del 1 % elegido al azar no la suele incluir, y el parche llega a más del 10 % de la flota en el 26 % de los casos en servidores, el 13 % en puestos y el 39 % en nube. Un anillo 0 con un equipo de cada configuración lo baja al 1,8 % en servidores y al 0 % en nube. En puestos solo baja al 8,9 %, porque allí un equipo roto se nota tarde (detección diaria de 0,3) y el anillo avanza antes de que nadie avise. La estratificación solo sirve si va acompañada de una señal de salud rápida.

**En OT, los anillos no caben.** Con una ventana cada 30 días, desplegar todo en la siguiente ventana deja 15 días de exposición de media y desplegar por anillos, entre 66 y 87, porque cada anillo espera su ventana. Desplegar de golpe en la ventana rompe entre 8 y 41 veces más que los anillos. Ninguna de las dos opciones es aceptable para una vulnerabilidad explotada, y para el 28 % de los productos ni siquiera hay parche. En OT, el cierre rápido tiene que ser otro: un control compensatorio que no toque el equipo de proceso.

# 5. Protocolo: qué se ejecuta solo, qué por anillos y qué solo se propone

La pregunta útil no es «¿automatizamos el cierre?», sino qué propiedades tiene cada cambio y cada entorno. Proponemos decidir el nivel de autonomía con cuatro preguntas, por este orden:

1. **¿Se puede revertir, y en cuánto tiempo?** Si revertir cuesta minutos (nube inmutable, un cambio de regla de red), el cambio puede ir solo. Si cuesta días o una parada (firmware, OT), solo se propone.
2. **¿Hay señal de salud?** Si nadie se entera de que un equipo se rompió (un servicio sin sonda, puestos sin telemetría de fallos), los anillos son teatro, porque el freno no se acciona. Sin señal de salud, el cambio no se ejecuta solo, y lo primero que hay que construir es la señal.
3. **¿Cuántas configuraciones toca?** El anillo 0 lleva un equipo de cada configuración (imagen, versión de la aplicación, rol), no un porcentaje al azar. Una configuración que no está en el anillo 0 no se despliega sola.
4. **¿Cuánto urge?** Para una vulnerabilidad en KEV y expuesta a Internet, se acortan las esperas entre anillos (horas, no días), pero no se salta el anillo 0. Los 2,3 días de diferencia entre anillos y despliegue de golpe son la exposición que se negocia, y solo en ese caso merece la pena comprimirla.

Aplicado a los entornos:

| Entorno | Parche | Cambio de configuración | Control compensatorio |
| --- | --- | --- | --- |
| nube inmutable | solo, por anillos estratificados por imagen; reversión automática | solo, si la regla de política declara disrupción baja | solo, con caducidad |
| servidores propios | solo, por anillos estratificados por rol; freno por sonda de salud; los de reinicio, en ventana | restringir y configurar con disrupción baja: solo, por anillos. Deshabilitar o reiniciar: se propone, con fecha | solo en la red (cortafuegos, segmentación), con caducidad |
| puestos de trabajo | solo, por anillos con esperas más largas o con telemetría de fallos que acelere la detección | solo, por anillos | solo, con caducidad |
| OT | se propone; se instala en la ventana, con validación del fabricante | se propone | en la frontera de la zona (conducto IT/OT), primero en modo observación y luego aplicado, sin tocar el equipo de proceso |

Cinco reglas completan el protocolo:

- **Un cierre se verifica.** El cambio se da por cerrado cuando una medida independiente (reescaneo, consulta de versión) lo confirma. Una reversión reabre el hallazgo, con su motivo.
- **Todo control compensatorio caduca.** Lleva dueño y fecha, y se retira cuando llega el parche. Si no, la mitigación temporal se convierte en una configuración que nadie entiende.
- **El primer modo es la observación.** Una regla de red nueva en OT se aplica primero en modo de registro, para ver qué habría bloqueado, y solo después en modo de bloqueo. Es el equivalente del anillo 0 para un control que no admite canarios.
- **Lo que no tiene remediación automática es un ticket.** El 20 % de las reglas de configuración y el 5,9 % de los parches OT que piden contactar con el fabricante no se pueden cerrar solos: se proponen con la evidencia y el plazo.
- **La autonomía se concede por clase de cambio y se gana con datos.** Una clase de cambio pasa de «se propone» a «se ejecuta por anillos» cuando acumula suficientes cierres verificados sin regresión, con el procedimiento secuencial de la nota 2026-010, y la pierde si su tasa de reversión supera el umbral.

# 6. Limitaciones

- **Debian no es toda la infraestructura.** La tasa de regresión de un sistema Windows, de un firmware o de un paquete de un fabricante puede ser muy distinta. Debian es una de las pocas fuentes que publica sus regresiones de forma sistemática y abierta, y por eso la usamos como referencia.
- **Cota inferior.** Contamos las regresiones que Debian publicó como revisión del aviso. Las que se corrigieron por otra vía, o que nadie notificó, no están.
- **Clasificación por palabras.** La de los avisos ICS acierta en 13 de 14 casos revisados a mano, una muestra pequeña. Los porcentajes de controles compensatorios son una cota inferior, porque una mitigación puede describir un control con palabras que las expresiones no recogen.
- **Disrupción declarada, no medida.** La de ComplianceAsCode la estima quien escribe la regla, para el sistema operativo y no para las aplicaciones.
- **Simulación.** Las probabilidades de detección, los tiempos de reversión, la distribución de configuraciones y los tamaños de flota son supuestos, elegidos para representar cada entorno. Las cifras absolutas no son de ninguna organización. Lo estable al variarlos es el orden: anillos frente a golpe, esperar como opción dominada, estratificación útil solo con detección rápida y anillos inviables con ventanas mensuales.
- **Exposición no es compromiso.** Medimos días sin el arreglo, no ataques. Cuánto vale un día de exposición depende de si la vulnerabilidad se explota y de si el equipo está expuesto, que es lo que mide la priorización de la nota 2026-011.

# 7. Conclusiones

El miedo a romper la operación tiene base: uno de cada 30 a 40 parches de una distribución madura necesita otro parche, uno de cada cuatro cambios automáticos de configuración molesta según sus autores, y en OT casi un tercio de las vulnerabilidades no tiene parche. Pero la respuesta no es esperar. Esperar una semana expone casi el triple que desplegar por anillos y deja la mitad de las roturas. Los anillos, con un primer anillo que cubra cada configuración y un freno que se accione con una señal de salud, reducen los equipos rotos hasta en dos órdenes de magnitud a cambio de unos dos días de exposición. Lo que decide cuánta autonomía admite un cierre es si se puede revertir rápido y si alguien se entera cuando falla, no la gravedad de la vulnerabilidad. En OT, donde no hay ni lo uno ni lo otro, la autonomía está en la frontera de red y en controles que caducan, y el parche se propone.

# Fe de erratas

La expresión que reconoce una mitigación que pide instalar una versión no casaba con «updating», «upgrading», «migrating» ni «has released … version», y esos productos se contaron como sin parche. Corregida, la proporción de productos sin parche pasa del 28,3 % al 27,5 %, la de 2020–2022 del 13–17 % al 11–16 % y la de 2026 del 46 % al 45 %. Las conclusiones no cambian. Detalle en la nota 2026-014, §6.

# Reproducibilidad

`experimento/reproducir.sh` descarga las tres fuentes en sus commits fijados (`descargar.sh`, unos 150 MB, solo las rutas que se usan) y ejecuta los cuatro análisis: regresiones de Debian (`regresiones_debian.py`), avisos ICS (`avisos_ot.py`), remediaciones de ComplianceAsCode (`remediaciones_cac.py`) y la simulación (`anillos.py`, semilla 20261224). Solo usa la biblioteca estándar de Python 3.12 y git, y tarda unos dos minutos. Una segunda ejecución desde cero produjo los mismos ficheros de resultados.

# Uso de IA

El código del experimento y el borrador de la nota se escribieron con ayuda de un asistente de IA (Claude). El autor revisó el método, las cifras y el texto, y es responsable del contenido.

# Referencias

- Beattie, S., Arnold, S., Cowan, C., Wagle, P., Wright, C. y Shostack, A. (2002). Timing the application of security patches for optimal uptime. *16th Systems Administration Conference (LISA '02)*, USENIX.
- Beyer, B., Jones, C., Petoff, J. y Murphy, N. R. (eds.) (2016). *Site Reliability Engineering: How Google Runs Production Systems*. O'Reilly.
- Beyer, B., Murphy, N. R., Rensin, D. K., Kawahara, K. y Thorne, S. (eds.) (2018). *The Site Reliability Workbook*. O'Reilly. Capítulo 16, «Canarying releases».
- CISA (2026). *CSAF advisories* (avisos ICS, TLP:WHITE). https://github.com/cisagov/CSAF
- ComplianceAsCode (2026). *SCAP Security Guide / content*. https://github.com/ComplianceAsCode/content
- CrowdStrike (2024). *Channel File 291 incident: root cause analysis*. 6 de agosto de 2024.
- Debian Security Team (2026). *Debian security tracker* (data/DSA/list, data/DLA/list). https://salsa.debian.org/security-tracker-team/security-tracker
- Díaz Evans, J. (2026). Autonomía verificable (nota 2026-010). https://doi.org/10.5281/zenodo.25480035
- Díaz Evans, J. (2026). EPSS frente a KEV (nota 2026-011). https://doi.org/10.5281/zenodo.25528782
- Díaz Evans, J. (2026). Cuando el fallo parece un «no hay nada» (nota 2026-012). https://doi.org/10.5281/zenodo.25576078
- IEC (2015). *IEC TR 62443-2-3: Security for industrial automation and control systems — Part 2-3: Patch management in the IACS environment*.
- Souppaya, M. y Scarfone, K. (2022). *Guide to Enterprise Patch Management Planning: Preventive Maintenance for Technology*. NIST SP 800-40 Rev. 4.
- Stouffer, K., Pease, M., Tang, C., Zimmerman, T., Pillitteri, V., Lightman, S., Hahn, A., Saravia, S., Sherule, A. y Thompson, M. (2023). *Guide to Operational Technology (OT) Security*. NIST SP 800-82 Rev. 3.
- Weston, D. (2024). Helping our customers through the CrowdStrike outage. Microsoft, 20 de julio de 2024.
