---
title: "Soberanía de la IA en un SOC: qué sale en un prompt de triaje y cuánto se puede retener"
author: "Javier Díaz Evans"
date: "2026-12-08"
lang: es
abstract: |
  Los asistentes y agentes de IA de un SOC envían a un modelo de lenguaje el contexto de cada alerta: equipos, usuarios, direcciones, líneas de comando. Que ese contexto salga de la región o de la infraestructura del cliente es el núcleo del debate sobre soberanía. Planteamos tres patrones de despliegue (API de un tercero, endpoint regional de un proveedor de nube y modelo abierto autoalojado) y un control transversal a todos: una pasarela única que seudonimiza antes de enviar. Medimos ese control con 15.853 eventos públicos de ataques simulados (OTRF Security-Datasets). Todos los eventos contienen algún identificador. Seudonimizar solo los campos estructurados, la práctica habitual, deja identificadores en el texto libre del 34,6 % de los eventos. Añadir expresiones regulares lo baja al 13,7 %. Añadir un diccionario de entidades construido a partir del inventario previo lo reduce al 1,0 %, con un 99,5 % menos de apariciones. Un seudónimo determinista (HMAC) conserva las 18 relaciones equipo-usuario; la redacción simple las reduce a 5. La conclusión práctica es que la soberanía de la IA depende menos del modelo elegido que de tener un inventario de entidades y un único punto de salida.
---

# 1. Introducción y pregunta de investigación

Un SOC que usa modelos de lenguaje para triar alertas, resumir casos o proponer consultas envía datos de sus clientes al modelo en cada llamada. Esos datos incluyen identificadores de personas y de sistemas, que en muchos marcos regulatorios son datos personales o información sensible de seguridad. La soberanía de la IA, entendida como control sobre dónde viajan esos datos, quién puede verlos y si se puede cambiar de proveedor, se discute casi siempre en términos de *qué modelo* y *dónde se aloja*.

**Preguntas**: (1) ¿qué patrones de despliegue existen y qué garantiza cada uno? (2) ¿Cuánto identificador lleva realmente el contexto de una alerta, y cuánto se puede retener con seudonimización antes de enviarlo?

# 2. Trabajo relacionado

El RGPD define la seudonimización (art. 4.5) y aclara que los datos seudonimizados siguen siendo datos personales (considerando 26); el Comité Europeo de Protección de Datos y ENISA han publicado guías sobre técnicas de seudonimización. El Reglamento europeo de IA y la Directiva NIS2 añaden obligaciones de gobierno y de seguridad a los sistemas que operan servicios esenciales. En operaciones de seguridad, los trabajos sobre compartición de inteligencia proponen anonimizar indicadores antes de intercambiarlos. No conocemos una medida publicada de cuánto identificador queda en el contexto de un prompt de triaje según la estrategia de seudonimización.

# 3. Patrones de despliegue

| Criterio | API de un tercero (endpoint global) | Endpoint regional de un proveedor de nube | Modelo abierto autoalojado (región o instalaciones) |
| --- | --- | --- | --- |
| Dónde se procesa el prompt | Donde decida el proveedor | En la región contratada | Donde se despliegue |
| Acceso del proveedor a los datos | Según contrato | Según contrato | Ninguno |
| Dependencia de un proveedor | Alta | Media | Baja |
| Calidad de los modelos disponibles | La más alta | Alta, pero no todos los modelos ni toda la cuota en cada región | Menor en razonamiento largo; suficiente en tareas acotadas |
| Coste operativo | Por uso | Por uso | GPU, operación y actualización de pesos |
| Auditabilidad | Limitada a lo que exponga el proveedor | Media | Completa |

Dos observaciones de la práctica: un mismo modelo puede estar disponible en el endpoint global y no en el regional, por catálogo o por cuota, lo que empuja a romper la residencia «solo esta vez»; y cuando las llamadas al modelo están repartidas por el código, no se puede garantizar ningún patrón, porque basta una llamada directa para saltarlo.

De ahí el control transversal que proponemos: **una pasarela única** por la que pasa toda llamada a un modelo, con política por cliente (qué patrones admite), seudonimización antes de salir, registro de cada llamada (modelo, versión, propósito, coste) y posibilidad de corte inmediato. La pasarela no elige el modelo: hace cumplir la elección.

# 4. Experimento: cuánto identificador sale y cuánto se retiene

**Datos**. Cinco conjuntos públicos de OTRF Security-Datasets (licencia MIT) con eventos de Windows (Sysmon, PowerShell, seguridad) de ataques simulados en un laboratorio: robo de credenciales, ejecución, persistencia y movimiento lateral. En total, 15.853 eventos y 65 identificadores distintos.

**Referencia de identificadores**. Valores no triviales de los campos estructurados de equipo, usuario, dominio, SID e IP, más el nombre corto de cada FQDN. Se excluyen cuentas y direcciones genéricas (SYSTEM, 127.0.0.1…).

**Estrategias** (sobre la segunda mitad de los eventos, ordenados por tiempo):

- *Campo*: seudonimizar solo los campos estructurados de identificador.
- *Campo + regex*: además, expresiones regulares en el texto libre (IP, SID, FQDN, DOMINIO\\usuario, hashes).
- *Campo + regex + diccionario*: además, sustituir en el texto libre cualquier entidad conocida. El diccionario se construye **solo con la primera mitad** de los eventos, como haría un inventario previo, para no evaluar con la misma información que se usa para ocultar.

En todas, el seudónimo es determinista: HMAC-SHA256 con una clave del operador, truncado, con el tipo de entidad delante. Se compara también con la redacción simple.

**Métricas**. Eventos con algún identificador residual, apariciones residuales y relaciones equipo-usuario distintas que se conservan.

# 5. Resultados

| Estrategia | Eventos con identificador residual | Apariciones residuales | Reducción |
| --- | --- | --- | --- |
| Sin tratar | 100 % | 26.293 | — |
| Campo | 34,6 % | 5.399 | 79,5 % |
| Campo + regex | 13,7 % | 2.370 | 91,0 % |
| Campo + regex + diccionario | 1,0 % | 130 | 99,5 % |

Los identificadores son solo el 3,7 % de los caracteres, pero aparecen en todos los eventos. Seudonimizar los campos estructurados no basta, porque los nombres de equipo, usuario y dominio se repiten dentro de líneas de comando, rutas, scripts y mensajes. Las expresiones regulares atrapan lo que tiene forma reconocible (IP, SID, FQDN), pero no un nombre corto de equipo o de usuario. El diccionario de entidades conocidas es lo que cierra la brecha.

**Utilidad**. La seudonimización determinista conserva las 18 relaciones equipo-usuario distintas del conjunto de prueba. La redacción simple las reduce a 5: el modelo deja de poder distinguir quién hizo qué en qué equipo, que es justo lo que necesita para correlacionar.

# 6. Discusión

El resultado desplaza la conversación. La soberanía de la IA en un SOC no se resuelve solo eligiendo un modelo abierto o una región: con cualquier patrón, lo que sale del perímetro depende de cómo se construye el contexto. Y la seudonimización eficaz necesita algo que no es de IA: un **inventario de entidades** (equipos, identidades, dominios) actualizado, del que sacar el diccionario. Una plataforma que ya mantiene un grafo de activos e identidades tiene ese diccionario casi gratis.

La combinación propuesta es: pasarela única con política por cliente; seudonimización determinista con diccionario del inventario antes de cualquier salida; reidentificación solo dentro del perímetro, al presentar la respuesta al analista; y elección del patrón por tarea, de forma que las tareas acotadas vayan a modelos autoalojados y solo lo que lo necesite vaya a modelos externos, siempre seudonimizado.

# 7. Limitaciones y amenazas a la validez

- Un único laboratorio con pocas entidades (65); un entorno real tiene órdenes de magnitud más y nombres más variados.
- Solo eventos de Windows; faltan registros de red, nube e identidad.
- La referencia de identificadores sale de los campos estructurados, así que un identificador que solo aparezca en texto libre no se cuenta como fuga: las cifras residuales son una cota inferior.
- No se mide aquí la calidad de las respuestas de un modelo con contexto seudonimizado; es el siguiente experimento necesario.
- Los datos seudonimizados siguen siendo datos personales según el RGPD: la medida reduce el riesgo, no cambia la calificación jurídica. La clave del HMAC debe quedar bajo control exclusivo del operador.

# 8. Conclusiones y trabajo futuro

Todos los eventos de seguridad analizados contienen identificadores, y seudonimizar solo los campos estructurados deja fugas en un tercio de ellos. Un diccionario de entidades construido a partir del inventario reduce las apariciones residuales un 99,5 % y conserva las relaciones necesarias para correlacionar.

Trabajo futuro: (1) medir la calidad del triaje con modelos sobre contexto original frente a seudonimizado; (2) repetir con registros de red, nube e identidad, y en entornos con miles de entidades; (3) estudiar ataques de reidentificación sobre el contexto seudonimizado.

# Reproducibilidad

`experimento/reproducir.sh` descarga los cinco conjuntos y ejecuta `seudonimizar.py` (Python estándar). Resultados en `experimento/resultados.json`. La clave HMAC del experimento es de ejemplo y no protege nada.

# Referencias

- Reglamento (UE) 2016/679 (RGPD), art. 4.5 y considerando 26.
- Reglamento (UE) 2024/1689 (Reglamento de Inteligencia Artificial).
- Directiva (UE) 2022/2555 (NIS2).
- ENISA. *Pseudonymisation techniques and best practices*, 2019.
- Comité Europeo de Protección de Datos. *Guidelines 01/2025 on Pseudonymisation*, 2025.
- Open Threat Research Forge. *Security-Datasets*. https://github.com/OTRF/Security-Datasets
