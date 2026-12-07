# Checklist de revisión humana

Se copia en la descripción de cada PR y la firma el revisor. Una sola respuesta «sí» en las preguntas 1 a 6 bloquea la fusión.

1. ¿Se puede reconocer a una organización, cliente o persona (nombre, alias, combinación sector + país + tamaño)?
2. ¿Aparece algún host, dominio, IP, cuenta o proyecto cloud, ruta interna o identificador de sistema real?
3. ¿Hay secretos, claves, hashes, huellas, seudónimos o indicadores de un incidente real?
4. ¿Se puede reconstruir un producto o componente concreto (nombres internos, umbrales, prompts, esquemas exactos, reglas)?
5. ¿Hay cifras de negocio: ingresos, precios, costes, número de clientes, acuerdos?
6. ¿Se describe una debilidad que siga abierta en algún sistema real?
7. ¿Todos los datos son públicos (con URL y huella) o sintéticos?
8. ¿Las métricas operativas están agregadas (al menos 3 organizaciones o 100 casos por cifra) y en tasas, no en conteos que revelen volumen?
9. ¿Las figuras y capturas están rehechas, sin capturas de productos reales y sin metadatos (EXIF, autor del PDF)?

Revisor: ______  Fecha: ______  Decisión: fusionar / devolver / aplazar
