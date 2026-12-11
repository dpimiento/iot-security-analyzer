# Plan de experimentos reproducibles

Este es un plan; no contiene resultados medidos.

1. Línea base: ejecutar el escenario y registrar hallazgos, clase de riesgo y duración.
2. Ablación: quitar individualmente credencial, firmware, segmento y eventos en copias del JSON.
3. Sensibilidad: probar recuentos `login_failed` justo por debajo, en y sobre el umbral 5.
4. CVE: comparar fallback con consulta NVD opcional y anotar fecha, fuente y disponibilidad.

Usar solo datos sintéticos. CVE simuladas no son reales y resultados NVD por palabra clave no prueban afectación de un producto.
