# Arquitectura

```text
Escenario JSON local
      |
      +--> AuditorAgent ------ hallazgos de configuración ---\
      |                                                       |
      +--> MonitorAgent ------ anomalías de eventos ----------+--> AnalystAgent
                                                              |        |
                                           CVEService ---------+        +--> RiskService
                                          (NVD opcional, caché)          |
                                                                         +--> CLI / Streamlit

Escenarios + etiquetas esperadas --> evaluation.py --> results/<fecha>/
                                                        |
                                                        +--> pestaña de resultados
```

## Límites y componentes

- **Simulation/network:** carga objetos desde JSON local y no abre sockets ni inspecciona interfaces. Los eventos son datos sintéticos.
- **AuditorAgent:** evalúa credenciales declaradas, firmware, segmento y servicios HTTP/Telnet declarados. La referencia de versión se busca por fabricante y modelo en `config/security_rules.json`; también marca firmware con `last_update_days > 90`.
- **MonitorAgent:** evalúa eventos declarados: login fallido según el umbral configurable, servicio desconocido y origen fuera de la lista autorizada.
- **AnalystAgent:** emite un resultado por dispositivo del inventario, incluso sin hallazgos. Separa auditoría y anomalías, conserva agente, evidencia y recomendación, y marca correlación solo si hay ambos tipos. Los eventos de dispositivos no inventariados se informan aparte.
- **RiskService:** usa la severidad máxima del Auditor para vulnerabilidad y la máxima del Monitor para anomalía. Las referencias CVE no forman parte del cálculo.
- **CVEService:** consulta NVD solo con opt-in; envía tipo, fabricante y modelo como palabra clave. La caché es JSON versionada y guarda fecha y registros. Los errores de consulta no se convierten silenciosamente en CVE simuladas.
- **Dashboard:** permite seleccionar los escenarios de `data/scenarios/`, revisar detalle por dispositivo, inventario, anomalías y archivos de la última evaluación guardada. La pestaña de evaluación lee `results/` y no vuelve a ejecutar los agentes.
- **Evaluation:** compara etiquetas predefinidas con la salida real, mide tiempos con `perf_counter`, calcula ablación y sensibilidad, y escribe los archivos descritos en `docs/experiments/README.md`.

## Matriz de riesgo

La vulnerabilidad se calcula solo con hallazgos del Auditor. `critical` y `high` se clasifican como `alta`, `medium` como `media`, `low` como `baja` e `info` como `ninguna`. Las anomalías usan los niveles `alta`, `media` o `ninguna`. Cada dimensión usa la severidad máxima de sus hallazgos.

| Vulnerabilidad \ Anomalía | Ninguna | Media | Alta |
|---|---:|---:|---:|
| Ninguna | Bajo | Medio | Medio |
| Baja | Bajo | Medio | Medio |
| Media | Medio | Medio | Alto |
| Alta | Medio | Alto | Alto |

El riesgo global del informe es el mayor riesgo de los dispositivos inventariados. Las CVE obtenidas por palabra clave no prueban afectación del producto y versión; solo se mostrarían como referencias.

## Estados de consulta CVE

Cada dispositivo conserva `status`, `source`, `queried_at` y `query`:

| Estado | Significado |
|---|---|
| `ok` | NVD respondió con uno o más registros. |
| `no_matches` | NVD respondió correctamente sin coincidencias. |
| `unavailable` | La consulta falló; puede incluir registros de caché y `source=cache`. |
| `simulated` | Se muestran referencias locales `CVE-SIM-*`, ilustrativas por tipo de dispositivo. |
| `disabled` | No se realizó una consulta externa y no se devolvieron registros. |

Las referencias `CVE-SIM-*` no son vulnerabilidades detectadas ni modifican el riesgo. La consulta pública requiere `--external-cve` o la opción explícita del dashboard. Las pruebas sustituyen `requests` por respuestas simuladas y no usan red.

## Extensión futura de LLM

Una interfaz futura `RecommendationProvider` podría reformular recomendaciones a partir de hallazgos ya calculados. No debe inventar evidencia, CVE o puntuaciones ni ejecutar acciones. No está integrada en este prototipo.
