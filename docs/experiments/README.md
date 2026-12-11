# Experimentos reproducibles

Este documento describe cómo ejecutar las evaluaciones y qué archivos generan. No contiene resultados medidos ni conclusiones. Los escenarios y sus etiquetas esperadas se mantienen separados en `data/scenarios/` y `data/scenarios/expected/`; las variantes de evaluación se encuentran en `data/scenarios/variants/`.

## Requisitos

- Python 3.10 o superior.
- Dependencias instaladas desde la raíz con `python -m pip install -e ".[dev]"`.
- La suite usa datos simulados. Las pruebas de CVE sustituyen `requests`; no necesitan ni deben usar la red.

## Ejecutar

Desde la raíz del repositorio:

```powershell
python -m pytest -v
```

Ejecuta los cinco escenarios base, con 30 repeticiones por modo de medición:

```powershell
python -m iot_security.evaluation
```

Incluye las variantes y especifica explícitamente las 30 repeticiones:

```powershell
python -m iot_security.evaluation --variants --repeats 30
```

`--repeats` debe ser un entero positivo y su valor predeterminado es `30`. El evaluador no consulta NVD. Para el modo de caché instala una caché JSON temporal con registros vacíos y simula localmente un timeout; para el modo de CVE simulada usa las referencias `CVE-SIM-*` existentes.

Las reglas, umbrales, configuración y etiquetas esperadas no se cambian durante la ejecución. El umbral base de `login_failed` se lee de `config/security_rules.json`; las pruebas de sensibilidad usan copias de `SecurityConfig` con valores 4, 5 y 6.

## Archivos de salida

Cada ejecución crea un directorio con fecha dentro de `results/`:

| Archivo | Contenido generado |
|---|---|
| `metrics.json` | Métricas de confusión por escenario, agente y globales; exactitud, precisión, recall y F1; comparación de riesgo esperado/obtenido; cambios de riesgo del Analista frente a cada agente. |
| `per_scenario.csv` | Etiquetas y niveles esperados/obtenidos por dispositivo, correlación y riesgos calculados con Auditor, Monitor y Analista. |
| `confusion.csv` | VP, FP, VN, FN y métricas por agente y escenario, además de filas globales. |
| `timings.csv` | Repeticiones, mediana y p95 por escenario para análisis sin CVE, referencias CVE simuladas y caché. |
| `ablation.csv` | Riesgo base y riesgo tras quitar individualmente credenciales, firmware, segmento o eventos en copias del escenario. |
| `sensitivity.csv` | Resultado de login fallido para conteos 4, 5 y 6 y umbrales 4, 5 y 6. |
| `run_info.json` | Fecha, commit de Git, versión de Python, SHA-256 de `config/security_rules.json`, escenarios, variantes y repeticiones. |

`results/` está ignorado por Git y contiene salidas locales. `docs/experiments/hallazgos.md` se genera desde `metrics.json` y registra discrepancias de hallazgos, niveles o riesgos observadas en la corrida más reciente. No se deben transcribir cifras a mano.

## Taxonomía de hallazgos

El evaluador compara cada par (dispositivo, tipo de hallazgo) con los tipos de regla implementados por Auditor y Monitor. La Tabla IX referida en los requisitos no se encontró en los archivos revisados del repositorio; por ello, el universo usado es el definido por las reglas de esos dos agentes.

## Medición

- La unidad de evaluación es un par dispositivo/tipo de hallazgo. Un tipo sin hallazgo esperado cuenta como negativo.
- La comparación de riesgo se realiza por dispositivo frente al campo `risk` de su archivo expected.
- La medición temporal usa `time.perf_counter`; la mediana y el percentil 95 se calculan sobre las repeticiones solicitadas.
- Las ablaciones trabajan sobre copias de los objetos de escenario y no editan archivos fuente.
- La sensibilidad crea copias congeladas de configuración y no altera el umbral predeterminado.
- El modo de consulta caché provoca el timeout mediante un mock; no envía tráfico.

El dashboard lee el `metrics.json` más reciente en `results/` y no recalcula la lógica de los agentes para esa vista.
