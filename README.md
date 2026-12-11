# IoT Security Analyzer

Prototipo académico y defensivo en Python para analizar inventarios y eventos IoT **completamente simulados**. No escanea redes, no se conecta a dispositivos y no ejecuta exploits.

## Funcionalidad

- `AuditorAgent`: revisa credenciales predeterminadas, firmware frente a referencias por producto o antigüedad, segmento y servicios HTTP/Telnet declarados.
- `MonitorAgent`: identifica ráfagas de login fallido, servicios desconocidos y orígenes no autorizados en eventos sintéticos.
- `AnalystAgent`: entrega un resultado por dispositivo, conserva evidencias y recomendaciones, identifica correlación y reporta eventos de dispositivos fuera del inventario.
- `RiskService`: calcula el riesgo con la matriz documentada en [docs/architecture.md](docs/architecture.md). Los datos CVE se muestran como referencias y no cambian el riesgo.
- `CVEService`: consulta NVD solo con opt-in, informa el estado de cada consulta y usa una caché JSON versionada. Los registros `CVE-SIM-*` son ilustrativos, no vulnerabilidades detectadas.
- Dashboard Streamlit: permite elegir escenarios simulados, revisar detalle, inventario, anomalías y resultados de evaluación existentes.
- Evaluador offline: calcula métricas, riesgo, correlación, tiempos, ablación y sensibilidad. Las pruebas mockean las solicitudes HTTP.

## Preparar el entorno en Windows

Instala Python 3.10 o superior y abre PowerShell desde la raíz del repositorio:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Si PowerShell bloquea la activación del entorno, permite scripts locales en la terminal actual y vuelve a activarlo:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

Sin activar el entorno, invoca `.\.venv\Scripts\python.exe` en lugar de `python`.

## Preparar el entorno en Ubuntu/Linux

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

No copies `.venv` entre sistemas operativos; crea un entorno independiente en cada uno.

## Ejecutar y probar

Ejecuta una evaluación local de un escenario:

```powershell
python -m iot_security.main --scenario data/scenarios/normal.json
```

El escenario general también se puede ejecutar sin `--scenario`:

```powershell
python -m iot_security.main
```

Para ejecutar el dashboard:

```powershell
streamlit run dashboard/app.py
```

Para correr la suite:

```powershell
python -m pytest -v
```

Los escenarios autocontenidos y sus etiquetas esperadas están en `data/scenarios/` y `data/scenarios/expected/`. Las variantes de evaluación están en `data/scenarios/variants/`.

## Evaluación reproducible

Desde la raíz del repositorio, ejecuta los cinco escenarios base y las variantes con 30 repeticiones de cada medición:

```powershell
python -m iot_security.evaluation --variants --repeats 30
```

Sin `--variants`, el evaluador solo usa los escenarios base. `--repeats` acepta un entero positivo y por defecto es `30`. El programa no consulta NVD: compara el análisis sin datos CVE, las referencias simuladas y una caché local de prueba que no requiere red.

Cada ejecución crea `results/<fecha>/` con:

- `metrics.json`: matrices de confusión, métricas por agente y escenario, comparación de riesgos y cambios por correlación.
- `per_scenario.csv`: etiquetas esperadas y obtenidas por dispositivo.
- `confusion.csv`: VP, FP, VN, FN, exactitud, precisión, recall y F1.
- `timings.csv`: mediana y p95 por escenario y modo de consulta.
- `ablation.csv`: riesgo al quitar individualmente credenciales, firmware, segmento o eventos.
- `sensitivity.csv`: respuestas para los umbrales 4, 5 y 6 en copias de configuración.
- `run_info.json`: fecha, commit, versión de Python, hash SHA-256 de `config/security_rules.json` y parámetros.

Los archivos de `results/` son salidas locales ignoradas por Git. El dashboard lee el `metrics.json` más reciente y no recalcula los agentes para esa vista. Las discrepancias detectadas se registran en [docs/experiments/hallazgos.md](docs/experiments/hallazgos.md) a partir de las métricas generadas.

## Consulta NVD opcional

El CLI no habilita NVD de forma predeterminada. Para solicitar una consulta pública explícita:

```powershell
python -m iot_security.main --scenario data/scenarios/normal.json --external-cve
```

La consulta usa fabricante, modelo y tipo de dispositivo, tiene timeout de tres segundos y escribe/lee `data/cve_cache.json`. Los errores y las respuestas vacías tienen estados distintos. Una referencia simulada nunca se presenta como una vulnerabilidad confirmada ni modifica el riesgo.

## Archivos de referencia

- [docs/architecture.md](docs/architecture.md): agentes, estados CVE y matriz de riesgo.
- [docs/experiments/README.md](docs/experiments/README.md): comandos reproducibles y archivos de salida.
- [config/security_rules.json](config/security_rules.json): referencias de firmware, orígenes autorizados y umbral de login fallido.
