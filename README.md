# IoT Security Analyzer — Etapa 1

Base del proyecto para trabajar con un inventario y eventos **completamente simulados**. Esta etapa define los modelos `Device`, `Event` y `Vulnerability`, validaciones iniciales, un escenario JSON de ejemplo y pruebas unitarias. No se conecta a dispositivos ni redes reales.

## Estructura de esta etapa

```text
data/simulated_scenario.json       # Smart TV, smartwatch, cámara IP y sensor ficticios
src/iot_security/models/           # Device, Event y Vulnerability
tests/test_models.py               # Pruebas de construcción y validación
README.md
requirements.txt
pyproject.toml
.gitignore
```

Los modelos están en `src/iot_security/models/`. `Device.from_dict()` acepta los registros JSON y convierte `protocols` en una tupla. Las validaciones comprueban campos requeridos, booleanos, contadores positivos y puntuaciones de vulnerabilidad en el rango 0–10. Los identificadores `CVE-SIM-*` son ejemplos sintéticos, no CVE reales.

## Ubuntu/Linux: crear y activar el entorno

Desde la raíz del repositorio:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

Al terminar, `deactivate` sale del entorno virtual. Para activarlo de nuevo, vuelve a ejecutar `source .venv/bin/activate` desde la raíz.

## Windows 11: preparar el entorno

Instala **Python 3.10 o superior** desde [python.org](https://www.python.org/downloads/windows/) y activa la opción **Add Python to PATH** durante la instalación. Abre la carpeta del proyecto en VS Code y selecciona una terminal **PowerShell**. Ejecuta desde la raíz:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Si PowerShell bloquea la activación del entorno, permite scripts locales solo para la terminal actual y vuelve a activarlo:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

También puedes continuar sin activar el entorno invocando directamente `\.venv\Scripts\python.exe` en los comandos siguientes.

### Pruebas en Windows

Con el entorno activado:

```powershell
python -m pytest -v
```

### Ejecutar la aplicación en Windows

```powershell
python -m iot_security.main
streamlit run dashboard/app.py
```

El proyecto no depende de rutas absolutas del equipo; ejecuta los comandos desde la carpeta raíz. No copies `.venv` entre Linux y Windows: crea el entorno por separado en cada sistema operativo.

## Ejecutar las pruebas

Con el entorno activado:

```bash
python -m pytest -v
```

## Dependencias

`requirements.txt` contiene las dependencias de ejecución del repositorio. Las dependencias de desarrollo, incluido `pytest`, se instalan con el extra `dev` del proyecto (`python -m pip install -e '.[dev]'`).

## Alcance

Los datos de `data/simulated_scenario.json` representan una red doméstica ficticia con una Smart TV, un smartwatch, una cámara IP y un sensor. No contienen credenciales ni direcciones de equipos reales. Las etapas posteriores de agentes, consultas CVE, motor de riesgo, dashboard y LLM quedan fuera de esta especificación de Etapa 1.
