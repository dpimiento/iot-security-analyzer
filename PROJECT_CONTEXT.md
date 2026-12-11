# CONTEXTO COMPLETO DEL PROYECTO — IoT Security Analyzer

## 0. Propósito de este documento

Este archivo contiene el contexto técnico, académico y de desarrollo de un proyecto universitario de Ingeniería de Sistemas y Computación relacionado con **redes de computadores, Internet de las Cosas (IoT), ciberseguridad y agentes de Inteligencia Artificial (IA)**.

Debe utilizarse como contexto base por cualquier otra IA que vaya a ayudar a desarrollar, documentar, investigar, programar o mejorar el proyecto.

La IA que reciba este documento debe:

- Comprender primero la arquitectura y objetivos del proyecto.
- Mantener la separación entre los componentes.
- No reinventar la arquitectura sin justificarlo.
- No implementar ataques reales ni código ofensivo.
- Trabajar inicialmente con simulaciones y escenarios controlados.
- Priorizar un MVP funcional, reproducible y demostrable.
- Mantener coherencia entre el software, la arquitectura, los experimentos y el paper.
- No inventar resultados experimentales.
- No afirmar que una funcionalidad funciona hasta que haya sido implementada y probada.
- Mantener trazabilidad entre evidencia, hallazgo, CVE, análisis de riesgo y recomendación.

---

# 1. Información general

## 1.1 Nombre provisional

**IoT Security Analyzer**

Título académico provisional:

> **Sistema multiagente basado en IA para la detección y análisis de vulnerabilidades en redes IoT**

El título puede modificarse posteriormente cuando la arquitectura y metodología estén completamente definidas.

---

# 2. Contexto académico

El proyecto forma parte de un trabajo universitario relacionado con:

- Redes de computadores.
- Seguridad de redes.
- Internet de las Cosas.
- Vulnerabilidades y riesgos.
- Agentes de Inteligencia Artificial.
- Simulación de redes.
- Análisis de tráfico/eventos.
- Información de vulnerabilidades CVE.

El proyecto debe terminar en un **producto demostrable**, no solamente en una descripción conceptual.

El resultado esperado es un prototipo que permita demostrar visualmente y técnicamente que varios agentes especializados pueden colaborar para analizar la seguridad de una red IoT simulada.

---

# 3. Problema general

Los ecosistemas IoT están compuestos por dispositivos heterogéneos como:

- Smart TVs.
- Smartwatches.
- Cámaras IP.
- Sensores.
- Smartphones.
- Gateways.
- Routers.
- Dispositivos inteligentes del hogar.

Estos dispositivos pueden utilizar diferentes:

- Sistemas operativos.
- Firmwares.
- Protocolos.
- Servicios de red.
- Interfaces inalámbricas.
- Versiones de software.
- Mecanismos de actualización.

Esta heterogeneidad aumenta la complejidad de la supervisión y puede dificultar la identificación de vulnerabilidades.

Un sistema que solamente detecta eventos individuales puede generar información fragmentada.

Por ejemplo:

```text
Dispositivo:
Smart TV
Firmware:
1.0.0
Servicio:
HTTP

Evento:
Conexión desconocida

CVE:
Vulnerabilidad asociada al producto/versión

```

Cada dato por separado puede no ser suficiente.

La idea del proyecto es que diferentes agentes puedan analizar cada tipo de información y posteriormente **correlacionarla**.

---

# 4. Idea central

La idea principal es construir un sistema multiagente de seguridad IoT en el que cada agente tenga una responsabilidad especializada.

Arquitectura conceptual:

```text
                    RED IoT SIMULADA
                           |
                           v
                +----------------------+
                |   Información de     |
                |     dispositivos     |
                +----------+-----------+
                           |
              +------------+------------+
              |                         |
              v                         v
       +-------------+           +-------------+
       |   AUDITOR   |           |   MONITOR   |
       |    AGENT    |           |    AGENT    |
       +------+------+           +------+------+
              |                         |
              | Hallazgos               | Anomalías
              |                         |
              +------------+------------+
                           |
                           v
                   +---------------+
                   |    ANALYST    |
                   |     AGENT     |
                   +-------+-------+
                           |
                 +---------+---------+
                 |                   |
                 v                   v
          +-------------+      +-------------+
          | CVE SERVICE |      | RISK ENGINE |
          +------+------+      +------+------+
                 |                    |
                 +---------+----------+
                           |
                           v
                  +------------------+
                  |    DASHBOARD     |
                  | IoT Security     |
                  |    Analyzer      |
                  +------------------+
```

---

# 5. Objetivo general

Diseñar e implementar un prototipo multiagente basado en IA para la detección y análisis de vulnerabilidades y anomalías en una red IoT simulada, integrando información de dispositivos, eventos de red y vulnerabilidades CVE.

---

# 6. Objetivos específicos

1. **Modelar** una red IoT simulada compuesta por dispositivos heterogéneos y escenarios controlados de vulnerabilidad y comportamiento anómalo.

2. **Implementar** agentes especializados para la auditoría de dispositivos, el monitoreo de eventos y la correlación de hallazgos de seguridad.

3. **Integrar** un servicio de consulta de información CVE y un panel de visualización que permita presentar evidencia, riesgo y recomendaciones de mitigación.

---

# 7. Concepto de IoT utilizado

Para este proyecto, IoT se entiende como un ecosistema de objetos físicos que incorporan sensores, software, capacidad de procesamiento y conectividad para recopilar, intercambiar o procesar información.

No se debe reducir IoT simplemente a:

> "dispositivos conectados a Internet".

El proyecto considera un ecosistema donde pueden interactuar:

```text
Dispositivo
     |
     +--- Red
     |
     +--- Gateway
     |
     +--- Smartphone
     |
     +--- Internet
     |
     +--- Cloud/API
```

Las vulnerabilidades pueden aparecer en diferentes capas:

- Dispositivo.
- Firmware.
- Sistema operativo.
- Servicios.
- Red.
- Aplicación móvil.
- API.
- Gateway.
- Backend.
- Cloud.
- Componentes de terceros.

---

# 8. Dispositivos iniciales

La primera versión debe utilizar una cantidad pequeña de dispositivos para mantener el alcance controlado.

Dispositivos recomendados:

```text
DEV-001 → Smart TV
DEV-002 → Smartwatch
DEV-003 → IP Camera
DEV-004 → IoT Sensor
DEV-005 → Smartphone
DEV-006 → IoT Gateway
```

No es obligatorio implementar todos inmediatamente.

El MVP puede comenzar con:

```text
Smart TV
Smartwatch
IP Camera
Sensor
```

---

# 9. IEEE 802

El proyecto no debe afirmar que implementará toda la familia IEEE 802.

IEEE 802 corresponde a una familia de estándares relacionados con redes LAN/MAN.

Los estándares más relevantes para el escenario son:

## IEEE 802.11

Relacionado con Wi-Fi.

Puede utilizarse conceptualmente para:

- Smart TV.
- Smartphone.
- IP Camera.
- Gateway.
- Algunos dispositivos IoT.

## IEEE 802.15.4

Relacionado con comunicaciones inalámbricas de baja potencia y baja tasa de datos.

Puede utilizarse conceptualmente para:

- Sensores.
- Dispositivos IoT de recursos limitados.

Arquitectura conceptual:

```text
             IEEE 802.11
                  |
       +----------+----------+
       |          |          |
    Smart TV   Camera    Smartphone
       |          |          |
       +----------+----------+
                  |
             IoT Gateway
                  |
                  |
             Internet


             IEEE 802.15.4
                  |
          +-------+-------+
          |               |
       Sensor         IoT Device
          |               |
          +-------+-------+
                  |
             IoT Gateway
```

Para el MVP se puede simular la arquitectura sin necesidad de implementar físicamente todos estos protocolos.

---

# 10. Arquitectura de agentes

## 10.1 Auditor Agent

Responsabilidad:

Analizar las características conocidas de un dispositivo IoT.

Entradas posibles:

```text
Device ID
Device type
Vendor
Firmware
IP
Services
Ports
Configuration
Protocols
```

Ejemplo:

```json
{
  "id": "DEV-001",
  "device_type": "Smart TV",
  "vendor": "ExampleVendor",
  "firmware": "1.0.0",
  "ip_address": "192.168.1.20",
  "services": [
    "HTTP",
    "RTSP"
  ]
}
```

El Auditor puede identificar inicialmente:

- Firmware antiguo.
- Servicios expuestos.
- Configuraciones inseguras.
- Protocolos no recomendados.
- Componentes potencialmente vulnerables.
- Características que requieren consulta CVE.

Salida esperada:

```json
{
  "device_id": "DEV-001",
  "type": "outdated_firmware",
  "severity": "HIGH",
  "description": "Potentially outdated firmware"
}
```

Importante:

La primera versión puede ser determinista basada en reglas.

Posteriormente puede utilizar IA/LLM para:

- Interpretar información.
- Priorizar hallazgos.
- Explicar resultados.
- Correlacionar información.
- Generar recomendaciones.

---

# 11. Monitor Agent

Responsabilidad:

Analizar comportamiento y eventos de red.

Entradas:

- Logs.
- Eventos.
- Conexiones.
- IPs.
- Puertos.
- Solicitudes.
- Eventos simulados.
- Tráfico capturado, si posteriormente se incorpora.

Ejemplo:

```json
{
  "device_id": "DEV-001",
  "type": "unknown_connection",
  "source": "192.168.1.50",
  "destination": "192.168.1.20"
}
```

El Monitor puede identificar:

- Conexiones desconocidas.
- Múltiples conexiones fallidas.
- Comportamientos anómalos.
- Cambios de comportamiento.
- Eventos fuera de patrones normales.

Salida:

```json
{
  "device_id": "DEV-001",
  "type": "network_anomaly",
  "severity": "HIGH",
  "description": "Unknown network connection detected"
}
```

Inicialmente debe funcionar con eventos simulados.

Posteriormente puede incorporarse:

- Detección estadística.
- Machine Learning.
- Modelos de anomalías.
- Análisis de logs reales.

---

# 12. Analyst Agent

Este es el componente de coordinación/análisis más importante.

Recibe:

```text
Auditor findings
+
Monitor findings
+
Device context
```

Y realiza:

```text
Correlación
     ↓
Contextualización
     ↓
Consulta CVE
     ↓
Evaluación de riesgo
     ↓
Recomendación
```

Ejemplo:

Auditor:

```text
Smart TV
Firmware 1.0.0
HTTP exposed
Potential vulnerability
```

Monitor:

```text
Unknown connection
```

Analyst:

```text
Device:
DEV-001

Potential vulnerability:
Outdated firmware

Network anomaly:
Unknown connection

CVE:
CVE-XXXX-XXXX

Risk:
HIGH

Recommendation:
Update firmware and review exposed service.
```

---

# 13. CVE Service

El sistema debe incluir un componente independiente para consultar información de vulnerabilidades.

No se debe poner la lógica HTTP de CVE directamente dentro de los agentes.

La arquitectura debe ser:

```text
Analyst Agent
      |
      v
CVE Service
      |
      v
Public CVE source/API
```

Información que puede recuperarse:

- CVE ID.
- Descripción.
- Producto afectado.
- Versión afectada.
- Severidad.
- CVSS cuando esté disponible.
- Referencias.
- Fecha.

La fuente concreta de CVE se definirá durante el desarrollo.

La implementación debe:

- Manejar errores.
- Manejar ausencia de resultados.
- Evitar bloquear todo el sistema si la API no responde.
- Separar consulta de CVE de lógica de agentes.
- Guardar únicamente la información necesaria.

---

# 14. Risk Engine

El proyecto necesita distinguir entre:

```text
Vulnerability
```

y

```text
Risk
```

No son exactamente lo mismo.

Una vulnerabilidad puede existir sin que el contexto observado implique necesariamente el mismo nivel de riesgo.

El Risk Engine puede utilizar inicialmente reglas:

```text
HIGH vulnerability + HIGH anomaly
→ HIGH risk

HIGH vulnerability + no anomaly
→ HIGH/MEDIUM según contexto

MEDIUM vulnerability + anomaly
→ MEDIUM/HIGH

LOW vulnerability + normal behavior
→ LOW
```

Posteriormente se puede desarrollar un mecanismo más sofisticado.

Importante:

Las reglas deben estar documentadas y no se debe afirmar que constituyen un estándar universal.

---

# 15. Dashboard

El producto final debe ser visual.

Nombre provisional:

**IoT Security Analyzer**

Tecnología recomendada:

**Streamlit**

El dashboard debe mostrar:

## Resumen

```text
Devices
Vulnerabilities
High Risk
Anomalies
```

Ejemplo:

```text
+----------+----------------+----------+-----------+
| Devices  | Vulnerabilities| High Risk| Anomalies |
|    6     |       4        |    2     |     3     |
+----------+----------------+----------+-----------+
```

## Tabla de dispositivos

```text
Device       IP              Status      Risk
------------------------------------------------
Smart TV     192.168.1.20    Warning     High
Smartwatch   192.168.1.21    Normal      Low
Camera       192.168.1.22    Warning     Medium
Sensor       192.168.1.23    Normal      Low
```

## Vulnerabilidades

```text
Device
Finding
CVE
Severity
Evidence
Recommendation
```

## Anomalías

```text
Device
Event
Source
Destination
Severity
Timestamp
```

## Detalle

El usuario debe poder seleccionar un dispositivo y observar:

```text
Device information
↓
Audit findings
↓
Network anomalies
↓
CVE information
↓
Risk
↓
Recommendation
```

---

# 16. Stack tecnológico inicial

## Lenguaje

Python 3

## Dashboard

Streamlit

## Base de datos

Inicialmente:

```text
JSON
```

Posteriormente:

```text
SQLite
```

## Simulación de red

Inicialmente:

```text
Datos simulados
```

Herramienta visual posible:

```text
Cisco Packet Tracer
```

Opcionalmente:

```text
GNS3
EVE-NG
```

No es necesario utilizar todas.

## Control de versiones

Git + GitHub

## IDE recomendado

VS Code como entorno principal de desarrollo.

Antigravity puede utilizarse como agente de desarrollo sobre el repositorio.

---

# 17. Estructura del proyecto

La estructura propuesta es:

```text
iot-security-multiagent/
│
├── .github/
│   └── workflows/
│       └── tests.yml
│
├── data/
│   ├── devices/
│   │   └── devices.json
│   │
│   ├── events/
│   │   └── events.json
│   │
│   └── cve/
│       └── .gitkeep
│
├── docs/
│   ├── architecture/
│   ├── paper/
│   └── experiments/
│
├── src/
│   └── iot_security/
│       ├── __init__.py
│       │
│       ├── agents/
│       │   ├── __init__.py
│       │   ├── auditor.py
│       │   ├── monitor.py
│       │   └── analyst.py
│       │
│       ├── models/
│       │   ├── __init__.py
│       │   ├── device.py
│       │   ├── vulnerability.py
│       │   └── event.py
│       │
│       ├── services/
│       │   ├── __init__.py
│       │   ├── cve_service.py
│       │   └── risk_service.py
│       │
│       ├── simulation/
│       │   ├── __init__.py
│       │   └── network.py
│       │
│       └── main.py
│
├── dashboard/
│   └── app.py
│
├── tests/
│   ├── test_auditor.py
│   ├── test_monitor.py
│   └── test_analyst.py
│
├── .gitignore
├── README.md
├── requirements.txt
└── LICENSE
```

---

# 18. Responsabilidad de cada carpeta

| Carpeta | Responsabilidad |
|---|---|
| `.github/` | Automatización CI/CD |
| `data/` | Datos controlados del proyecto |
| `docs/` | Arquitectura, experimentos y paper |
| `agents/` | Agentes |
| `models/` | Modelos de datos |
| `services/` | CVE y evaluación de riesgo |
| `simulation/` | Simulación de red y escenarios |
| `dashboard/` | Interfaz visual |
| `tests/` | Pruebas unitarias |
| `src/` | Código fuente |

---

# 19. Modelo Device

Archivo:

```text
src/iot_security/models/device.py
```

Código inicial:

```python
from dataclasses import dataclass


@dataclass
class Device:
    id: str
    name: str
    device_type: str
    vendor: str
    firmware: str
    ip_address: str
    services: list[str]
```

---

# 20. Modelo Vulnerability

Archivo:

```text
src/iot_security/models/vulnerability.py
```

Código inicial:

```python
from dataclasses import dataclass


@dataclass
class Vulnerability:
    device_id: str
    description: str
    cve_id: str | None
    severity: str
    evidence: str
    recommendation: str
```

---

# 21. Auditor Agent inicial

Archivo:

```text
src/iot_security/agents/auditor.py
```

Código inicial:

```python
from iot_security.models.device import Device


class AuditorAgent:

    def analyze(self, device: Device) -> list[dict]:

        findings = []

        if "HTTP" in device.services:
            findings.append({
                "device_id": device.id,
                "type": "exposed_service",
                "service": "HTTP",
                "severity": "MEDIUM",
                "description": "HTTP service detected"
            })

        if device.firmware in ["1.0.0", "1.1.0"]:
            findings.append({
                "device_id": device.id,
                "type": "outdated_firmware",
                "severity": "HIGH",
                "description": "Potentially outdated firmware"
            })

        return findings
```

Este código es solamente un MVP determinista.

No debe considerarse todavía un agente de IA completo.

---

# 22. Monitor Agent inicial

Archivo:

```text
src/iot_security/agents/monitor.py
```

Código inicial:

```python
class MonitorAgent:

    def analyze(self, events: list[dict]) -> list[dict]:

        findings = []

        for event in events:

            if event["type"] == "unknown_connection":
                findings.append({
                    "device_id": event["device_id"],
                    "type": "network_anomaly",
                    "severity": "HIGH",
                    "description": "Unknown network connection detected"
                })

            elif event["type"] == "multiple_failed_connections":
                findings.append({
                    "device_id": event["device_id"],
                    "type": "connection_anomaly",
                    "severity": "MEDIUM",
                    "description": "Multiple failed connections detected"
                })

        return findings
```

---

# 23. Analyst Agent inicial

Archivo:

```text
src/iot_security/agents/analyst.py
```

Código inicial:

```python
class AnalystAgent:

    def analyze(
        self,
        audit_findings: list[dict],
        monitor_findings: list[dict]
    ) -> list[dict]:

        results = []

        findings = audit_findings + monitor_findings

        for finding in findings:

            risk = "LOW"

            if finding["severity"] == "HIGH":
                risk = "HIGH"

            elif finding["severity"] == "MEDIUM":
                risk = "MEDIUM"

            results.append({
                "device_id": finding["device_id"],
                "finding": finding["description"],
                "risk": risk
            })

        return results
```

---

# 24. Datos iniciales

Archivo:

```text
data/devices/devices.json
```

Ejemplo:

```json
[
    {
        "id": "DEV-001",
        "name": "Living Room TV",
        "device_type": "Smart TV",
        "vendor": "ExampleVendor",
        "firmware": "1.0.0",
        "ip_address": "192.168.1.20",
        "services": ["HTTP", "RTSP"]
    },
    {
        "id": "DEV-002",
        "name": "Smart Watch",
        "device_type": "Smartwatch",
        "vendor": "ExampleVendor",
        "firmware": "2.1.0",
        "ip_address": "192.168.1.21",
        "services": ["Bluetooth"]
    }
]
```

---

# 25. Eventos iniciales

Archivo:

```text
data/events/events.json
```

Ejemplo:

```json
[
    {
        "device_id": "DEV-001",
        "type": "unknown_connection",
        "source": "192.168.1.50",
        "destination": "192.168.1.20"
    },
    {
        "device_id": "DEV-002",
        "type": "multiple_failed_connections",
        "source": "192.168.1.30",
        "destination": "192.168.1.21"
    }
]
```

---

# 26. Flujo del MVP

El primer MVP debe funcionar así:

```text
1. Cargar dispositivos
        ↓
2. Crear objetos Device
        ↓
3. Auditor analiza dispositivos
        ↓
4. Cargar eventos
        ↓
5. Monitor analiza eventos
        ↓
6. Analyst recibe ambos resultados
        ↓
7. Risk analysis
        ↓
8. Dashboard
```

Todavía no es obligatorio utilizar un LLM.

---

# 27. Por qué no comenzar directamente con un LLM

El proyecto debe evitar depender desde el primer día de un modelo generativo.

Primero:

```text
Arquitectura
+
Modelos
+
Datos
+
Reglas
+
Pruebas
```

Después:

```text
LLM
+
Agentic workflow
+
Reasoning
+
Tool use
```

Esto permite saber qué parte del resultado proviene de:

- Reglas.
- Datos.
- CVE.
- Agente.
- LLM.

Además, facilita las pruebas.

---

# 28. Evolución hacia agentes de IA reales

La arquitectura puede evolucionar:

## Etapa 1

```text
Auditor = reglas
Monitor = reglas
Analyst = reglas
```

## Etapa 2

```text
Auditor = reglas + LLM
Monitor = detección + LLM
Analyst = LLM + herramientas
```

## Etapa 3

```text
Agent
  |
  +--- Tool: Device database
  |
  +--- Tool: CVE API
  |
  +--- Tool: Risk engine
  |
  +--- Tool: Event analyzer
```

---

# 29. Herramientas que podrían utilizar los agentes

Los agentes no deberían tener acceso indiscriminado al sistema.

Las herramientas deben estar encapsuladas.

Ejemplo:

```text
Auditor
  |
  +--- get_device_info()
  |
  +--- get_firmware_info()
  |
  +--- get_services()
```

Monitor:

```text
Monitor
  |
  +--- get_events()
  |
  +--- analyze_event_pattern()
```

Analyst:

```text
Analyst
  |
  +--- search_cve()
  |
  +--- calculate_risk()
  |
  +--- generate_recommendation()
```

Esto permite hablar de una arquitectura **tool-using agentic system**.

---

# 30. Frameworks de agentes

Todavía no se debe asumir uno como definitivo.

Posibles opciones:

- LangGraph.
- LangChain.
- CrewAI.
- Agentes propios mediante API de un LLM.
- Otros frameworks que sean compatibles con los objetivos.

Criterios de selección:

1. Facilidad de implementación.
2. Control del flujo.
3. Trazabilidad.
4. Integración con herramientas.
5. Facilidad para explicar la arquitectura en el paper.
6. Compatibilidad con Python.
7. Costos.
8. Posibilidad de realizar pruebas reproducibles.

---

# 31. GitHub

El repositorio debe crearse desde el comienzo.

No esperar hasta terminar el proyecto.

Comandos iniciales:

```bash
git init

git add .

git commit -m "Initial project structure"
```

Después:

```bash
git remote add origin <REPOSITORY_URL>
git branch -M main
git push -u origin main
```

Los commits deben representar avances claros:

```text
Initial project structure
Add device data models
Implement Auditor Agent
Implement Monitor Agent
Implement Analyst Agent
Add CVE service
Add risk engine
Add dashboard
Add test scenarios
Add evaluation metrics
Update paper
```

---

# 32. .gitignore

Debe incluir como mínimo:

```gitignore
.venv/
__pycache__/
*.pyc
.env
.vscode/
.idea/
.pytest_cache/

data/cve/*
!data/cve/.gitkeep
```

Nunca subir:

- API keys.
- Tokens.
- Passwords.
- Credentials.
- Secret keys.
- Información privada.

---

# 33. Tests

Cada agente debe tener pruebas.

Ejemplo:

```text
tests/
├── test_auditor.py
├── test_monitor.py
└── test_analyst.py
```

Ejemplo de test conceptual:

```python
def test_auditor_detects_outdated_firmware():

    device = Device(
        id="DEV-001",
        name="Test TV",
        device_type="Smart TV",
        vendor="TestVendor",
        firmware="1.0.0",
        ip_address="192.168.1.20",
        services=[]
    )

    auditor = AuditorAgent()

    results = auditor.analyze(device)

    assert any(
        result["type"] == "outdated_firmware"
        for result in results
    )
```

---

# 34. Escenarios de evaluación

Debe existir un conjunto controlado de escenarios.

## Escenario 1 — Normal

```text
Todos los dispositivos funcionando normalmente.
```

Objetivo:

Comprobar falsos positivos.

---

## Escenario 2 — Firmware desactualizado

```text
Smart TV
Firmware = versión antigua
```

Resultado esperado:

```text
Auditor → finding
```

---

## Escenario 3 — Servicio expuesto

```text
Smart TV
HTTP/RTSP
```

Resultado esperado:

```text
Auditor → exposed service
```

---

## Escenario 4 — Anomalía de red

```text
Unknown connection
```

Resultado:

```text
Monitor → anomaly
```

---

## Escenario 5 — Correlación

```text
Outdated firmware
+
Unknown connection
```

Resultado:

```text
Auditor
   +
Monitor
   ↓
Analyst
   ↓
Higher contextual risk
```

Este último escenario es especialmente importante porque demuestra la utilidad de la interacción entre agentes.

---

# 35. Métricas potenciales

No inventar valores.

Las métricas se deben calcular después de ejecutar los experimentos.

Posibles métricas:

## Detección

```text
True Positive
False Positive
True Negative
False Negative
```

## Métricas

```text
Accuracy
Precision
Recall
F1-score
```

## Operación

```text
Detection Time
Analysis Time
CVE Lookup Time
End-to-End Processing Time
```

## Agentes

```text
Number of findings
Number of correlated findings
Number of successful CVE matches
Number of recommendations
```

No utilizar una métrica únicamente porque sea popular.

Debe justificarse qué mide y por qué es adecuada.

---

# 36. Paper

El proyecto también tendrá un paper académico.

Título provisional:

> Sistema multiagente basado en IA para la detección y análisis de vulnerabilidades en redes IoT

Estructura inicial:

```text
1. Resumen
2. Abstract
3. Palabras clave
4. Introducción
5. Planteamiento del problema
6. Objetivos
7. Estado del arte / Antecedentes
8. Arquitectura propuesta
9. Metodología
10. Implementación
11. Escenarios experimentales
12. Resultados
13. Discusión
14. Conclusiones
15. Referencias
```

---

# 37. Resumen actual del paper

El resumen inicial desarrollado es conceptualmente:

> El crecimiento de los ecosistemas del Internet de las Cosas (IoT) ha ampliado la superficie de exposición de redes compuestas por dispositivos heterogéneos, con diferentes capacidades de procesamiento, protocolos, configuraciones y ciclos de actualización. Esta diversidad dificulta la identificación oportuna de vulnerabilidades y la correlación entre eventos de red, características de los dispositivos y amenazas conocidas. En este trabajo se propone el diseño e implementación de un prototipo de seguridad IoT basado en una arquitectura multiagente, en la que agentes especializados colaboran para auditar dispositivos, identificar comportamientos anómalos y analizar los hallazgos de seguridad. La propuesta integra un servicio de consulta de vulnerabilidades CVE y un mecanismo de análisis de riesgo para relacionar las observaciones obtenidas con información de amenazas conocidas. El sistema se plantea sobre una red IoT simulada y dispone de un panel de visualización que presenta dispositivos, hallazgos, anomalías, vulnerabilidades, nivel de riesgo y recomendaciones de mitigación.

Este texto debe actualizarse cuando existan resultados reales.

---

# 38. Abstract inicial

Versión conceptual:

> The growth of Internet of Things (IoT) ecosystems has increased the attack surface of networks composed of heterogeneous devices with different processing capabilities, protocols, configurations, and update lifecycles. This diversity makes it difficult to identify vulnerabilities in a timely manner and to correlate network events, device characteristics, and known threats. This paper proposes the design and implementation of an AI-based multi-agent security prototype for IoT environments. The architecture assigns specialized roles to multiple agents that collaborate to audit devices, identify anomalous behavior, and analyze security findings. The proposed system integrates a Common Vulnerabilities and Exposures (CVE) lookup service and a risk-analysis mechanism to correlate observations with known vulnerability information. The prototype is designed around a simulated IoT network and provides a visualization dashboard displaying devices, findings, anomalies, vulnerabilities, risk levels, and mitigation recommendations.

No afirmar resultados cuantitativos hasta tener experimentos.

---

# 39. Palabras clave

Español:

```text
Internet de las Cosas
Seguridad IoT
Agentes de IA
IA agéntica
Detección de anomalías
CVE
Análisis de riesgo
Ciberseguridad
```

Inglés:

```text
Internet of Things
IoT Security
AI Agents
Agentic AI
Anomaly Detection
CVE
Risk Analysis
Cybersecurity
```

---

# 40. Artículos académicos proporcionados

Se proporcionaron cuatro artículos como base bibliográfica.

## Artículo 1

P. R. K. Bollipalli,

> “Leveraging AI Agents for Enhanced Cybersecurity in IoT-Enabled Banking and Fintech Systems a Framework for Secure Digital Transactions,”

2025 9th International Conference on I-SMAC (IoT in Social, Mobile, Analytics and Cloud), Kirtipur, Nepal, 2025, pp. 858–863.

DOI:

```text
10.1109/I-SMAC65734.2025.11597821
```

URL proporcionada:

```text
https://ieeexplore.ieee.org/stamp/stamp.jsp?tp=&arnumber=11597821&isnumber=11597584
```

### Ideas relevantes

El trabajo:

- Utiliza agentes de IA.
- Está relacionado con IoT.
- Se enfoca en ciberseguridad.
- Utiliza machine learning.
- Utiliza deep neural networks.
- Incluye detección de anomalías.
- Incluye análisis de comportamiento.
- Incluye threat intelligence.
- Busca capacidades de detección/respuesta en tiempo real.
- Está aplicado a banking/fintech.

### Relevancia para nuestro proyecto

Es importante para justificar la combinación:

```text
IoT
+
AI Agents
+
Anomaly Detection
+
Behavior Analysis
+
Threat Intelligence
```

Nuestro proyecto no debe copiar el dominio fintech.

El valor para nosotros es conceptual y arquitectónico.

---

# 41. Artículo 2

S. Y. Mehr, S. Karahan and M. A. Gladden,

> “Beyond Detection: Trustworthy Agentic AI for Resilient IoT Security Operations,”

2026 IEEE World AI IoT Congress (AIIoT), Seattle, WA, USA, 2026, pp. 0762–0767.

DOI:

```text
10.1109/AIIoT68874.2026.11569642
```

URL proporcionada:

```text
https://ieeexplore.ieee.org/stamp/stamp.jsp?tp=&arnumber=11569642&isnumber=11569130
```

### Ideas relevantes

El artículo plantea:

- Agentic AI.
- Seguridad IoT.
- Detection.
- Response.
- Policy-aware defense.
- Monitoreo continuo.
- Device behavior.
- Network traffic.
- System events.
- Graph-based IoT topology.
- Anomaly detection.
- Adaptive decision-making.
- Context-aware mitigation.
- Logging.
- Auditability.
- Trustworthiness.
- Real-time response.

### Resultado reportado por sus autores

El resumen proporcionado afirma:

```text
95% detection accuracy
0.93 F1-score
```

IMPORTANTE:

Estos números pertenecen a ese trabajo.

NO deben presentarse como resultados de nuestro proyecto.

### Relevancia

Este es probablemente uno de los antecedentes más directamente relacionados con nuestra arquitectura porque muestra la evolución:

```text
Detection
        ↓
Analysis
        ↓
Decision
        ↓
Response
```

Nuestro MVP puede centrarse inicialmente en:

```text
Detection
+
Analysis
+
Recommendation
```

sin afirmar que realizará respuesta automática sobre dispositivos reales.

---

# 42. Artículo 3

L. Babun, L. P. Rondon, D. P. Syed and J. S. Chavis,

> “An AI-supported Agent-based Security Model for the Internet of Things,”

2024 IEEE Future Networks World Forum (FNWF), Dubai, United Arab Emirates, 2024, pp. 967–974.

DOI:

```text
10.1109/FNWF63303.2024.11028713
```

URL proporcionada:

```text
https://ieeexplore.ieee.org/stamp/stamp.jsp?tp=&arnumber=11028713&isnumber=11028139
```

### Ideas relevantes

El trabajo propone:

- AI-supported agent-based security.
- IoT security.
- Flexible mechanisms.
- Reliable IoT data.
- Diverse IoT data.
- Adaptación a cambios del entorno.
- Diferentes amenazas y ataques.
- Practical and scalable security.

### Relevancia

Este artículo respalda conceptualmente la decisión de crear:

```text
Agentes especializados
+
Datos IoT
+
Análisis de seguridad
```

También es relevante para justificar que el sistema debe poder adaptarse a diferentes escenarios.

---

# 43. Artículo 4

M. A. Ferrag, A. Lakas, N. Tihanyi and M. Debbah,

> “LLM and AI Agents for Autonomous Systems: A Survey of Applications, Datasets, and Security Challenges,”

IEEE Open Journal of Intelligent Transportation Systems, vol. 7, pp. 615–657, 2026.

DOI:

```text
10.1109/OJITS.2026.3665677
```

URL proporcionada:

```text
https://ieeexplore.ieee.org/stamp/stamp.jsp?tp=&arnumber=11397656&isnumber=11300375
```

### Ideas relevantes

Es un survey.

Analiza:

- LLM.
- AI Agents.
- Reasoning.
- Planning.
- Perception.
- Control.
- Autonomous systems.
- Simulation.
- Datasets.
- Benchmarks.
- Security.
- Adversarial prompt injection.
- Data poisoning.
- Multimodal perturbations.
- Privacy leakage.
- Agent communication vulnerabilities.
- Robustness.
- Distributed trust.
- Secure pipelines.

### Relevancia

Sirve para justificar conceptualmente la arquitectura de agentes.

También permite introducir una consideración importante:

Los agentes no son automáticamente seguros.

Un sistema multiagente puede tener nuevos riesgos:

```text
Agent
   ↓
Tool
   ↓
Data
   ↓
Another Agent
```

La comunicación y el intercambio de información deben ser controlados.

---

# 44. Relación entre los cuatro artículos

La literatura proporcionada puede organizarse conceptualmente así:

```text
Babun et al. (2024)
        |
        | Agent-based security for IoT
        v
Bollipalli (2025)
        |
        | AI agents + anomaly detection +
        | behavior + threat intelligence
        v
Mehr et al. (2026)
        |
        | Agentic AI + IoT security operations +
        | adaptive decisions
        v
Ferrag et al. (2026)
        |
        | Broader LLM/AI-agent architecture +
        | evaluation + security challenges
        v
OUR PROJECT
        |
        | Specialized agents
        | Device audit
        | Network monitoring
        | CVE correlation
        | Risk analysis
        | Dashboard
```

---

# 45. Posible contribución del proyecto

No afirmar que el proyecto es "el primero" ni que es "state of the art".

La contribución debe formularse modestamente como:

> Un prototipo académico reproducible que integra auditoría de dispositivos IoT, monitoreo de eventos, correlación mediante agentes especializados, consulta de vulnerabilidades CVE y visualización de resultados en una única arquitectura.

La contribución experimental debe demostrarse posteriormente.

---

# 46. Limitaciones iniciales

El proyecto inicialmente:

- No debe atacar dispositivos reales.
- No debe explotar CVEs reales.
- No debe realizar pentesting ofensivo automático.
- No debe modificar dispositivos.
- No debe realizar acciones destructivas.
- No debe ejecutar payloads.
- No debe intentar evadir sistemas de seguridad.
- No debe escanear redes de terceros.

Todo debe realizarse:

```text
Simulación
+
Datos controlados
+
Escenarios reproducibles
```

---

# 47. Desarrollo por fases

## Fase 1 — Arquitectura

Definir:

- Carpetas.
- Modelos.
- Interfaces.
- Flujo de agentes.

## Fase 2 — Datos

Crear:

- Devices.
- Events.
- Scenarios.

## Fase 3 — Auditor

Implementar:

- Device analysis.
- Firmware checks.
- Service checks.

## Fase 4 — Monitor

Implementar:

- Event analysis.
- Anomaly detection inicial.

## Fase 5 — Analyst

Implementar:

- Correlation.
- Risk.

## Fase 6 — CVE

Implementar:

- CVE API/service.
- Matching.

## Fase 7 — Dashboard

Implementar:

- Overview.
- Devices.
- Findings.
- CVEs.
- Events.

## Fase 8 — IA

Incorporar:

- LLM.
- Tool calling.
- Agent reasoning.
- Agent communication.

## Fase 9 — Network simulation

Incorporar:

- Packet Tracer/GNS3/EVE-NG según necesidad.

## Fase 10 — Evaluation

Crear:

- Experiments.
- Metrics.
- Tables.
- Graphs.

## Fase 11 — Paper

Actualizar:

- Methodology.
- Results.
- Discussion.
- Conclusions.

---

# 48. Prioridad de desarrollo

Orden recomendado:

```text
1. Project structure
2. Device model
3. Event model
4. Auditor
5. Monitor
6. Analyst
7. Tests
8. Dashboard
9. CVE Service
10. Risk Engine
11. Simulation
12. LLM integration
13. Agent tools
14. Experiments
15. Paper
```

No saltarse directamente a la integración de IA.

---

# 49. VS Code vs Antigravity

## VS Code

Debe utilizarse como IDE principal porque permite:

- Control manual del código.
- Git.
- Terminal.
- Debugging.
- Testing.
- Python.
- GitHub.
- Extensiones.

## Antigravity

Puede utilizarse como agente de desarrollo.

Ejemplos de tareas:

```text
"Implementa tests para AuditorAgent."

"Refactoriza CVEService para manejar errores."

"Analiza por qué este test está fallando."

"Implementa un repositorio para Device."

"Agrega documentación al AnalystAgent."

"Revisa el código buscando problemas de arquitectura."
```

No permitir que una IA modifique arbitrariamente toda la arquitectura.

---

# 50. Prompt maestro para una IA de desarrollo

La siguiente instrucción puede utilizarse en Antigravity u otro agente de programación:

```text
Actúa como un ingeniero de software senior especializado en Python,
ciberseguridad defensiva, redes IoT y sistemas multiagente.

Estoy desarrollando un proyecto universitario llamado:

"IoT Security Analyzer"

Título académico provisional:

"Sistema multiagente basado en IA para la detección y análisis de
vulnerabilidades en redes IoT"

OBJETIVO:

Desarrollar un prototipo multiagente basado en IA para analizar
vulnerabilidades y anomalías en una red IoT simulada.

ARQUITECTURA:

IoT Network
    ↓
Auditor Agent
    +
Monitor Agent
    ↓
Analyst Agent
    ↓
CVE Service
    +
Risk Engine
    ↓
Dashboard

AGENTES:

Auditor Agent:
- Analiza dispositivos.
- Analiza firmware.
- Analiza servicios.
- Identifica posibles vulnerabilidades.
- Genera findings estructurados.

Monitor Agent:
- Analiza eventos.
- Analiza logs.
- Detecta anomalías.
- Genera alertas estructuradas.

Analyst Agent:
- Recibe resultados del Auditor.
- Recibe resultados del Monitor.
- Correlaciona información.
- Consulta CVE.
- Evalúa riesgo.
- Genera recomendaciones.

CVE Service:
- Encapsula consultas de vulnerabilidades.
- No debe estar acoplado directamente al código de los agentes.

Risk Engine:
- Calcula riesgo utilizando reglas explícitas.
- Las reglas deben ser documentadas.
- No presentar las reglas como estándares universales.

Dashboard:
- Streamlit.
- Devices.
- Findings.
- CVEs.
- Anomalies.
- Risk.
- Recommendations.

ESTRUCTURA:

iot-security-multiagent/
├── .github/
├── data/
├── docs/
├── src/
│   └── iot_security/
│       ├── agents/
│       ├── models/
│       ├── services/
│       ├── simulation/
│       └── main.py
├── dashboard/
├── tests/
├── README.md
├── requirements.txt
└── .gitignore

REGLAS:

1. No implementar ataques reales.
2. No explotar vulnerabilidades reales.
3. Utilizar simulaciones.
4. Utilizar datos controlados.
5. No inventar resultados.
6. No modificar la arquitectura sin justificarlo.
7. Mantener los componentes desacoplados.
8. Escribir tests.
9. Documentar funciones importantes.
10. Mantener compatibilidad con Python 3 y Linux.
11. No introducir dependencias innecesarias.
12. No colocar API keys directamente en el código.
13. Utilizar variables de entorno cuando sean necesarias.
14. Mantener Git limpio.
15. Antes de hacer cambios importantes, explicar qué archivos serán modificados.
16. Después de implementar cambios, ejecutar tests.
17. Si algo no puede verificarse, indicarlo explícitamente.

METODOLOGÍA:

Primero debe existir un MVP determinista.

Etapa inicial:

Rules
+
Simulation
+
Data
+
Tests

Después:

LLM
+
Tools
+
Agent reasoning

No utilizar un LLM simplemente para reemplazar reglas que funcionan
mejor de forma determinista.

El LLM debe aportar principalmente:

- Interpretación.
- Correlación.
- Explicación.
- Priorización.
- Generación de recomendaciones.
- Uso de herramientas.

Antes de modificar código existente:

1. Inspecciona el repositorio.
2. Identifica los componentes existentes.
3. Explica qué modificarás.
4. Implementa el cambio.
5. Ejecuta tests.
6. Reporta el resultado.

Si encuentras un problema arquitectónico, no lo soluciones
silenciosamente: explícalo.

PRIMER OBJETIVO:

Conseguir un MVP capaz de ejecutar:

Device
  ↓
Auditor
  ↓
Monitor
  ↓
Analyst
  ↓
Risk
  ↓
Dashboard

utilizando únicamente datos simulados y reproducibles.
```

---

# 51. Regla fundamental para futuras IAs

La IA debe recordar que:

> **El proyecto no consiste simplemente en hacer un chatbot sobre ciberseguridad.**

Es un sistema:

```text
IoT
+
Network/Security Data
+
Specialized Agents
+
Tools
+
CVE
+
Risk Analysis
+
Visualization
```

La IA debe mantener esta distinción.

---

# 52. Otra regla fundamental

No confundir:

```text
AI Agent
```

con:

```text
LLM
```

Un LLM es un componente posible de un agente.

Un agente puede incluir:

```text
LLM
+
State
+
Tools
+
Memory
+
Decision logic
+
Environment interaction
```

El proyecto debe demostrar la arquitectura de agentes y no solamente llamar a una API de lenguaje.

---

# 53. Producto final esperado

El producto final debe poder mostrarse como una aplicación.

Pantalla principal:

```text
==================================================
             IoT SECURITY ANALYZER
==================================================

Devices          Vulnerabilities       Anomalies
   6                    4                  3

--------------------------------------------------

DEVICE INVENTORY

Smart TV        Warning       HIGH
Smartwatch      Normal        LOW
Camera          Warning       MEDIUM
Sensor          Normal        LOW

--------------------------------------------------

SECURITY FINDINGS

Device      Finding             CVE       Risk
Smart TV    Old firmware        CVE-...   HIGH

--------------------------------------------------

NETWORK ANOMALIES

Device      Event                    Severity
Smart TV    Unknown connection       HIGH

--------------------------------------------------

RECOMMENDATION

Update firmware.
Review exposed services.
Review network segmentation.

==================================================
```

Este dashboard constituye el producto visual principal.

---

# 54. Demostración final

La demo ideal:

### Paso 1

Mostrar la red IoT:

```text
Smart TV
Smartwatch
Camera
Sensor
Gateway
```

### Paso 2

Seleccionar un dispositivo.

### Paso 3

Mostrar que el Auditor encuentra:

```text
Outdated firmware
Exposed service
```

### Paso 4

Mostrar un evento:

```text
Unknown connection
```

### Paso 5

El Monitor genera:

```text
Network anomaly
```

### Paso 6

El Analyst recibe ambos resultados.

### Paso 7

Consulta CVE.

### Paso 8

Calcula/estima riesgo según las reglas documentadas.

### Paso 9

Genera recomendación.

### Paso 10

El Dashboard presenta todo.

---

# 55. Resultado que debe evitarse

No convertir el proyecto en:

```text
Usuario
  ↓
ChatGPT
  ↓
"¿Mi Smart TV es segura?"
```

Eso sería demasiado superficial.

Debe existir:

```text
Datos
 ↓
Agentes
 ↓
Herramientas
 ↓
CVE
 ↓
Correlación
 ↓
Riesgo
 ↓
Resultado verificable
```

---

# 56. Estado actual

Actualmente:

- La idea conceptual está definida.
- Los agentes están definidos conceptualmente.
- La arquitectura está definida.
- La estructura de carpetas está definida.
- El MVP está definido.
- El dashboard está definido conceptualmente.
- Los artículos académicos principales ya fueron seleccionados.
- Existe una primera versión del paper.
- Todavía deben implementarse y probarse experimentalmente los componentes.

Por lo tanto:

**NO afirmar que el sistema ya está terminado.**

**NO afirmar que ya tiene determinadas métricas.**

**NO afirmar que ya realiza detección mediante IA si todavía se utilizan reglas.**

---

# 57. Estado esperado después del MVP

El MVP debe permitir:

```text
[✓] Cargar dispositivos
[✓] Analizar dispositivos
[✓] Detectar findings
[✓] Analizar eventos
[✓] Detectar anomalías
[✓] Correlacionar findings
[✓] Calcular riesgo
[✓] Mostrar dashboard
[ ] Consulta CVE real
[ ] LLM
[ ] Agentic workflow completo
[ ] Network simulation avanzada
[ ] Evaluación experimental completa
```

---

# 58. Principio de desarrollo

El proyecto debe desarrollarse incrementalmente:

```text
FUNCIONAL
    ↓
TESTEABLE
    ↓
MEDIBLE
    ↓
INTELIGENTE
    ↓
VISUAL
    ↓
ACADÉMICAMENTE EVALUABLE
```

No intentar conseguir todo simultáneamente.

---

# 59. Principio académico

El paper debe describir lo que realmente se implementó.

No al revés.

La relación debe ser:

```text
Arquitectura
     ↓
Implementación
     ↓
Experimentos
     ↓
Resultados
     ↓
Paper
```

No:

```text
Paper
 ↓
inventar resultados
 ↓
intentar hacer que el código coincida
```

---

# 60. Principio de reproducibilidad

Cada resultado importante debe poder reproducirse.

Para cada experimento guardar:

```text
Scenario
Input
Configuration
Agent version
Model/version
Output
Metrics
Timestamp
```

Esto permitirá construir posteriormente tablas y gráficas para el paper.

---

# 61. Próximos pasos inmediatos

La IA que continúe este proyecto debería trabajar en este orden:

### Paso 1

Crear repositorio:

```text
iot-security-multiagent
```

### Paso 2

Crear estructura de carpetas.

### Paso 3

Crear entorno virtual.

### Paso 4

Crear modelos:

```text
Device
Event
Vulnerability
```

### Paso 5

Implementar:

```text
AuditorAgent
MonitorAgent
AnalystAgent
```

### Paso 6

Crear datos JSON.

### Paso 7

Crear tests.

### Paso 8

Ejecutar:

```bash
pytest
```

### Paso 9

Crear dashboard Streamlit.

### Paso 10

Conseguir el primer flujo end-to-end.

### Paso 11

Integrar CVE.

### Paso 12

Incorporar LLM/agentes.

### Paso 13

Crear experimentos.

### Paso 14

Actualizar paper.

---

# 62. Comando inicial recomendado

Desde el directorio del proyecto:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Ejecutar aplicación:

```bash
streamlit run dashboard/app.py
```

Ejecutar tests:

```bash
pytest
```

Ejecutar MVP:

```bash
PYTHONPATH=src python src/iot_security/main.py
```

---

# 63. Criterio de calidad del proyecto

Una modificación se considera buena si:

- Mantiene la arquitectura.
- Es testeable.
- Es reproducible.
- Tiene una responsabilidad clara.
- No introduce dependencias innecesarias.
- Está documentada.
- Puede explicarse en una sustentación.
- Puede relacionarse con la metodología del paper.
- No inventa capacidades.
- No depende de comportamiento no verificable de un LLM.

---

# 64. Referencias principales

[1] P. R. K. Bollipalli, “Leveraging AI Agents for Enhanced Cybersecurity in IoT-Enabled Banking and Fintech Systems a Framework for Secure Digital Transactions,” 2025 9th International Conference on I-SMAC (IoT in Social, Mobile, Analytics and Cloud), Kirtipur, Nepal, 2025, pp. 858–863, doi: 10.1109/I-SMAC65734.2025.11597821.

[2] S. Y. Mehr, S. Karahan and M. A. Gladden, “Beyond Detection: Trustworthy Agentic AI for Resilient IoT Security Operations,” 2026 IEEE World AI IoT Congress (AIIoT), Seattle, WA, USA, 2026, pp. 762–767, doi: 10.1109/AIIoT68874.2026.11569642.

[3] L. Babun, L. P. Rondon, D. P. Syed and J. S. Chavis, “An AI-supported Agent-based Security Model for the Internet of Things,” 2024 IEEE Future Networks World Forum (FNWF), Dubai, United Arab Emirates, 2024, pp. 967–974, doi: 10.1109/FNWF63303.2024.11028713.

[4] M. A. Ferrag, A. Lakas, N. Tihanyi and M. Debbah, “LLM and AI Agents for Autonomous Systems: A Survey of Applications, Datasets, and Security Challenges,” IEEE Open Journal of Intelligent Transportation Systems, vol. 7, pp. 615–657, 2026, doi: 10.1109/OJITS.2026.3665677.

---

# 65. Instrucción final para la IA

A partir de este contexto, debes actuar como colaborador técnico del proyecto.

Antes de proponer cambios:

1. Entiende la arquitectura.
2. Revisa el estado actual del repositorio.
3. Identifica qué componentes ya existen.
4. No sobrescribas trabajo funcional sin necesidad.
5. Propón cambios pequeños y verificables.

Cuando programes:

- Usa Python.
- Mantén arquitectura modular.
- Escribe tests.
- Usa type hints cuando aporten claridad.
- Mantén seguridad defensiva.
- Utiliza datos simulados cuando sea necesario.
- No ejecutes ataques reales.
- No inventes CVEs.
- No inventes resultados.
- No inventes métricas.

Cuando trabajes con IA:

- Diferencia LLM de agente.
- Define claramente las herramientas.
- Mantén control sobre las acciones.
- Registra entradas y salidas.
- Prioriza trazabilidad.
- Evita que un agente tenga acceso innecesario al sistema.

Cuando trabajes con el paper:

- No inventes resultados.
- Distingue antecedentes de resultados propios.
- Cita correctamente.
- Utiliza los cuatro artículos proporcionados como antecedentes.
- Actualiza metodología y resultados cuando el software produzca evidencia real.

El objetivo final es construir un **prototipo académico funcional, reproducible, visualmente demostrable y técnicamente defendible de un sistema multiagente para seguridad IoT**.
