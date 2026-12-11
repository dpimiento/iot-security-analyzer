# Arquitectura

```text
JSON local simulado -> AuditorAgent ----\
                    -> MonitorAgent -----+-> AnalystAgent -> RiskService -> informe / Streamlit
                                          +-> CVEService -> NVD opcional o fallback etiquetado
```

- **Simulation/network:** carga JSON local; no abre sockets ni inspecciona interfaces.
- **AuditorAgent:** analiza configuración declarada: credenciales iniciales, antigüedad y segmento.
- **MonitorAgent:** detecta patrones sobre eventos sintéticos.
- **AnalystAgent:** correlaciona hallazgos y anomalías por `device_id`, sin aplicar una ventana de tiempo; asigna riesgo mediante la matriz documentada y conserva los eventos de dispositivos fuera del inventario.
- **RiskService:** calcula el nivel por dispositivo a partir de la máxima severidad del Auditor y del Monitor. Las referencias CVE no alteran el riesgo mientras no se verifiquen producto y versión.
- **CVEService:** NVD solo con opt-in; ante error/no resultado usa identificadores `CVE-SIM-*`, claramente inventados.

## Extensión futura de LLM

Mantener la evidencia determinista. Una interfaz futura `RecommendationProvider` puede reformular recomendaciones usando hallazgos ya calculados. El LLM no debe inventar evidencia, CVE o puntuaciones ni ejecutar acciones. Validar salida y conservar fallback determinista. No está integrado en este MVP.
