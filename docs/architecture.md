# Arquitectura

```text
JSON local simulado -> AuditorAgent ----\
                    -> MonitorAgent -----+-> AnalystAgent -> RiskService -> informe / Streamlit
                                          +-> CVEService -> NVD opcional o fallback etiquetado
```

- **Simulation/network:** carga JSON local; no abre sockets ni inspecciona interfaces.
- **AuditorAgent:** analiza configuración declarada: credenciales iniciales, antigüedad y segmento.
- **MonitorAgent:** detecta patrones sobre eventos sintéticos.
- **AnalystAgent:** correlaciona, asigna riesgo y solicita referencias CVE para hallazgos altos/críticos.
- **CVEService:** NVD solo con opt-in; ante error/no resultado usa identificadores `CVE-SIM-*`, claramente inventados.
- **RiskService:** severidad base más factores documentados, limitado a 1.0.

## Extensión futura de LLM

Mantener la evidencia determinista. Una interfaz futura `RecommendationProvider` puede reformular recomendaciones usando hallazgos ya calculados. El LLM no debe inventar evidencia, CVE o puntuaciones ni ejecutar acciones. Validar salida y conservar fallback determinista. No está integrado en este MVP.
