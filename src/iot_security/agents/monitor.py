from iot_security.models import Event, Finding
from iot_security.services.security_config import (
 DEFAULT_LOGIN_FAILED_THRESHOLD,
 SecurityConfig,
 load_security_config,
)


def _event_evidence(event: Event) -> dict:
    return {
        "event_type": event.event_type,
        "count": event.count,
        "details": event.details,
        "source": event.source,
        "destination": event.destination,
        "timestamp": event.timestamp,
    }


class MonitorAgent:
 """Flags known patterns in supplied simulated event logs."""

 FAILED_LOGIN_THRESHOLD = DEFAULT_LOGIN_FAILED_THRESHOLD

 def __init__(self, config: SecurityConfig | None = None):
  self.config = config if config is not None else load_security_config()

 def assess(self, events: list[Event]) -> list[Finding]:
  findings = []
  for e in events:
   if e.event_type == "login_failed" and e.count >= self.config.login_failed_threshold:
       findings.append(Finding(
           "MonitorAgent",
           e.device_id,
           "Ráfaga de autenticaciones fallidas",
           f"{e.count} fallos de inicio de sesión en el escenario.",
           "Revisar el registro de prueba y habilitar límites de intentos.",
           "medium",
           {"anomalous_events": True, **_event_evidence(e)},
       ))
   elif e.event_type == "unknown_service" and e.count > 0:
       findings.append(Finding(
           "MonitorAgent",
           e.device_id,
           "Servicio desconocido",
           f"{e.count} observaciones simuladas de servicio desconocido.",
           "Validar inventario y desactivar servicios innecesarios.",
           "medium",
           {"anomalous_events": True, **_event_evidence(e)},
       ))

   source = e.source.strip().casefold()
   if source and source not in self.config.authorized_sources:
       findings.append(Finding(
           "MonitorAgent",
           e.device_id,
           "Conexión desde origen no autorizado",
           f"Origen declarado no autorizado: {e.source}.",
           "Validar el origen y actualizar la lista de fuentes autorizadas si corresponde.",
           "high",
           {"anomalous_events": True, **_event_evidence(e)},
       ))
  return findings
