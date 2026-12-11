from iot_security.models import Event, Finding
class MonitorAgent:
 """Flags known patterns in supplied simulated event logs."""
 FAILED_LOGIN_THRESHOLD = 5
 def assess(self, events: list[Event]) -> list[Finding]:
  findings = []
  for e in events:
   if e.event_type == "login_failed" and e.count >= self.FAILED_LOGIN_THRESHOLD: findings.append(Finding("MonitorAgent", e.device_id, "Ráfaga de autenticaciones fallidas", f"{e.count} fallos de inicio de sesión en el escenario.", "Revisar el registro de prueba y habilitar límites de intentos.", "high", {"anomalous_events": True, "event_type": e.event_type, "count": e.count}))
   elif e.event_type == "unknown_service" and e.count > 0: findings.append(Finding("MonitorAgent", e.device_id, "Servicio desconocido", f"{e.count} observaciones simuladas de servicio desconocido.", "Validar inventario y desactivar servicios innecesarios.", "medium", {"anomalous_events": True, "event_type": e.event_type, "count": e.count}))
  return findings
