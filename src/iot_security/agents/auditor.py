from iot_security.models import Device, Finding
class AuditorAgent:
 """Checks declared configurations; performs no network probing."""
 def assess(self, devices: list[Device]) -> list[Finding]:
  findings = []
  for d in devices:
   if d.uses_default_password: findings.append(Finding("AuditorAgent", d.id, "Credenciales predeterminadas", "El escenario indica uso de credenciales iniciales.", "Configurar credenciales únicas y robustas.", "high", {"default_password": True}))
   if d.last_update_days > 90: findings.append(Finding("AuditorAgent", d.id, "Firmware desactualizado", f"Última actualización simulada hace {d.last_update_days} días.", "Consultar al fabricante y aplicar una actualización aprobada.", "medium", {"stale_firmware": True, "days_since_update": d.last_update_days}))
   if d.network_segment.lower() != "iot": findings.append(Finding("AuditorAgent", d.id, "Dispositivo fuera del segmento IoT", f"Segmento declarado: {d.network_segment}.", "Aislar dispositivos IoT en un segmento dedicado.", "medium", {"network_segment": d.network_segment}))
  return findings
