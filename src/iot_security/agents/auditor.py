from iot_security.models import Device, Finding
from iot_security.services.security_config import (
 SecurityConfig,
 is_version_older,
 load_security_config,
)


class AuditorAgent:
 """Checks declared configurations; performs no network probing."""

 EXPOSED_SERVICES = frozenset({"http", "telnet"})
 FIRMWARE_UPDATE_MAX_AGE_DAYS = 90

 def __init__(self, config: SecurityConfig | None = None):
  self.config = config if config is not None else load_security_config()

 def assess(self, devices: list[Device]) -> list[Finding]:
  findings = []
  for d in devices:
   if d.uses_default_password:
       findings.append(Finding(
           "AuditorAgent",
           d.id,
           "Credenciales predeterminadas",
           "El escenario indica uso de credenciales iniciales.",
           "Configurar credenciales únicas y robustas.",
           "high",
           {"default_password": True},
       ))

   product = (d.vendor.strip().casefold(), d.model.strip().casefold())
   reference_version = self.config.firmware_reference_versions.get(product)
   outdated_by_version = (
       reference_version is not None
       and is_version_older(d.firmware_version, reference_version)
   )
   outdated_by_age = d.last_update_days > self.FIRMWARE_UPDATE_MAX_AGE_DAYS
   if outdated_by_version or outdated_by_age:
       evidence = {
           "stale_firmware": True,
           "firmware_version": d.firmware_version,
           "reference_firmware_version": reference_version,
           "firmware_reference_available": reference_version is not None,
           "version_below_reference": outdated_by_version,
           "update_older_than_90_days": outdated_by_age,
           "days_since_update": d.last_update_days,
       }
       findings.append(Finding(
           "AuditorAgent",
           d.id,
           "Firmware desactualizado",
           "La versión declarada está por debajo de la referencia o la última actualización supera 90 días.",
           "Consultar al fabricante y aplicar una actualización aprobada.",
           "high",
           evidence,
       ))

   if d.network_segment.lower() != "iot":
       findings.append(Finding(
           "AuditorAgent",
           d.id,
           "Dispositivo fuera del segmento IoT",
           f"Segmento declarado: {d.network_segment}.",
           "Aislar dispositivos IoT en un segmento dedicado.",
           "medium",
           {"network_segment": d.network_segment},
       ))

   exposed_services = [
       service for service in d.services
       if service.casefold() in self.EXPOSED_SERVICES
   ]
   if exposed_services:
       findings.append(Finding(
           "AuditorAgent",
           d.id,
           "Servicio expuesto",
           f"Servicios declarados: {', '.join(exposed_services)}.",
           "Desactivar servicios innecesarios o limitar su exposición.",
           "medium",
           {"exposed_services": exposed_services},
       ))
  return findings
