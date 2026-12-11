from iot_security.agents import AuditorAgent, MonitorAgent, AnalystAgent
from iot_security.models import Device, Event
from iot_security.services.cve_service import CVEService
from iot_security.services.risk_service import score_finding, risk_label
from iot_security.services.security_config import SecurityConfig


def device(**overrides):
 d = dict(id="tv-1", name="TV", device_type="smart_tv", vendor="Test", model="T", firmware_version="1", uses_default_password=True, network_segment="users", last_update_days=120, protocols=()); d.update(overrides); return Device(**d)


def test_auditor_preserves_existing_rules_and_raises_firmware_severity():
 findings = AuditorAgent().assess([device()])
 assert len(findings) == 3
 assert {finding.title for finding in findings} == {
  "Credenciales predeterminadas",
  "Firmware desactualizado",
  "Dispositivo fuera del segmento IoT",
 }
 firmware = next(finding for finding in findings if finding.title == "Firmware desactualizado")
 assert firmware.severity == "high"
 assert firmware.evidence["firmware_reference_available"] is False
 assert firmware.evidence["update_older_than_90_days"] is True


def test_auditor_reports_exposed_services_once_with_matching_evidence():
 findings = AuditorAgent().assess([
  device(uses_default_password=False, network_segment="iot", last_update_days=1,
         services=("http", "Telnet", "MQTT"))
 ])
 exposed = [finding for finding in findings if finding.title == "Servicio expuesto"]
 assert len(exposed) == 1
 assert exposed[0].severity == "medium"
 assert exposed[0].evidence["exposed_services"] == ["http", "Telnet"]


def test_firmware_reference_uses_numeric_version_components():
 auditor = AuditorAgent(SecurityConfig({("test", "t"): "2.9.0"}, frozenset()))
 findings = auditor.assess([
  device(uses_default_password=False, network_segment="iot", firmware_version="2.10.0",
         last_update_days=90)
 ])
 assert not [finding for finding in findings if finding.title == "Firmware desactualizado"]


def test_firmware_obsolescence_detects_version_age_and_both_causes():
 auditor = AuditorAgent(SecurityConfig({("test", "t"): "2.10.0"}, frozenset()))

 version_only = auditor.assess([
  device(uses_default_password=False, network_segment="iot", firmware_version="2.9.0",
         last_update_days=90)
 ])
 version_finding = next(finding for finding in version_only if finding.title == "Firmware desactualizado")
 assert version_finding.severity == "high"
 assert version_finding.evidence["version_below_reference"] is True
 assert version_finding.evidence["update_older_than_90_days"] is False

 both = auditor.assess([
  device(uses_default_password=False, network_segment="iot", firmware_version="2.9.0",
         last_update_days=91)
 ])
 firmware_findings = [finding for finding in both if finding.title == "Firmware desactualizado"]
 assert len(firmware_findings) == 1
 assert firmware_findings[0].evidence["version_below_reference"] is True
 assert firmware_findings[0].evidence["update_older_than_90_days"] is True


def test_firmware_age_boundary_and_missing_reference():
 auditor = AuditorAgent(SecurityConfig({}, frozenset()))
 current = dict(uses_default_password=False, network_segment="iot", last_update_days=90)
 assert not [
  finding for finding in auditor.assess([device(**current)])
  if finding.title == "Firmware desactualizado"
 ]

 stale = auditor.assess([device(**{**current, "last_update_days": 91})])
 firmware = next(finding for finding in stale if finding.title == "Firmware desactualizado")
 assert firmware.evidence["firmware_reference_available"] is False
 assert firmware.evidence["reference_firmware_version"] is None
 assert firmware.evidence["version_below_reference"] is False
 assert firmware.evidence["update_older_than_90_days"] is True


def test_monitor_detects_threshold():
 findings = MonitorAgent().assess([Event("tv-1", "login_failed", 5)])
 assert len(findings) == 1
 assert findings[0].severity == "medium"
 assert MonitorAgent().assess([Event("tv-1", "login_failed", 4)]) == []


def test_monitor_preserves_unknown_service_rule_as_medium():
 findings = MonitorAgent().assess([Event("tv-1", "unknown_service", 1)])
 assert len(findings) == 1
 assert findings[0].severity == "medium"


def test_monitor_flags_only_sources_outside_the_authorized_list():
 monitor = MonitorAgent(SecurityConfig({}, frozenset({"192.0.2.1"})))
 allowed = Event("tv-1", "connection", source="192.0.2.1")
 unknown = Event(
  "tv-1", "connection", source="203.0.113.10",
  destination="192.0.2.20", timestamp="2026-01-02T03:04:05Z",
 )

 assert monitor.assess([allowed]) == []
 findings = monitor.assess([unknown])
 assert len(findings) == 1
 assert findings[0].severity == "high"
 assert findings[0].evidence["source"] == "203.0.113.10"
 assert findings[0].evidence["destination"] == "192.0.2.20"


def test_risk_is_explainable_and_bounded():
 score, why = score_finding("high", {"default_password": True}); assert score == 1.0 and "default credential" in why; assert risk_label(score) == "critical"
def test_cve_fallback_is_simulated():
 result = CVEService().lookup("smart_tv"); assert result and result[0].source == "simulated-fallback" and result[0].cve_id.startswith("CVE-SIM-")
def test_analyst_correlates_findings_and_cve():
 d=device(); report=AnalystAgent().analyze(AuditorAgent().assess([d]), [d]); assert report["total_findings"] == 3; assert report["findings"][0]["risk_explanation"]; assert report["findings"][0]["vulnerabilities"]
