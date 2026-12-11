from iot_security.agents import AuditorAgent, MonitorAgent, AnalystAgent
from iot_security.models import Device, Event
from iot_security.services.cve_service import CVEService
from iot_security.services.risk_service import score_finding, risk_label
def device(**overrides):
 d = dict(id="tv-1", name="TV", device_type="smart_tv", vendor="Test", model="T", firmware_version="1", uses_default_password=True, network_segment="users", last_update_days=120, protocols=()); d.update(overrides); return Device(**d)
def test_auditor_flags_simulated_configuration(): assert len(AuditorAgent().assess([device()])) == 3
def test_monitor_detects_threshold():
 assert len(MonitorAgent().assess([Event("tv-1", "login_failed", 5)])) == 1
 assert MonitorAgent().assess([Event("tv-1", "login_failed", 4)]) == []
def test_risk_is_explainable_and_bounded():
 score, why = score_finding("high", {"default_password": True}); assert score == 1.0 and "default credential" in why; assert risk_label(score) == "critical"
def test_cve_fallback_is_simulated():
 result = CVEService().lookup("smart_tv"); assert result and result[0].source == "simulated-fallback" and result[0].cve_id.startswith("CVE-SIM-")
def test_analyst_correlates_findings_and_cve():
 d=device(); report=AnalystAgent().analyze(AuditorAgent().assess([d]), [d]); assert report["total_findings"] == 3; assert report["findings"][0]["risk_explanation"]; assert report["findings"][0]["vulnerabilities"]
