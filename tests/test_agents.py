import pytest

from iot_security.agents import AnalystAgent, AuditorAgent, MonitorAgent
from iot_security.models import Device, Event, Finding, Vulnerability
from iot_security.services.cve_service import CVEService
from iot_security.services.risk_service import calculate_risk
from iot_security.services.security_config import SecurityConfig


def device(**overrides):
    values = {
        "id": "tv-1",
        "name": "TV",
        "device_type": "smart_tv",
        "vendor": "Test",
        "model": "T",
        "firmware_version": "1",
        "uses_default_password": True,
        "network_segment": "users",
        "last_update_days": 120,
        "protocols": (),
    }
    values.update(overrides)
    return Device(**values)


class DuplicateCVEReferences:
    def __init__(self):
        self.calls = []
        self.reference = Vulnerability(
            "CVE-SIM-CRITICAL",
            "Referencia crítica simulada.",
            "critical",
            9.8,
            "simulated-fallback",
        )

    def lookup(self, keyword, vendor="", model=""):
        self.calls.append(keyword)
        reference = vars(self.reference)
        return {
            "status": "simulated",
            "source": "simulated_fixture",
            "queried_at": "2026-01-02T03:04:05+00:00",
            "query": " ".join(value for value in (keyword, vendor, model) if value),
            "records": [reference, reference],
        }


@pytest.mark.parametrize(
    ("vulnerability", "anomaly", "expected"),
    [
        ("ninguna", "ninguna", "Bajo"),
        ("ninguna", "media", "Medio"),
        ("ninguna", "alta", "Medio"),
        ("baja", "ninguna", "Bajo"),
        ("baja", "media", "Medio"),
        ("baja", "alta", "Medio"),
        ("media", "ninguna", "Medio"),
        ("media", "media", "Medio"),
        ("media", "alta", "Alto"),
        ("alta", "ninguna", "Medio"),
        ("alta", "media", "Alto"),
        ("alta", "alta", "Alto"),
    ],
)
def test_risk_matrix_all_cells(vulnerability, anomaly, expected):
    assert calculate_risk(vulnerability, anomaly) == expected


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
        device(
            uses_default_password=False,
            network_segment="iot",
            last_update_days=1,
            services=("http", "Telnet", "MQTT"),
        )
    ])
    exposed = [finding for finding in findings if finding.title == "Servicio expuesto"]
    assert len(exposed) == 1
    assert exposed[0].severity == "medium"
    assert exposed[0].evidence["exposed_services"] == ["http", "Telnet"]


def test_firmware_reference_uses_numeric_version_components():
    auditor = AuditorAgent(SecurityConfig({("test", "t"): "2.9.0"}, frozenset()))
    findings = auditor.assess([
        device(
            uses_default_password=False,
            network_segment="iot",
            firmware_version="2.10.0",
            last_update_days=90,
        )
    ])
    assert not [finding for finding in findings if finding.title == "Firmware desactualizado"]


def test_firmware_obsolescence_detects_version_age_and_both_causes():
    auditor = AuditorAgent(SecurityConfig({("test", "t"): "2.10.0"}, frozenset()))

    version_only = auditor.assess([
        device(
            uses_default_password=False,
            network_segment="iot",
            firmware_version="2.9.0",
            last_update_days=90,
        )
    ])
    version_finding = next(
        finding for finding in version_only if finding.title == "Firmware desactualizado"
    )
    assert version_finding.severity == "high"
    assert version_finding.evidence["version_below_reference"] is True
    assert version_finding.evidence["update_older_than_90_days"] is False

    both = auditor.assess([
        device(
            uses_default_password=False,
            network_segment="iot",
            firmware_version="2.9.0",
            last_update_days=91,
        )
    ])
    firmware_findings = [
        finding for finding in both if finding.title == "Firmware desactualizado"
    ]
    assert len(firmware_findings) == 1
    assert firmware_findings[0].evidence["version_below_reference"] is True
    assert firmware_findings[0].evidence["update_older_than_90_days"] is True


def test_firmware_age_boundary_and_missing_reference():
    auditor = AuditorAgent(SecurityConfig({}, frozenset()))
    current = {
        "uses_default_password": False,
        "network_segment": "iot",
        "last_update_days": 90,
    }
    assert not [
        finding for finding in auditor.assess([device(**current)])
        if finding.title == "Firmware desactualizado"
    ]

    stale = auditor.assess([
        device(**{**current, "last_update_days": 91})
    ])
    firmware = next(finding for finding in stale if finding.title == "Firmware desactualizado")
    assert firmware.evidence["firmware_reference_available"] is False
    assert firmware.evidence["reference_firmware_version"] is None
    assert firmware.evidence["version_below_reference"] is False
    assert firmware.evidence["update_older_than_90_days"] is True


@pytest.mark.parametrize(
    ("count", "expected_findings"),
    [(4, 0), (5, 1), (6, 1)],
)
def test_monitor_login_failed_threshold_boundary(count, expected_findings):
    findings = MonitorAgent().assess([Event("tv-1", "login_failed", count)])

    assert len(findings) == expected_findings
    if findings:
        assert findings[0].severity == "medium"


def test_monitor_preserves_unknown_service_rule_as_medium():
    findings = MonitorAgent().assess([Event("tv-1", "unknown_service", 1)])
    assert len(findings) == 1
    assert findings[0].severity == "medium"


def test_monitor_flags_only_sources_outside_the_authorized_list():
    monitor = MonitorAgent(SecurityConfig({}, frozenset({"192.0.2.1"})))
    allowed = Event("tv-1", "connection", source="192.0.2.1")
    unknown = Event(
        "tv-1",
        "connection",
        source="203.0.113.10",
        destination="192.0.2.20",
        timestamp="2026-01-02T03:04:05Z",
    )

    assert monitor.assess([allowed]) == []
    findings = monitor.assess([unknown])
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].evidence["source"] == "203.0.113.10"
    assert findings[0].evidence["destination"] == "192.0.2.20"


@pytest.mark.parametrize(
    ("audit", "anomalies", "expected_correlated"),
    [
        (False, False, False),
        (True, False, False),
        (False, True, False),
        (True, True, True),
    ],
)
def test_analyst_correlates_only_when_both_finding_types_exist(
    audit, anomalies, expected_correlated
):
    current_device = device(
        uses_default_password=False,
        last_update_days=1,
        network_segment="iot",
    )
    findings = []
    if audit:
        findings.append(Finding(
            "AuditorAgent",
            current_device.id,
            "Servicio expuesto",
            "HTTP declarado.",
            "Desactivar HTTP.",
            "medium",
            {"exposed_services": ["HTTP"]},
        ))
    if anomalies:
        findings.append(Finding(
            "MonitorAgent",
            current_device.id,
            "Evento anómalo",
            "Conexión observada.",
            "Revisar el origen.",
            "high",
            {"event_type": "connection", "source": "203.0.113.1"},
        ))

    result = AnalystAgent(CVEService()).analyze(
        findings, [current_device]
    )["devices"][0]

    assert result["correlated"] is expected_correlated
    assert len(result["audit_findings"]) == int(audit)
    assert len(result["anomalies"]) == int(anomalies)
    if audit:
        assert result["audit_findings"][0]["agent"] == "AuditorAgent"
        assert result["audit_findings"][0]["recommendation"] == "Desactivar HTTP."
        assert result["audit_findings"][0]["evidence"] == {"exposed_services": ["HTTP"]}
    if anomalies:
        assert result["anomalies"][0]["agent"] == "MonitorAgent"
        assert result["anomalies"][0]["recommendation"] == "Revisar el origen."
        assert result["anomalies"][0]["evidence"]["source"] == "203.0.113.1"


@pytest.mark.parametrize(
    ("firmware_version", "last_update_days", "included_causes", "excluded_causes"),
    [
        ("1.0.0", 60, ("versión inferior", "1.0.0 < 1.1.0"), ("antigüedad",)),
        ("1.1.0", 91, ("antigüedad", "91 días > 90"), ("versión inferior",)),
        ("1.0.0", 91, ("versión inferior", "antigüedad"), ()),
    ],
)
def test_risk_explanation_names_actual_firmware_causes(
    firmware_version, last_update_days, included_causes, excluded_causes
):
    current_device = Device(
        id="firmware-tv",
        name="Firmware TV",
        device_type="smart_tv",
        vendor="Example Devices",
        model="TV-SIM-1",
        firmware_version=firmware_version,
        uses_default_password=False,
        network_segment="iot",
        last_update_days=last_update_days,
    )
    audit_findings = AuditorAgent().assess([current_device])
    result = AnalystAgent(CVEService()).analyze(
        audit_findings, [current_device]
    )["devices"][0]

    for cause in included_causes:
        assert cause in result["risk_explanation"]
    for cause in excluded_causes:
        assert cause not in result["risk_explanation"]


def test_analyst_keeps_unique_cves_as_device_references_without_scoring_them():
    cve_service = DuplicateCVEReferences()
    current_device = device(
        uses_default_password=False,
        last_update_days=1,
        network_segment="iot",
    )
    second_device = device(
        id="tv-2",
        uses_default_password=False,
        last_update_days=1,
        network_segment="iot",
    )

    report = AnalystAgent(cve_service).analyze([], [current_device, second_device])

    for result in report["devices"]:
        assert result["cve_references"] == [cve_service.reference.__dict__]
        assert result["cve_status"]["status"] == "simulated"
        assert result["cve_status"]["query"] == "smart_tv Test T"
        assert result["vulnerability_level"] == "ninguna"
        assert result["risk"] == "Bajo"
        assert all("cve_references" not in finding for finding in result["anomalies"])
    assert cve_service.calls == ["smart_tv", "smart_tv"]
    assert report["overall_risk"] == "Bajo"


def test_analyst_preserves_inventory_findings_and_reports_orphan_events_with_alerts():
    current_device = device(
        uses_default_password=False,
        last_update_days=1,
        network_segment="iot",
    )
    orphan_events = [
        Event(
            "not-in-inventory",
            "connection",
            source="203.0.113.10",
            destination="192.0.2.20",
            timestamp="2026-01-02T03:04:05Z",
        ),
        Event("also-unknown", "telemetry_sent", details="Evento sintético sin alerta."),
    ]
    findings = MonitorAgent().assess(orphan_events)

    report = AnalystAgent(CVEService()).analyze(
        findings, [current_device], orphan_events
    )

    assert report["overall_risk"] == "Bajo"
    assert report["total_devices"] == 1
    assert len(report["unmatched_events"]) == 2
    assert report["unmatched_events"][0]["device_id"] == "not-in-inventory"
    assert len(report["unmatched_events"][0]["alerts"]) == 1
    assert report["unmatched_events"][0]["alerts"][0]["agent"] == "MonitorAgent"
    assert report["unmatched_events"][0]["alerts"][0]["severity"] == "high"
    assert report["unmatched_events"][1]["alerts"] == []


def test_identical_unmatched_events_do_not_repeat_alerts():
    current_device = device(
        uses_default_password=False,
        last_update_days=1,
        network_segment="iot",
    )
    event = Event(
        "not-in-inventory",
        "connection",
        source="203.0.113.10",
        destination="192.0.2.20",
        timestamp="2026-01-02T03:04:05Z",
    )
    duplicate_events = [event, event]
    findings = MonitorAgent().assess(duplicate_events)

    report = AnalystAgent(CVEService()).analyze(
        findings, [current_device], duplicate_events
    )

    unmatched_events = report["unmatched_events"]
    assert len(unmatched_events) == 2
    assert [len(event["alerts"]) for event in unmatched_events] == [1, 1]


def test_analyst_accepts_empty_inventory_and_does_not_assign_orphan_risk():
    orphan_event = Event("missing-device", "telemetry_sent", details="Datos simulados.")
    report = AnalystAgent(CVEService()).analyze([], [], [orphan_event])

    assert report["devices"] == []
    assert report["overall_risk"] is None
    assert report["total_devices"] == 0
    assert report["unmatched_events"][0]["device_id"] == "missing-device"
    assert report["unmatched_events"][0]["alerts"] == []


def test_analyst_rejects_duplicate_inventory_ids():
    duplicate_devices = [device(), device(name="Second copy")]
    with pytest.raises(ValueError, match="Duplicate device_id"):
        AnalystAgent().analyze([], duplicate_devices)


def test_analyst_uses_maximum_severity_per_dimension_and_global_risk():
    first = device(
        uses_default_password=False,
        last_update_days=1,
        network_segment="iot",
    )
    second = device(
        id="tv-2",
        uses_default_password=False,
        last_update_days=1,
        network_segment="iot",
    )
    findings = [
        Finding("AuditorAgent", first.id, "Low audit", "Evidence.", "Fix.", "low"),
        Finding("AuditorAgent", first.id, "High audit", "Evidence.", "Fix.", "high"),
        Finding("MonitorAgent", first.id, "Medium anomaly", "Evidence.", "Fix.", "medium"),
        Finding("MonitorAgent", first.id, "High anomaly", "Evidence.", "Fix.", "high"),
        Finding("AuditorAgent", second.id, "Medium audit", "Evidence.", "Fix.", "medium"),
    ]

    report = AnalystAgent(CVEService()).analyze(findings, [first, second])

    assert report["devices"][0]["vulnerability_level"] == "alta"
    assert report["devices"][0]["anomaly_level"] == "alta"
    assert report["devices"][0]["risk"] == "Alto"
    assert report["devices"][1]["risk"] == "Medio"
    assert report["overall_risk"] == "Alto"


def test_analyst_correlation_uses_device_id_without_a_time_window():
    current_device = device(
        uses_default_password=False,
        last_update_days=1,
        network_segment="iot",
        services=("HTTP",),
    )
    old_event = Event(
        current_device.id,
        "connection",
        source="203.0.113.10",
        timestamp="2000-01-01T00:00:00Z",
    )
    findings = AuditorAgent().assess([current_device]) + MonitorAgent().assess([old_event])

    result = AnalystAgent(CVEService()).analyze(
        findings, [current_device], [old_event]
    )["devices"][0]

    assert result["correlated"] is True
    assert result["audit_findings"]
    assert result["anomalies"]


def test_cve_fallback_is_simulated():
    result = CVEService().lookup("smart_tv")
    assert result
    assert result["status"] == "simulated"
    assert result["source"] == "simulated_fixture"
    assert result["records"][0]["source"] == "simulated-fallback"
    assert result["records"][0]["cve_id"].startswith("CVE-SIM-")


def test_analyst_keeps_findings_and_cves_at_device_level():
    current_device = device()
    report = AnalystAgent().analyze(
        AuditorAgent().assess([current_device]), [current_device]
    )

    result = report["devices"][0]
    assert report["total_findings"] == 3
    assert result["risk_explanation"]
    assert result["cve_references"]
    assert len({ref["cve_id"] for ref in result["cve_references"]}) == len(
        result["cve_references"]
    )
    assert all("cve_references" not in finding for finding in result["audit_findings"])
    assert all("cve_references" not in finding for finding in result["anomalies"])
    assert not result["correlated"]
