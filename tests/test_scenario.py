import json
from pathlib import Path

import pytest

from iot_security.simulation.network import load_scenario
from iot_security.main import main, run_assessment


SCENARIO_PATH = Path(__file__).parents[1] / "data" / "simulated_scenario.json"
EVALUATION_SCENARIOS = Path(__file__).parents[1] / "data" / "scenarios"


def test_fixture_has_four_simulated_device_types():
    devices, events = load_scenario(SCENARIO_PATH)
    assert {device.device_type for device in devices} == {
        "smart_tv",
        "smartwatch",
        "ip_camera",
        "sensor",
    }
    assert events
    assert run_assessment(SCENARIO_PATH)["total_findings"] > 0


def test_scenario_rejects_duplicate_device_ids(tmp_path):
    duplicate_device = {
        "id": "duplicate",
        "name": "Simulated device",
        "device_type": "sensor",
        "vendor": "Example",
        "model": "MODEL-1",
        "firmware_version": "1.0.0",
        "uses_default_password": False,
        "network_segment": "iot",
        "last_update_days": 1,
    }
    scenario_path = tmp_path / "duplicate_devices.json"
    scenario_path.write_text(
        json.dumps({"devices": [duplicate_device, duplicate_device], "events": []}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="(?i)duplicate device_id"):
        load_scenario(scenario_path)


def test_empty_inventory_returns_a_valid_empty_risk_report(tmp_path):
    scenario_path = tmp_path / "empty_inventory.json"
    scenario_path.write_text(
        json.dumps({"devices": [], "events": []}),
        encoding="utf-8",
    )

    report = run_assessment(scenario_path)

    assert report["devices"] == []
    assert report["overall_risk"] is None
    assert report["unmatched_events"] == []


def test_evaluation_scenarios_have_isolated_inputs_expected_labels_and_variants():
    scenario_names = {
        "normal",
        "outdated_firmware",
        "exposed_service",
        "network_anomaly",
        "correlation",
    }

    for scenario_name in scenario_names:
        scenario_path = EVALUATION_SCENARIOS / f"{scenario_name}.json"
        expected_path = EVALUATION_SCENARIOS / "expected" / f"{scenario_name}.json"
        payload = json.loads(scenario_path.read_text(encoding="utf-8"))
        expected = json.loads(expected_path.read_text(encoding="utf-8"))

        assert payload["simulation_only"] is True
        assert all("services" in device for device in payload["devices"])
        assert all("source" in event for event in payload["events"])
        assert {device["id"] for device in payload["devices"]} == {
            device["device_id"] for device in expected["devices"]
        }
        assert all({
            "auditor_findings",
            "monitor_findings",
            "vulnerability_level",
            "anomaly_level",
            "risk",
        } <= device.keys() for device in expected["devices"])

        variants = sorted(
            (EVALUATION_SCENARIOS / "variants").glob(
                f"{scenario_name}_variant_*.json"
            )
        )
        assert len(variants) >= 2
        for variant_path in variants:
            variant_payload = json.loads(variant_path.read_text(encoding="utf-8"))
            variant_expected_path = (
                EVALUATION_SCENARIOS
                / "expected"
                / f"{variant_path.stem}.json"
            )
            variant_expected = json.loads(
                variant_expected_path.read_text(encoding="utf-8")
            )
            assert variant_payload["simulation_only"] is True
            assert all("services" in device for device in variant_payload["devices"])
            assert all("source" in event for event in variant_payload["events"])
            assert {device["id"] for device in variant_payload["devices"]} == {
                device["device_id"] for device in variant_expected["devices"]
            }


def test_console_report_contains_no_numeric_risk_score(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["iot-security", "--scenario", str(SCENARIO_PATH)])

    main()

    report = json.loads(capsys.readouterr().out)
    assert report["overall_risk"] in {"Bajo", "Medio", "Alto"}
    assert "risk_score" not in report
    for result in report["devices"]:
        assert "risk_score" not in result
        assert all("risk_score" not in finding for finding in result["audit_findings"])
        assert all("risk_score" not in anomaly for anomaly in result["anomalies"])
