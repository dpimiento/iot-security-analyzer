import csv
import json

from iot_security.evaluation import run_evaluation


def test_evaluator_writes_metrics_for_a_minimal_known_scenario(tmp_path):
    scenarios_dir = tmp_path / "scenarios"
    expected_dir = scenarios_dir / "expected"
    expected_dir.mkdir(parents=True)
    scenario = {
        "scenario_name": "minimal",
        "simulation_only": True,
        "devices": [
            {
                "id": "minimal-sensor",
                "name": "Sensor de prueba simulado",
                "device_type": "sensor",
                "vendor": "Unlisted Vendor",
                "model": "MODEL-1",
                "firmware_version": "1.0.0",
                "uses_default_password": False,
                "network_segment": "iot",
                "last_update_days": 1,
                "services": [],
                "protocols": [],
            }
        ],
        "events": [
            {
                "device_id": "minimal-sensor",
                "event_type": "telemetry_sent",
                "count": 1,
                "details": "Evento sintético normal.",
                "source": "192.0.2.1",
                "destination": "192.0.2.20",
                "timestamp": "2026-01-01T10:00:00Z",
            }
        ],
    }
    expected = {
        "scenario": "minimal",
        "devices": [
            {
                "device_id": "minimal-sensor",
                "auditor_findings": [],
                "monitor_findings": [],
                "vulnerability_level": "ninguna",
                "anomaly_level": "ninguna",
                "risk": "Bajo",
            }
        ],
    }
    (scenarios_dir / "minimal.json").write_text(
        json.dumps(scenario),
        encoding="utf-8",
    )
    (expected_dir / "minimal.json").write_text(
        json.dumps(expected),
        encoding="utf-8",
    )

    output_dir = run_evaluation(
        scenarios_dir=scenarios_dir,
        output_root=tmp_path / "results",
        repeats=1,
        findings_path=tmp_path / "hallazgos.md",
    )

    metrics = json.loads((output_dir / "metrics.json").read_text(encoding="utf-8"))
    overall = metrics["overall"]
    assert overall["confusion"]["Auditor"] == {
        "tp": 0,
        "fp": 0,
        "tn": 4,
        "fn": 0,
        "accuracy": 1.0,
        "precision": 0.0,
        "recall": 0.0,
        "f1": 0.0,
    }
    assert overall["confusion"]["Monitor"]["tn"] == 3
    assert overall["confusion"]["Global"]["tn"] == 7
    assert overall["risk"] == {"correct": 1, "total": 1, "accuracy": 1.0}
    assert metrics["correlation"] == {
        "devices": 1,
        "analyst_changes_vs_auditor": 0,
        "analyst_changes_vs_monitor": 0,
    }

    required_files = {
        "metrics.json",
        "per_scenario.csv",
        "confusion.csv",
        "timings.csv",
        "ablation.csv",
        "sensitivity.csv",
        "run_info.json",
    }
    assert required_files <= {path.name for path in output_dir.iterdir()}
    with (output_dir / "timings.csv").open(encoding="utf-8") as file:
        assert {row["mode"] for row in csv.DictReader(file)} == {
            "analysis_without_cve",
            "simulated_cve",
            "cached_cve",
        }
