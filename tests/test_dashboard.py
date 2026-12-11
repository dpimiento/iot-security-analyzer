from pathlib import Path

from streamlit.testing.v1 import AppTest

from dashboard.evaluation_results import load_latest_evaluation_results
from iot_security.main import run_assessment


ROOT = Path(__file__).parents[1]


def test_dashboard_renders_the_simulated_assessment():
    scenario = ROOT / "data" / "scenarios" / "normal.json"
    expected_report = run_assessment(scenario)
    app = AppTest.from_file(str(ROOT / "dashboard" / "app.py")).run(timeout=10)

    assert not app.exception
    assert "IoT Security Multiagent" in app.title[0].value
    assert app.selectbox[0].value == "normal"
    assert [tab.label for tab in app.tabs] == [
        "Detalle por dispositivo",
        "Inventario",
        "Anomalías",
        "Resultados de evaluación",
    ]
    assert [metric.label for metric in app.metric] == [
        "Riesgo global",
        "Dispositivos",
        "Hallazgos y anomalías",
    ]
    assert app.metric[0].value == expected_report["overall_risk"]
    assert int(app.metric[1].value) == expected_report["total_devices"]
    assert int(app.metric[2].value) == expected_report["total_findings"]
    assert len(app.expander) == expected_report["total_devices"]
    assert "Puntuación máxima" not in [metric.label for metric in app.metric]
    captions = " ".join(caption.value for caption in app.caption)
    assert "CVE-SIM-*" in captions
    assert "ilustrativas por tipo de dispositivo" in captions
    assert "vulnerabilidades detectadas" in captions
    page_text = " ".join(item.value for item in app.markdown)
    assert "Hallazgos de auditoría" in page_text


def test_dashboard_reads_latest_evaluation_files_without_running_agents(tmp_path):
    results_dir = tmp_path / "results"
    older = results_dir / "20260101_000000"
    newer = results_dir / "20260102_000000"
    older.mkdir(parents=True)
    newer.mkdir()
    (older / "metrics.json").write_text(
        '{"overall": {"risk": {"accuracy": 0.5}}}',
        encoding="utf-8",
    )
    (newer / "metrics.json").write_text(
        '{"overall": {"risk": {"accuracy": 1.0}}}',
        encoding="utf-8",
    )
    (newer / "run_info.json").write_text(
        '{"git_commit": "simulated-commit"}',
        encoding="utf-8",
    )

    latest = load_latest_evaluation_results(results_dir)

    assert latest is not None
    assert latest["directory"] == newer
    assert latest["metrics"]["overall"]["risk"]["accuracy"] == 1.0
    assert latest["run_info"]["git_commit"] == "simulated-commit"
