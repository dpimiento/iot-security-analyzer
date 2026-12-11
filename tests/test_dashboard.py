from pathlib import Path

from streamlit.testing.v1 import AppTest

from iot_security.main import run_assessment


ROOT = Path(__file__).parents[1]


def test_dashboard_renders_the_simulated_assessment():
    scenario = ROOT / "data" / "simulated_scenario.json"
    expected_report = run_assessment(scenario)
    app = AppTest.from_file(str(ROOT / "dashboard" / "app.py")).run()

    assert not app.exception
    assert "IoT Security Multiagent" in app.title[0].value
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
    assert "CVE-SIM" in captions
    assert "ilustrativas por tipo de dispositivo" in captions
    assert "vulnerabilidades detectadas" in captions
    page_text = " ".join(item.value for item in app.markdown)
    assert "Estado de consulta CVE" in page_text
    assert "simulated" in page_text
