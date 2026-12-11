import json
from pathlib import Path

import streamlit as st

from dashboard.evaluation_results import load_latest_evaluation_results
from iot_security.main import run_assessment


ROOT = Path(__file__).parents[1]
SCENARIOS_DIR = ROOT / "data" / "scenarios"

st.set_page_config(page_title="IoT Security Multiagent", page_icon="🛡️", layout="wide")
st.title("🛡️ IoT Security Multiagent")
st.caption(
    "Evaluación determinista de datos completamente simulados. "
    "No se conecta ni escanea dispositivos."
)

scenario_paths = sorted(SCENARIOS_DIR.glob("*.json"))
scenario_paths.extend(sorted((SCENARIOS_DIR / "variants").glob("*.json")))
scenario_options = {path.stem: path for path in scenario_paths}
if not scenario_options:
    st.error(f"No hay escenarios JSON en {SCENARIOS_DIR}.")
    st.stop()

scenario_names = list(scenario_options)
default_scenario = "normal" if "normal" in scenario_options else scenario_names[0]
selected_scenario = st.sidebar.selectbox(
    "Escenario simulado",
    scenario_names,
    index=scenario_names.index(default_scenario),
)
external = st.sidebar.checkbox(
    "Consultar NVD públicamente",
    value=False,
    help="Opcional: requiere Internet. Si falla, se intenta usar la caché local.",
)

try:
    report = run_assessment(scenario_options[selected_scenario], external)
except (OSError, ValueError, KeyError) as exc:
    st.error(f"No se pudo cargar el escenario: {exc}")
    st.stop()

overall_risk = report["overall_risk"] or "Sin datos"
first, second, third = st.columns(3)
first.metric("Riesgo global", overall_risk)
second.metric("Dispositivos", report["total_devices"])
third.metric("Hallazgos y anomalías", report["total_findings"])

assessment_tab, inventory_tab, anomaly_tab, evaluation_tab = st.tabs(
    [
        "Detalle por dispositivo",
        "Inventario",
        "Anomalías",
        "Resultados de evaluación",
    ]
)

with assessment_tab:
    if not report["devices"]:
        st.info("El inventario está vacío; no se puede calcular el riesgo global.")

    for result in report["devices"]:
        device = result["device"]
        with st.expander(f'{device["name"]} · {result["risk"]}', expanded=False):
            st.write(
                f'**Tipo:** {device["device_type"]} · '
                f'**IP simulada:** {device["ip_address"] or "No declarada"} · '
                f'**Segmento:** {device["network_segment"]}'
            )
            correlation = (
                "Correlacionado" if result["correlated"] else "No correlacionado"
            )
            st.write(
                f'**Correlación:** {correlation} · '
                f'**Vulnerabilidad:** {result["vulnerability_level"]} · '
                f'**Anomalía:** {result["anomaly_level"]}'
            )
            st.caption(result["risk_explanation"])

            for heading, key in (
                ("Hallazgos de auditoría", "audit_findings"),
                ("Anomalías", "anomalies"),
            ):
                st.markdown(f"**{heading}**")
                if not result[key]:
                    st.write("Ninguno")
                for finding in result[key]:
                    st.markdown(
                        f'**{finding["agent"]} · {finding["severity"].upper()} · '
                        f'{finding["title"]}**'
                    )
                    st.write(finding["description"])
                    st.write("Recomendación:", finding["recommendation"])
                    st.json(finding["evidence"])

            st.markdown("**Referencias CVE (no confirmadas)**")
            cve_status = result["cve_status"]
            st.write(
                f'**Estado de consulta CVE:** {cve_status["status"]} · '
                f'**Fuente:** {cve_status["source"]}'
            )
            st.caption(
                f'Consulta: {cve_status["query"] or "No ejecutada"} · '
                f'Fecha: {cve_status["queried_at"]}'
            )
            if not result["cve_references"]:
                st.write("Sin referencias.")
            else:
                st.caption(
                    "Las referencias CVE no están verificadas contra el producto y la "
                    "versión; no se presentan como vulnerabilidades detectadas."
                )
                if any(
                    vulnerability["cve_id"].startswith("CVE-SIM-")
                    for vulnerability in result["cve_references"]
                ):
                    st.caption(
                        "Las CVE-SIM-* son simuladas e ilustrativas por tipo de "
                        "dispositivo; no representan vulnerabilidades detectadas para "
                        "este producto o firmware."
                    )
            for vulnerability in result["cve_references"]:
                st.write(
                    f'{vulnerability["cve_id"]} ({vulnerability["source"]}, '
                    f'{vulnerability["severity"]}, {vulnerability["score"]}): '
                    f'{vulnerability["description"]}'
                )

with inventory_tab:
    st.subheader("Inventario simulado")
    inventory_rows = [
        {
            "ID": result["device_id"],
            "Nombre": result["device"]["name"],
            "Tipo": result["device"]["device_type"],
            "IP simulada": result["device"]["ip_address"] or "No declarada",
            "Segmento": result["device"]["network_segment"],
            "Fabricante": result["device"]["vendor"],
            "Modelo": result["device"]["model"],
            "Firmware": result["device"]["firmware_version"],
            "Servicios": ", ".join(result["device"]["services"]) or "Ninguno",
            "Estado CVE": result["cve_status"]["status"],
            "Fuente CVE": result["cve_status"]["source"],
        }
        for result in report["devices"]
    ]
    if inventory_rows:
        st.dataframe(inventory_rows, hide_index=True, width="stretch")
    else:
        st.info("El escenario no contiene dispositivos.")
    st.caption(
        "Las referencias CVE-SIM-* son ilustrativas por tipo de dispositivo, "
        "no vulnerabilidades detectadas."
    )

with anomaly_tab:
    st.subheader("Anomalías de dispositivos inventariados")
    anomaly_rows = [
        {
            "Dispositivo": result["device_id"],
            "Agente": anomaly["agent"],
            "Severidad": anomaly["severity"],
            "Hallazgo": anomaly["title"],
            "Recomendación": anomaly["recommendation"],
            "Evidencia": json.dumps(anomaly["evidence"], ensure_ascii=False),
        }
        for result in report["devices"]
        for anomaly in result["anomalies"]
    ]
    if anomaly_rows:
        st.dataframe(anomaly_rows, hide_index=True, width="stretch")
    else:
        st.info("No se detectaron anomalías en los dispositivos inventariados.")

    st.subheader("Eventos fuera del inventario")
    if not report["unmatched_events"]:
        st.info("No hay eventos de dispositivos desconocidos.")
    for event in report["unmatched_events"]:
        st.markdown(
            f'**{event["device_id"]} · {event["event_type"]} · '
            f'{event["timestamp"] or "Sin timestamp"}**'
        )
        st.write(
            f'**Origen:** {event["source"] or "No declarado"} · '
            f'**Destino:** {event["destination"] or "No declarado"} · '
            f'**Cantidad:** {event["count"]}'
        )
        if event["details"]:
            st.write(event["details"])
        if event["alerts"]:
            for alert in event["alerts"]:
                st.write(
                    f'{alert["agent"]} · {alert["severity"].upper()} · '
                    f'{alert["title"]}: {alert["recommendation"]}'
                )
                st.json(alert["evidence"])
        else:
            st.caption("El evento no activó alertas.")

with evaluation_tab:
    st.subheader("Resultados de evaluación guardados")
    try:
        evaluation = load_latest_evaluation_results(ROOT / "results")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        st.error(f"No se pudieron leer los resultados de evaluación: {exc}")
    else:
        if evaluation is None:
            st.info(
                "No hay resultados guardados. Ejecuta "
                "`python -m iot_security.evaluation --variants --repeats 30`."
            )
        else:
            metrics = evaluation["metrics"]
            run_info = evaluation["run_info"]
            st.caption(f'Carpeta: {evaluation["directory"]}')
            if run_info:
                st.write(
                    f'**Generado:** {run_info.get("generated_at", "No indicado")} · '
                    f'**Commit:** {run_info.get("git_commit", "No indicado")} · '
                    f'**Repeticiones:** {run_info.get("repeats", "No indicado")}'
                )
            st.json(metrics.get("overall", {}))
            st.markdown("**Métricas por escenario**")
            scenario_rows = []
            for scenario_result in metrics.get("scenarios", []):
                confusion = scenario_result.get("confusion", {})
                scenario_rows.append({
                    "Escenario": scenario_result["scenario"],
                    "Exactitud de riesgo": scenario_result.get("risk", {}).get(
                        "accuracy"
                    ),
                    "F1 Auditor": confusion.get("Auditor", {}).get("f1"),
                    "F1 Monitor": confusion.get("Monitor", {}).get("f1"),
                    "F1 global": confusion.get("Global", {}).get("f1"),
                })
            if scenario_rows:
                    st.dataframe(scenario_rows, hide_index=True, width="stretch")
            st.write("Correlación:", metrics.get("correlation", {}))

st.info(report["next_step"])
