from pathlib import Path

import streamlit as st

from iot_security.main import run_assessment


ROOT = Path(__file__).parents[1]

st.set_page_config(page_title="IoT Security Multiagent", page_icon="🛡️", layout="wide")
st.title("🛡️ IoT Security Multiagent")
st.caption("Evaluación determinista de una red completamente simulada. No se conecta ni escanea dispositivos.")
external = st.sidebar.checkbox(
    "Consultar NVD públicamente",
    value=False,
    help="Opcional: requiere Internet. Si falla, se intenta usar la caché local.",
)
scenario = st.sidebar.text_input(
    "Archivo de escenario",
    str(ROOT / "data" / "simulated_scenario.json"),
)

try:
    report = run_assessment(scenario, external)
except Exception as exc:
    st.error(f"No se pudo cargar el escenario: {exc}")
    st.stop()

overall_risk = report["overall_risk"] or "Sin datos"
first, second, third = st.columns(3)
first.metric("Riesgo global", overall_risk)
second.metric("Dispositivos", report["total_devices"])
third.metric("Hallazgos y anomalías", report["total_findings"])

st.subheader("Evaluación por dispositivo")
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
        correlation = "Correlacionado" if result["correlated"] else "No correlacionado"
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
                "Las referencias CVE no están verificadas contra el producto y la versión; "
                "no se presentan como vulnerabilidades detectadas."
            )
            if any(
                vulnerability["cve_id"].startswith("CVE-SIM-")
                for vulnerability in result["cve_references"]
            ):
                st.caption(
                    "Las CVE-SIM-* son simuladas e ilustrativas por tipo de dispositivo; "
                    "no representan vulnerabilidades detectadas para este producto o firmware."
                )
        for vulnerability in result["cve_references"]:
            st.write(
                f'{vulnerability["cve_id"]} ({vulnerability["source"]}, '
                f'{vulnerability["severity"]}, {vulnerability["score"]}): '
                f'{vulnerability["description"]}'
            )

if report["unmatched_events"]:
    st.subheader("Eventos fuera del inventario")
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

st.info(report["next_step"])
