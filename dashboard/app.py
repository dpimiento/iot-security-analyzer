from pathlib import Path
import streamlit as st
from iot_security.main import run_assessment
ROOT = Path(__file__).parents[1]
st.set_page_config(page_title="IoT Security Multiagent", page_icon="🛡️", layout="wide")
st.title("🛡️ IoT Security Multiagent")
st.caption("Evaluación determinista de una red completamente simulada. No se conecta ni escanea dispositivos.")
external = st.sidebar.checkbox("Consultar NVD públicamente", value=False, help="Opcional: requiere Internet; si falla, se usa el fallback simulado.")
scenario = st.sidebar.text_input("Archivo de escenario", str(ROOT / "data" / "simulated_scenario.json"))
try: report = run_assessment(scenario, external)
except Exception as exc: st.error(f"No se pudo cargar el escenario: {exc}"); st.stop()
a,b,c = st.columns(3); a.metric("Riesgo global", report["overall_risk"].upper()); b.metric("Puntuación máxima", f'{report["risk_score"]:.2f}'); c.metric("Hallazgos", report["total_findings"])
st.subheader("Hallazgos explicables")
for item in report["findings"]:
 with st.expander(f'{item["device_id"]} · {item["severity"].upper()} · {item["title"]}', expanded=True):
  st.write(item["description"]); st.write("**Recomendación:**", item["recommendation"]); st.caption(item["risk_explanation"])
  if item["vulnerabilities"]:
   st.write("**Referencias CVE**")
   for v in item["vulnerabilities"]: st.write(f'{v["cve_id"]} ({v["source"]}, {v["severity"]}, {v["score"]}): {v["description"]}')
st.info(report["next_step"])
