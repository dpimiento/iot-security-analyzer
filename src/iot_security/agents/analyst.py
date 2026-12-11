from collections import defaultdict
from iot_security.models import Finding
from iot_security.services.risk_service import score_finding, risk_label
from iot_security.services.cve_service import CVEService
class AnalystAgent:
 def __init__(self, cve_service: CVEService | None = None): self.cve_service = cve_service or CVEService()
 def analyze(self, findings: list[Finding], devices: list | None = None) -> dict:
  device_types = {d.id: d.device_type for d in (devices or [])}; enriched = []
  for f in findings:
   score, explanation = score_finding(f.severity, f.evidence)
   vulns = self.cve_service.lookup(device_types.get(f.device_id, "")) if f.severity in {"high", "critical"} else []
   enriched.append({"agent": f.agent, "device_id": f.device_id, "title": f.title, "description": f.description, "recommendation": f.recommendation, "severity": f.severity, "risk_score": score, "risk_explanation": explanation, "evidence": f.evidence, "vulnerabilities": [v.__dict__ for v in vulns]})
  by_device = defaultdict(list)
  for f in enriched: by_device[f["device_id"]].append(f)
  top = max((x["risk_score"] for x in enriched), default=0.0)
  return {"overall_risk": risk_label(top), "risk_score": top, "total_findings": len(enriched), "findings": enriched, "findings_by_device": dict(by_device), "next_step": "Priorizar hallazgos por puntuación y aplicar las recomendaciones en el entorno simulado."}
