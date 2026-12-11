"""Transparent deterministic risk scoring; simulated evidence only."""
SEVERITY_WEIGHT = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.2, "info": 0.0}
def score_finding(severity: str, evidence: dict | None = None) -> tuple[float, str]:
    evidence = evidence or {}
    base = SEVERITY_WEIGHT.get(severity.lower(), 0.0)
    factors = []
    if evidence.get("default_password"): factors.append(("default credential", 0.25))
    if evidence.get("stale_firmware"): factors.append(("firmware older than 90 days", 0.15))
    if evidence.get("anomalous_events"): factors.append(("anomalous simulated events", 0.2))
    score = min(1.0, base + sum(v for _, v in factors))
    explanation = f"Base severity {severity}={base:.2f}"
    if factors: explanation += "; added " + ", ".join(f"{name} (+{value:.2f})" for name, value in factors)
    return round(score, 2), explanation + f"; capped score={score:.2f}."
def risk_label(score: float) -> str:
    if score >= .8: return "critical"
    if score >= .6: return "high"
    if score >= .35: return "medium"
    if score > 0: return "low"
    return "info"
