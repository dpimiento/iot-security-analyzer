from dataclasses import dataclass, field
from .vulnerability import Vulnerability

@dataclass(frozen=True)
class Finding:
    agent: str
    device_id: str
    title: str
    description: str
    recommendation: str
    severity: str = "info"
    evidence: dict = field(default_factory=dict)
    vulnerabilities: tuple[Vulnerability, ...] = ()
    risk_score: float = 0.0
