"""Correlates simulated audit findings and anomalies by device identity."""

import json
from collections import Counter, defaultdict
from dataclasses import asdict

from iot_security.models import Device, Event, Finding
from iot_security.services.cve_service import CVEService
from iot_security.services.risk_service import (
    anomaly_level,
    calculate_risk,
    vulnerability_level,
)


AUDITOR_AGENT = "AuditorAgent"
MONITOR_AGENT = "MonitorAgent"
RISK_ORDER = {"Bajo": 0, "Medio": 1, "Alto": 2}


def _finding_payload(finding: Finding) -> dict:
    return {
        "agent": finding.agent,
        "device_id": finding.device_id,
        "title": finding.title,
        "description": finding.description,
        "recommendation": finding.recommendation,
        "severity": finding.severity,
        "evidence": finding.evidence,
    }


def _event_key(event: Event) -> tuple:
    return (
        event.device_id,
        event.event_type,
        event.count,
        event.details,
        event.source,
        event.destination,
        event.timestamp,
    )


def _finding_event_key(finding: Finding) -> tuple:
    evidence = finding.evidence
    return (
        finding.device_id,
        evidence.get("event_type"),
        evidence.get("count", 1),
        evidence.get("details", ""),
        evidence.get("source", ""),
        evidence.get("destination", ""),
        evidence.get("timestamp", ""),
    )


def _finding_alert_key(finding: Finding) -> tuple:
    return (
        finding.agent,
        finding.device_id,
        finding.title,
        finding.description,
        finding.recommendation,
        finding.severity,
        json.dumps(finding.evidence, sort_keys=True),
    )


def _finding_cause(finding: Finding) -> str:
    evidence = finding.evidence
    if evidence.get("stale_firmware"):
        reasons = []
        if evidence.get("version_below_reference"):
            reasons.append(
                "versión inferior "
                f"({evidence.get('firmware_version')} < "
                f"{evidence.get('reference_firmware_version')})"
            )
        if evidence.get("update_older_than_90_days"):
            reasons.append(
                f"antigüedad ({evidence.get('days_since_update')} días > 90)"
            )
        if not evidence.get("firmware_reference_available"):
            reasons.append("referencia de firmware no disponible")
        return f"Firmware desactualizado por {' y '.join(reasons)}"
    return f"{finding.title}: {finding.description}"


def _risk_explanation(
    audit_findings: list[Finding],
    anomalies: list[Finding],
    vulnerability: str,
    anomaly: str,
    risk: str,
) -> str:
    audit_causes = (
        "; ".join(_finding_cause(finding) for finding in audit_findings)
        or "sin hallazgos del Auditor"
    )
    anomaly_causes = (
        "; ".join(_finding_cause(finding) for finding in anomalies)
        or "sin anomalías del Monitor"
    )
    return (
        f"Vulnerabilidad {vulnerability}: {audit_causes}. "
        f"Anomalía {anomaly}: {anomaly_causes}. "
        f"Resultado de la matriz: {risk}. "
        "Las CVE se presentan como referencia y no modifican el riesgo."
    )


class AnalystAgent:
    def __init__(self, cve_service: CVEService | None = None):
        self.cve_service = cve_service if cve_service is not None else CVEService()

    def analyze(
        self,
        findings: list[Finding],
        devices: list[Device] | None = None,
        events: list[Event] | None = None,
    ) -> dict:
        inventory = devices or []
        device_ids = [device.id for device in inventory]
        duplicates = sorted(
            device_id
            for device_id, count in Counter(device_ids).items()
            if count > 1
        )
        if duplicates:
            raise ValueError(f"Duplicate device_id in inventory: {', '.join(duplicates)}")

        audit_by_device: dict[str, list[Finding]] = defaultdict(list)
        anomalies_by_device: dict[str, list[Finding]] = defaultdict(list)
        anomalies_by_event: dict[tuple, list[Finding]] = defaultdict(list)
        for finding in findings:
            if finding.agent == AUDITOR_AGENT:
                audit_by_device[finding.device_id].append(finding)
            elif finding.agent == MONITOR_AGENT:
                anomalies_by_device[finding.device_id].append(finding)
                anomalies_by_event[_finding_event_key(finding)].append(finding)
            else:
                raise ValueError(f"Unsupported finding agent: {finding.agent}")

        device_results = []
        for device in inventory:
            audit_findings = audit_by_device[device.id]
            anomalies = anomalies_by_device[device.id]
            vulnerability = vulnerability_level(audit_findings)
            anomaly = anomaly_level(anomalies)
            risk = calculate_risk(vulnerability, anomaly)

            cve_result = self.cve_service.lookup(
                device.device_type,
                device.vendor,
                device.model,
            )
            references = {}
            for vulnerability_ref in cve_result["records"]:
                references.setdefault(vulnerability_ref["cve_id"], vulnerability_ref)

            device_results.append({
                "device_id": device.id,
                "device": asdict(device),
                "audit_findings": [_finding_payload(finding) for finding in audit_findings],
                "anomalies": [_finding_payload(finding) for finding in anomalies],
                "correlated": bool(audit_findings and anomalies),
                "vulnerability_level": vulnerability,
                "anomaly_level": anomaly,
                "risk": risk,
                "risk_explanation": _risk_explanation(
                    audit_findings,
                    anomalies,
                    vulnerability,
                    anomaly,
                    risk,
                ),
                "cve_status": {
                    "status": cve_result["status"],
                    "source": cve_result["source"],
                    "queried_at": cve_result["queried_at"],
                    "query": cve_result["query"],
                },
                "cve_references": list(references.values()),
            })

        inventory_ids = set(device_ids)
        unmatched_events = []
        for event in events or []:
            if event.device_id in inventory_ids:
                continue
            alerts = []
            seen_alerts = set()
            for finding in anomalies_by_event.get(_event_key(event), []):
                alert_key = _finding_alert_key(finding)
                if alert_key in seen_alerts:
                    continue
                seen_alerts.add(alert_key)
                alerts.append(_finding_payload(finding))
            unmatched_events.append({
                **asdict(event),
                "alerts": alerts,
            })

        overall_risk = max(
            (result["risk"] for result in device_results),
            key=RISK_ORDER.__getitem__,
            default=None,
        )
        return {
            "overall_risk": overall_risk,
            "total_devices": len(device_results),
            "total_findings": len(findings),
            "devices": device_results,
            "unmatched_events": unmatched_events,
            "next_step": "Revisar el riesgo y las evidencias por dispositivo en el entorno simulado.",
        }
