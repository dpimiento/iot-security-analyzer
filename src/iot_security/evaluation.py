"""Reproducible, offline evaluation of simulated security scenarios."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import platform
import subprocess
import tempfile
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from statistics import median
from time import perf_counter
from typing import Any, Callable
from unittest.mock import patch

import requests

from iot_security.agents import AnalystAgent, AuditorAgent, MonitorAgent
from iot_security.models import Device, Event, Finding
from iot_security.services.cve_service import (
    CVE_CACHE_VERSION,
    CVEService,
    build_cve_query,
)
from iot_security.services.risk_service import (
    anomaly_level,
    calculate_risk,
    vulnerability_level,
)
from iot_security.services.security_config import (
    DEFAULT_SECURITY_CONFIG,
    SecurityConfig,
    load_security_config,
)
from iot_security.simulation.network import load_scenario


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCENARIOS_DIR = ROOT / "data" / "scenarios"
DEFAULT_RESULTS_DIR = ROOT / "results"

AUDITOR_TYPES = {
    "Credenciales predeterminadas": "default_credentials",
    "Firmware desactualizado": "outdated_firmware",
    "Dispositivo fuera del segmento IoT": "outside_iot_segment",
    "Servicio expuesto": "exposed_service",
}
MONITOR_TYPES = {
    "Ráfaga de autenticaciones fallidas": "failed_login_burst",
    "Servicio desconocido": "unknown_service",
    "Conexión desde origen no autorizado": "unauthorized_source",
}
AGENT_TYPES = {
    "Auditor": AUDITOR_TYPES,
    "Monitor": MONITOR_TYPES,
}


@dataclass
class CaseEvaluation:
    scenario: str
    devices: list[Device]
    events: list[Event]
    per_device: list[dict[str, Any]]
    confusion: dict[str, dict[str, int]]
    risk_comparisons: list[dict[str, Any]]
    issues: list[dict[str, Any]]


def _read_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return payload


def _finding_types(
    findings: list[Finding],
    device_ids: set[str],
    title_to_type: dict[str, str],
) -> dict[str, set[str]]:
    result = {device_id: set() for device_id in device_ids}
    for finding in findings:
        if finding.device_id not in device_ids:
            continue
        try:
            finding_type = title_to_type[finding.title]
        except KeyError as exc:
            raise ValueError(
                f"Finding title is not part of the evaluation taxonomy: {finding.title}"
            ) from exc
        result[finding.device_id].add(finding_type)
    return result


def _expected_types(
    expected_devices: list[dict[str, Any]],
    field: str,
    allowed_types: set[str],
) -> dict[str, set[str]]:
    result = {}
    for device in expected_devices:
        device_id = device["device_id"]
        types = device[field]
        if not isinstance(types, list) or any(
            not isinstance(item, str) or item not in allowed_types
            for item in types
        ):
            raise ValueError(f"Invalid {field} labels for device {device_id}")
        result[device_id] = set(types)
    return result


def _confusion_counts(
    expected: dict[str, set[str]],
    actual: dict[str, set[str]],
    device_ids: set[str],
    finding_types: set[str],
) -> dict[str, int]:
    counts = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    for device_id in device_ids:
        for finding_type in finding_types:
            expected_positive = finding_type in expected[device_id]
            actual_positive = finding_type in actual[device_id]
            if expected_positive and actual_positive:
                counts["tp"] += 1
            elif actual_positive:
                counts["fp"] += 1
            elif expected_positive:
                counts["fn"] += 1
            else:
                counts["tn"] += 1
    return counts


def _sum_counts(count_groups: list[dict[str, int]]) -> dict[str, int]:
    return {
        key: sum(group[key] for group in count_groups)
        for key in ("tp", "fp", "tn", "fn")
    }


def _metrics(counts: dict[str, int]) -> dict[str, int | float]:
    tp, fp, tn, fn = (
        counts["tp"],
        counts["fp"],
        counts["tn"],
        counts["fn"],
    )
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        **counts,
        "accuracy": round((tp + tn) / (tp + fp + tn + fn), 6)
        if tp + fp + tn + fn
        else 0.0,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(2 * precision * recall / (precision + recall), 6)
        if precision + recall
        else 0.0,
    }


def _assess(
    devices: list[Device],
    events: list[Event],
    config: SecurityConfig,
    cve_service: CVEService | None = None,
) -> tuple[list[Finding], list[Finding], dict[str, Any]]:
    audit_findings = AuditorAgent(config).assess(devices)
    anomalies = MonitorAgent(config).assess(events)
    all_findings = audit_findings + anomalies
    report = AnalystAgent(cve_service or CVEService(include_simulated=False)).analyze(
        all_findings,
        devices,
        events,
    )
    return audit_findings, anomalies, report


def evaluate_case(
    scenario_path: str | Path,
    expected_path: str | Path | None = None,
    config: SecurityConfig | None = None,
) -> CaseEvaluation:
    scenario_file = Path(scenario_path)
    expected_file = (
        Path(expected_path)
        if expected_path
        else scenario_file.parent / "expected" / scenario_file.name
    )
    payload = _read_json(scenario_file)
    expected = _read_json(expected_file)
    scenario_name = payload.get("scenario_name")
    if not isinstance(scenario_name, str) or not scenario_name:
        raise ValueError(f"Missing scenario_name in {scenario_file}")
    if expected.get("scenario") != scenario_name:
        raise ValueError(
            f"Expected labels in {expected_file} do not match {scenario_name}"
        )

    devices, events = load_scenario(scenario_file)
    device_ids = {device.id for device in devices}
    expected_devices = expected.get("devices")
    if not isinstance(expected_devices, list):
        raise ValueError(f"Expected devices must be a list in {expected_file}")
    expected_ids = [item.get("device_id") for item in expected_devices]
    if len(expected_ids) != len(set(expected_ids)) or set(expected_ids) != device_ids:
        raise ValueError(
            f"Expected device ids in {expected_file} must match its scenario inventory"
        )

    audit_types = set(AUDITOR_TYPES.values())
    monitor_types = set(MONITOR_TYPES.values())
    expected_audit = _expected_types(
        expected_devices,
        "auditor_findings",
        audit_types,
    )
    expected_monitor = _expected_types(
        expected_devices,
        "monitor_findings",
        monitor_types,
    )

    current_config = config or load_security_config()
    audit_findings, anomalies, report = _assess(
        devices,
        events,
        current_config,
    )
    actual_audit = _finding_types(audit_findings, device_ids, AUDITOR_TYPES)
    actual_monitor = _finding_types(anomalies, device_ids, MONITOR_TYPES)
    confusion = {
        "Auditor": _confusion_counts(
            expected_audit,
            actual_audit,
            device_ids,
            audit_types,
        ),
        "Monitor": _confusion_counts(
            expected_monitor,
            actual_monitor,
            device_ids,
            monitor_types,
        ),
    }
    confusion["Global"] = _sum_counts(
        [confusion["Auditor"], confusion["Monitor"]]
    )

    analyst_by_device = {
        item["device_id"]: item for item in report["devices"]
    }
    expected_by_device = {
        item["device_id"]: item for item in expected_devices
    }
    per_device = []
    risk_comparisons = []
    issues = []
    for device_id in sorted(device_ids):
        expected_item = expected_by_device[device_id]
        analyst_item = analyst_by_device[device_id]
        audit_types_actual = actual_audit[device_id]
        monitor_types_actual = actual_monitor[device_id]
        audit_risk = calculate_risk(
            vulnerability_level(
                finding for finding in audit_findings
                if finding.device_id == device_id
            ),
            "ninguna",
        )
        monitor_risk = calculate_risk(
            "ninguna",
            anomaly_level(
                finding for finding in anomalies
                if finding.device_id == device_id
            ),
        )
        risk_record = {
            "scenario": scenario_name,
            "device_id": device_id,
            "expected": expected_item["risk"],
            "actual": analyst_item["risk"],
            "correct": expected_item["risk"] == analyst_item["risk"],
            "auditor_only": audit_risk,
            "monitor_only": monitor_risk,
            "analyst": analyst_item["risk"],
            "analyst_changes_vs_auditor": analyst_item["risk"] != audit_risk,
            "analyst_changes_vs_monitor": analyst_item["risk"] != monitor_risk,
            "correlated": analyst_item["correlated"],
        }
        if expected_item["vulnerability_level"] != analyst_item["vulnerability_level"]:
            issues.append({
                "scenario": scenario_name,
                "device_id": device_id,
                "agent": "Analyst",
                "kind": "vulnerability_level_mismatch",
                "expected": expected_item["vulnerability_level"],
                "actual": analyst_item["vulnerability_level"],
            })
        if expected_item["anomaly_level"] != analyst_item["anomaly_level"]:
            issues.append({
                "scenario": scenario_name,
                "device_id": device_id,
                "agent": "Analyst",
                "kind": "anomaly_level_mismatch",
                "expected": expected_item["anomaly_level"],
                "actual": analyst_item["anomaly_level"],
            })
        risk_comparisons.append(risk_record)
        per_device.append({
            **risk_record,
            "expected_auditor_findings": sorted(expected_audit[device_id]),
            "actual_auditor_findings": sorted(audit_types_actual),
            "expected_monitor_findings": sorted(expected_monitor[device_id]),
            "actual_monitor_findings": sorted(monitor_types_actual),
            "expected_vulnerability_level": expected_item["vulnerability_level"],
            "vulnerability_level": analyst_item["vulnerability_level"],
            "expected_anomaly_level": expected_item["anomaly_level"],
            "anomaly_level": analyst_item["anomaly_level"],
            "unmatched_event_count": len(report["unmatched_events"]),
        })

        for agent, expected_types, actual_types in (
            ("Auditor", expected_audit[device_id], audit_types_actual),
            ("Monitor", expected_monitor[device_id], monitor_types_actual),
        ):
            for finding_type in sorted(expected_types - actual_types):
                issues.append({
                    "scenario": scenario_name,
                    "device_id": device_id,
                    "agent": agent,
                    "kind": "false_negative",
                    "finding_type": finding_type,
                })
            for finding_type in sorted(actual_types - expected_types):
                issues.append({
                    "scenario": scenario_name,
                    "device_id": device_id,
                    "agent": agent,
                    "kind": "false_positive",
                    "finding_type": finding_type,
                })
        if not risk_record["correct"]:
            issues.append({
                "scenario": scenario_name,
                "device_id": device_id,
                "agent": "Analyst",
                "kind": "risk_mismatch",
                "expected": risk_record["expected"],
                "actual": risk_record["actual"],
            })

    return CaseEvaluation(
        scenario=scenario_name,
        devices=devices,
        events=events,
        per_device=per_device,
        confusion=confusion,
        risk_comparisons=risk_comparisons,
        issues=issues,
    )


def _risk_accuracy(comparisons: list[dict[str, Any]]) -> dict[str, int | float | None]:
    correct = sum(item["correct"] for item in comparisons)
    total = len(comparisons)
    return {
        "correct": correct,
        "total": total,
        "accuracy": round(correct / total, 6) if total else None,
    }


def _timing_p95(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def _measure_case(
    devices: list[Device],
    events: list[Event],
    config: SecurityConfig,
    service_factory: Callable[[], CVEService],
    repeats: int,
) -> tuple[float, float]:
    measurements = []
    for _ in range(repeats):
        service = service_factory()
        start = perf_counter()
        _assess(devices, events, config, service)
        measurements.append(perf_counter() - start)
    return median(measurements), _timing_p95(measurements)


def _timing_rows(
    case: CaseEvaluation,
    config: SecurityConfig,
    repeats: int,
) -> list[dict[str, Any]]:
    rows = []
    no_cve = lambda: CVEService(include_simulated=False)
    simulated = CVEService()
    cache_entries = {}
    cached_at = datetime.now(timezone.utc).isoformat()
    for device in case.devices:
        query = build_cve_query(device.device_type, device.vendor, device.model)
        cache_entries[query.casefold()] = {
            "cached_at": cached_at,
            "records": [],
        }

    with tempfile.TemporaryDirectory(prefix="iot-evaluation-cache-") as temp_dir:
        cache_path = Path(temp_dir) / "cve_cache.json"
        cache_path.write_text(
            json.dumps({
                "version": CVE_CACHE_VERSION,
                "entries": cache_entries,
            }),
            encoding="utf-8",
        )
        cached_service = lambda: CVEService(
            enable_external=True,
            cache_path=cache_path,
        )
        modes = (
            ("analysis_without_cve", no_cve, False),
            ("simulated_cve", lambda: simulated, False),
            ("cached_cve", cached_service, True),
        )
        for mode, service_factory, use_cache in modes:
            if use_cache:
                with patch(
                    "iot_security.services.cve_service.requests.get",
                    side_effect=requests.Timeout("offline cache evaluation"),
                ):
                    p50, p95 = _measure_case(
                        case.devices,
                        case.events,
                        config,
                        service_factory,
                        repeats,
                    )
            else:
                p50, p95 = _measure_case(
                    case.devices,
                    case.events,
                    config,
                    service_factory,
                    repeats,
                )
            rows.append({
                "scenario": case.scenario,
                "mode": mode,
                "repeats": repeats,
                "median_seconds": p50,
                "p95_seconds": p95,
            })
    return rows


def _risk_by_device(
    devices: list[Device],
    events: list[Event],
    config: SecurityConfig,
) -> dict[str, str]:
    _, _, report = _assess(devices, events, config)
    return {item["device_id"]: item["risk"] for item in report["devices"]}


def _ablation_rows(case: CaseEvaluation, config: SecurityConfig) -> list[dict[str, Any]]:
    baseline = {
        item["device_id"]: item["actual"]
        for item in case.risk_comparisons
    }
    rows = []
    for target in case.devices:
        for ablation in ("credential", "firmware", "segment", "events"):
            altered_devices = list(case.devices)
            altered_events = list(case.events)
            if ablation == "credential":
                altered = replace(target, uses_default_password=False)
            elif ablation == "firmware":
                product = (target.vendor.casefold(), target.model.casefold())
                reference = config.firmware_reference_versions.get(product)
                altered = replace(
                    target,
                    firmware_version=reference or target.firmware_version,
                    last_update_days=0,
                )
            elif ablation == "segment":
                altered = replace(target, network_segment="iot")
            else:
                altered = target
                altered_events = []
            altered_devices[
                next(index for index, device in enumerate(altered_devices)
                     if device.id == target.id)
            ] = altered
            changed_risks = _risk_by_device(
                altered_devices,
                altered_events,
                config,
            )
            rows.append({
                "scenario": case.scenario,
                "device_id": target.id,
                "ablation": ablation,
                "baseline_risk": baseline[target.id],
                "risk_after_ablation": changed_risks[target.id],
                "risk_changed": baseline[target.id] != changed_risks[target.id],
            })
    return rows


def _sensitivity_rows() -> list[dict[str, Any]]:
    base_config = load_security_config()
    rows = []
    for threshold in (4, 5, 6):
        config_copy = replace(base_config, login_failed_threshold=threshold)
        monitor = MonitorAgent(config_copy)
        for count in (4, 5, 6):
            findings = monitor.assess([
                Event("sensitivity-device", "login_failed", count)
            ])
            detected = any(
                finding.title == "Ráfaga de autenticaciones fallidas"
                for finding in findings
            )
            rows.append({
                "threshold": threshold,
                "login_failed_count": count,
                "detected": detected,
                "anomaly_level": anomaly_level(findings),
                "risk": calculate_risk("ninguna", anomaly_level(findings)),
            })
    return rows


def _csv_write(path: Path, fields: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def _render_findings(issues: list[dict[str, Any]], result_dir: Path) -> str:
    lines = [
        "# Hallazgos de evaluación",
        "",
        f"Corrida: `results/{result_dir.name}/metrics.json`.",
        "",
        "Los elementos siguientes se generaron a partir del `metrics.json` de esta corrida.",
        "",
    ]
    if not issues:
        lines.extend([
            "La corrida no registró discrepancias de hallazgos ni de riesgo.",
            "",
        ])
    else:
        lines.extend([
            "| Escenario | Dispositivo | Agente | Tipo | Hallazgo esperado | Hallazgo obtenido |",
            "|---|---|---|---|---|---|",
        ])
        for issue in issues:
            if issue["kind"].endswith("_mismatch"):
                expected = issue["expected"]
                actual = issue["actual"]
                finding = {
                    "risk_mismatch": "Riesgo",
                    "vulnerability_level_mismatch": "Nivel de vulnerabilidad",
                    "anomaly_level_mismatch": "Nivel de anomalía",
                }[issue["kind"]]
            else:
                expected = "Sí" if issue["kind"] == "false_negative" else "No"
                actual = "No" if issue["kind"] == "false_negative" else "Sí"
                finding = issue["finding_type"]
            lines.append(
                f"| {issue['scenario']} | {issue['device_id']} | "
                f"{issue['agent']} | {finding} | {expected} | {actual} |"
            )
        lines.append("")
    lines.extend([
        "La Tabla IX citada en los requisitos no se encontró en los archivos revisados; "
        "el evaluador usa el universo de tipos implementado por Auditor y Monitor.",
        "",
    ])
    return "\n".join(lines)


def run_evaluation(
    scenarios_dir: str | Path = DEFAULT_SCENARIOS_DIR,
    output_root: str | Path = DEFAULT_RESULTS_DIR,
    repeats: int = 30,
    variants: bool = False,
    findings_path: str | Path | None = None,
) -> Path:
    if isinstance(repeats, bool) or not isinstance(repeats, int) or repeats < 1:
        raise ValueError("repeats must be a positive integer")
    scenarios_path = Path(scenarios_dir)
    scenario_files = sorted(scenarios_path.glob("*.json"))
    if variants:
        scenario_files.extend(sorted((scenarios_path / "variants").glob("*.json")))
    if not scenario_files:
        raise ValueError(f"No scenario JSON files found in {scenarios_path}")

    config = load_security_config()
    cases = [
        evaluate_case(
            scenario_file,
            scenarios_path / "expected" / scenario_file.name,
            config,
        )
        for scenario_file in scenario_files
    ]
    confusion_rows = []
    per_scenario_rows = []
    timing_rows = []
    ablation_rows = []
    all_issues = []
    all_risk_comparisons = []
    scenario_metrics = []
    for case in cases:
        case_confusion_metrics = {
            agent: _metrics(counts)
            for agent, counts in case.confusion.items()
        }
        for agent, counts in case_confusion_metrics.items():
            confusion_rows.append({
                "scenario": case.scenario,
                "agent": agent,
                **counts,
            })
        risk_summary = _risk_accuracy(case.risk_comparisons)
        scenario_metrics.append({
            "scenario": case.scenario,
            "confusion": case_confusion_metrics,
            "risk": risk_summary,
        })
        for item in case.per_device:
            per_scenario_rows.append({
                **item,
                "expected_auditor_findings": json.dumps(
                    item["expected_auditor_findings"],
                    ensure_ascii=False,
                ),
                "actual_auditor_findings": json.dumps(
                    item["actual_auditor_findings"],
                    ensure_ascii=False,
                ),
                "expected_monitor_findings": json.dumps(
                    item["expected_monitor_findings"],
                    ensure_ascii=False,
                ),
                "actual_monitor_findings": json.dumps(
                    item["actual_monitor_findings"],
                    ensure_ascii=False,
                ),
            })
        timing_rows.extend(_timing_rows(case, config, repeats))
        ablation_rows.extend(_ablation_rows(case, config))
        all_issues.extend(case.issues)
        all_risk_comparisons.extend(case.risk_comparisons)

    overall_counts = {
        agent: _sum_counts([case.confusion[agent] for case in cases])
        for agent in ("Auditor", "Monitor")
    }
    overall_counts["Global"] = _sum_counts(
        [overall_counts["Auditor"], overall_counts["Monitor"]]
    )
    overall_metrics = {
        agent: _metrics(counts)
        for agent, counts in overall_counts.items()
    }
    correlation_total = len(all_risk_comparisons)
    correlation_metrics = {
        "devices": correlation_total,
        "analyst_changes_vs_auditor": sum(
            item["analyst_changes_vs_auditor"] for item in all_risk_comparisons
        ),
        "analyst_changes_vs_monitor": sum(
            item["analyst_changes_vs_monitor"] for item in all_risk_comparisons
        ),
    }
    risk_summary = _risk_accuracy(all_risk_comparisons)
    metrics_document = {
        "scenarios": scenario_metrics,
        "overall": {
            "confusion": overall_metrics,
            "risk": risk_summary,
        },
        "correlation": correlation_metrics,
        "issues": all_issues,
    }
    sensitivity_rows = _sensitivity_rows()

    generated_at = datetime.now(timezone.utc)
    run_name = generated_at.astimezone().strftime("%Y%m%d_%H%M%S_%f")
    result_dir = Path(output_root) / run_name
    result_dir.mkdir(parents=True, exist_ok=False)

    _csv_write(
        result_dir / "per_scenario.csv",
        [
            "scenario",
            "device_id",
            "expected_auditor_findings",
            "actual_auditor_findings",
            "expected_monitor_findings",
            "actual_monitor_findings",
            "expected_vulnerability_level",
            "vulnerability_level",
            "expected_anomaly_level",
            "anomaly_level",
            "expected",
            "actual",
            "correct",
            "auditor_only",
            "monitor_only",
            "analyst",
            "analyst_changes_vs_auditor",
            "analyst_changes_vs_monitor",
            "correlated",
            "unmatched_event_count",
        ],
        per_scenario_rows,
    )
    _csv_write(
        result_dir / "confusion.csv",
        [
            "scenario",
            "agent",
            "tp",
            "fp",
            "tn",
            "fn",
            "accuracy",
            "precision",
            "recall",
            "f1",
        ],
        confusion_rows
        + [
            {"scenario": "overall", "agent": agent, **metrics}
            for agent, metrics in overall_metrics.items()
        ],
    )
    _csv_write(
        result_dir / "timings.csv",
        ["scenario", "mode", "repeats", "median_seconds", "p95_seconds"],
        timing_rows,
    )
    _csv_write(
        result_dir / "ablation.csv",
        [
            "scenario",
            "device_id",
            "ablation",
            "baseline_risk",
            "risk_after_ablation",
            "risk_changed",
        ],
        ablation_rows,
    )
    _csv_write(
        result_dir / "sensitivity.csv",
        [
            "threshold",
            "login_failed_count",
            "detected",
            "anomaly_level",
            "risk",
        ],
        sensitivity_rows,
    )
    (result_dir / "metrics.json").write_text(
        json.dumps(metrics_document, indent=2, ensure_ascii=False, allow_nan=False),
        encoding="utf-8",
    )
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    run_info = {
        "generated_at": generated_at.isoformat(),
        "git_commit": commit,
        "python_version": platform.python_version(),
        "security_rules_sha256": hashlib.sha256(
            DEFAULT_SECURITY_CONFIG.read_bytes()
        ).hexdigest(),
        "scenarios": [case.scenario for case in cases],
        "variants_included": variants,
        "repeats": repeats,
    }
    (result_dir / "run_info.json").write_text(
        json.dumps(run_info, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    issue_file = Path(findings_path) if findings_path else (
        ROOT / "docs" / "experiments" / "hallazgos.md"
    )
    issue_file.parent.mkdir(parents=True, exist_ok=True)
    issue_file.write_text(
        _render_findings(all_issues, result_dir),
        encoding="utf-8",
    )
    return result_dir


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate simulated IoT security scenarios offline"
    )
    parser.add_argument(
        "--variants",
        action="store_true",
        help="include scenarios under data/scenarios/variants",
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=30,
        help="timing repetitions per scenario and CVE mode (default: 30)",
    )
    args = parser.parse_args()
    output_dir = run_evaluation(repeats=args.repeats, variants=args.variants)
    print(f"Evaluation results written to {output_dir}")


if __name__ == "__main__":
    main()
