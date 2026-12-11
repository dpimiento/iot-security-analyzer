"""Risk classification using the project's discrete vulnerability/anomaly matrix."""

from collections.abc import Iterable, Mapping

from iot_security.models import Finding


VULNERABILITY_LEVELS = {
    "critical": "alta",
    "high": "alta",
    "medium": "media",
    "low": "baja",
    "info": "ninguna",
}

ANOMALY_LEVELS = {
    "critical": "alta",
    "high": "alta",
    "medium": "media",
    "info": "ninguna",
}

LEVEL_ORDER = {"ninguna": 0, "baja": 1, "media": 2, "alta": 3}

RISK_MATRIX: Mapping[str, Mapping[str, str]] = {
    "ninguna": {"ninguna": "Bajo", "media": "Medio", "alta": "Medio"},
    "baja": {"ninguna": "Bajo", "media": "Medio", "alta": "Medio"},
    "media": {"ninguna": "Medio", "media": "Medio", "alta": "Alto"},
    "alta": {"ninguna": "Medio", "media": "Alto", "alta": "Alto"},
}


def _maximum_level(
    findings: Iterable[Finding],
    severity_levels: Mapping[str, str],
    dimension_name: str,
) -> str:
    levels = []
    for finding in findings:
        severity = finding.severity.casefold()
        try:
            levels.append(severity_levels[severity])
        except KeyError as exc:
            raise ValueError(
                f"Unsupported {dimension_name} severity: {finding.severity}"
            ) from exc
    return max(levels, key=LEVEL_ORDER.__getitem__, default="ninguna")


def vulnerability_level(findings: Iterable[Finding]) -> str:
    """Return the maximum vulnerability level from Auditor findings only."""
    return _maximum_level(findings, VULNERABILITY_LEVELS, "vulnerability")


def anomaly_level(findings: Iterable[Finding]) -> str:
    """Return the maximum anomaly level supported by the risk matrix."""
    return _maximum_level(findings, ANOMALY_LEVELS, "anomaly")


def calculate_risk(vulnerability: str, anomaly: str) -> str:
    try:
        return RISK_MATRIX[vulnerability][anomaly]
    except KeyError as exc:
        raise ValueError(
            f"Unsupported risk dimensions: vulnerability={vulnerability}, anomaly={anomaly}"
        ) from exc
