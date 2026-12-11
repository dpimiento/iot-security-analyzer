"""Configuration for deterministic checks against simulated inventory and events."""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


DEFAULT_SECURITY_CONFIG = (
    Path(__file__).resolve().parents[3] / "config" / "security_rules.json"
)
DEFAULT_LOGIN_FAILED_THRESHOLD = 5


@dataclass(frozen=True)
class SecurityConfig:
    firmware_reference_versions: Mapping[tuple[str, str], str]
    authorized_sources: frozenset[str]
    login_failed_threshold: int = DEFAULT_LOGIN_FAILED_THRESHOLD


def parse_numeric_version(version: str) -> tuple[int, ...]:
    if not isinstance(version, str) or not re.fullmatch(r"\d+(?:\.\d+)*", version):
        raise ValueError(f"Firmware version must contain numeric dot-separated components: {version!r}")
    return tuple(int(component) for component in version.split("."))


def is_version_older(current: str, reference: str) -> bool:
    current_parts = parse_numeric_version(current)
    reference_parts = parse_numeric_version(reference)
    width = max(len(current_parts), len(reference_parts))
    current_parts += (0,) * (width - len(current_parts))
    reference_parts += (0,) * (width - len(reference_parts))
    return current_parts < reference_parts


def load_security_config(path: str | Path = DEFAULT_SECURITY_CONFIG) -> SecurityConfig:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Security configuration must be a JSON object")

    raw_references = payload.get("firmware_reference_versions")
    if not isinstance(raw_references, list):
        raise ValueError("firmware_reference_versions must be a list")
    references: dict[tuple[str, str], str] = {}
    for item in raw_references:
        if not isinstance(item, dict):
            raise ValueError("Each firmware reference must be a JSON object")
        vendor = item.get("vendor")
        model = item.get("model")
        version = item.get("version")
        if not all(isinstance(value, str) and value.strip() for value in (vendor, model, version)):
            raise ValueError("Firmware references require non-empty vendor, model, and version values")
        vendor = vendor.strip()
        model = model.strip()
        version = version.strip()
        parse_numeric_version(version)
        product = (vendor.casefold(), model.casefold())
        if product in references:
            raise ValueError(f"Duplicate firmware reference for {vendor} {model}")
        references[product] = version

    raw_sources = payload.get("authorized_sources")
    if not isinstance(raw_sources, list) or any(
        not isinstance(source, str) or not source.strip() for source in raw_sources
    ):
        raise ValueError("authorized_sources must be a list of non-empty strings")

    login_failed_threshold = payload.get(
        "login_failed_threshold",
        DEFAULT_LOGIN_FAILED_THRESHOLD,
    )
    if (
        isinstance(login_failed_threshold, bool)
        or not isinstance(login_failed_threshold, int)
        or login_failed_threshold < 1
    ):
        raise ValueError("login_failed_threshold must be a positive integer")

    return SecurityConfig(
        references,
        frozenset(source.strip().casefold() for source in raw_sources),
        login_failed_threshold,
    )
