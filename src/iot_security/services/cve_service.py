"""Optional NVD lookup with explicit status and a versioned local cache."""

import json
import logging
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, TypedDict

import requests

from iot_security.models import Vulnerability


logger = logging.getLogger(__name__)
CVE_CACHE_VERSION = 1
DEFAULT_CACHE_PATH = (
    Path(__file__).resolve().parents[3] / "data" / "cve_cache.json"
)
CVEStatus = Literal[
    "ok",
    "no_matches",
    "unavailable",
    "simulated",
    "disabled",
]


class CVERecord(TypedDict):
    cve_id: str
    description: str
    severity: str
    score: float
    source: str
    published: str


class CVEQueryResult(TypedDict):
    status: CVEStatus
    source: str
    queried_at: str
    query: str
    records: list[CVERecord]


SIMULATED_CVES = {
    "smart_tv": [
        Vulnerability(
            "CVE-SIM-2024-0001",
            "Simulated outdated media component in a smart TV profile.",
            "high",
            7.5,
        )
    ],
    "smartwatch": [
        Vulnerability(
            "CVE-SIM-2024-0002",
            "Simulated insecure companion-link component in a smartwatch profile.",
            "medium",
            6.1,
        )
    ],
    "ip_camera": [
        Vulnerability(
            "CVE-SIM-2024-0003",
            "Simulated exposed management component in an IP camera profile.",
            "high",
            8.0,
        )
    ],
    "sensor": [
        Vulnerability(
            "CVE-SIM-2024-0004",
            "Simulated outdated embedded component in a sensor profile.",
            "medium",
            5.8,
        )
    ],
}


def build_cve_query(device_type: str, vendor: str = "", model: str = "") -> str:
    return " ".join(
        value.strip()
        for value in (device_type, vendor, model)
        if value and value.strip()
    )


class CVEService:
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(
        self,
        enable_external: bool = False,
        timeout: float = 3.0,
        cache_path: str | Path | None = None,
        include_simulated: bool = True,
    ):
        self.enable_external = enable_external
        self.timeout = timeout
        self.cache_path = Path(cache_path) if cache_path else DEFAULT_CACHE_PATH
        self.include_simulated = include_simulated

    def lookup(
        self,
        device_type: str,
        vendor: str = "",
        model: str = "",
        limit: int = 3,
    ) -> CVEQueryResult:
        query = build_cve_query(device_type, vendor, model)
        queried_at = datetime.now(timezone.utc).isoformat()

        if not self.enable_external:
            records = [
                CVERecord(**vars(vulnerability))
                for vulnerability in (
                    SIMULATED_CVES.get(
                        device_type.lower().replace(" ", "_"),
                        [],
                    )[:limit]
                    if self.include_simulated
                    else []
                )
            ]
            return {
                "status": "simulated" if records else "disabled",
                "source": "simulated_fixture" if records else "disabled",
                "queried_at": queried_at,
                "query": query,
                "records": records,
            }

        try:
            response = requests.get(
                self.BASE_URL,
                params={"keywordSearch": query, "resultsPerPage": limit},
                timeout=self.timeout,
            )
            response.raise_for_status()
            records = self._parse_nvd(response.json())
            self._write_cache(query, records, queried_at)
            return {
                "status": "ok" if records else "no_matches",
                "source": "NVD",
                "queried_at": queried_at,
                "query": query,
                "records": records,
            }
        except (
            requests.RequestException,
            ValueError,
            KeyError,
            TypeError,
            IndexError,
        ) as exc:
            logger.warning("NVD query failed for %r: %s", query, exc)
            cached_records = self._read_cached_records(query)
            return {
                "status": "unavailable",
                "source": "cache" if cached_records is not None else "NVD",
                "queried_at": queried_at,
                "query": query,
                "records": cached_records or [],
            }

    def _read_cached_records(self, query: str) -> list[CVERecord] | None:
        cache = self._read_cache()
        entry = cache.get("entries", {}).get(query.casefold())
        if entry is None:
            return None
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("cached_at"), str)
            or not isinstance(entry.get("records"), list)
        ):
            logger.warning("Ignoring malformed CVE cache entry for %r", query)
            return None
        try:
            return [
                CVERecord(**vars(Vulnerability(**record)))
                for record in entry["records"]
            ]
        except (TypeError, ValueError) as exc:
            logger.warning("Ignoring invalid CVE cache records for %r: %s", query, exc)
            return None

    def _read_cache(self) -> dict[str, Any]:
        try:
            cache = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Unable to read CVE cache %s: %s", self.cache_path, exc)
            return {}

        if (
            not isinstance(cache, dict)
            or cache.get("version") != CVE_CACHE_VERSION
            or not isinstance(cache.get("entries"), dict)
        ):
            logger.warning("Ignoring unsupported or malformed CVE cache %s", self.cache_path)
            return {}
        return cache

    def _write_cache(
        self,
        query: str,
        records: list[CVERecord],
        cached_at: str,
    ) -> None:
        cache = self._read_cache()
        entries = cache.get("entries", {})
        entries[query.casefold()] = {
            "cached_at": cached_at,
            "records": records,
        }
        cache_document = {
            "version": CVE_CACHE_VERSION,
            "entries": entries,
        }
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(
                json.dumps(cache_document, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("Unable to write CVE cache %s: %s", self.cache_path, exc)

    @staticmethod
    def _parse_nvd(payload: dict[str, Any]) -> list[CVERecord]:
        if not isinstance(payload, dict):
            raise TypeError("NVD response must be a JSON object")
        vulnerabilities = payload.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            raise TypeError("NVD vulnerabilities must be a list")

        results = []
        for item in vulnerabilities:
            if not isinstance(item, dict):
                raise TypeError("NVD vulnerability entries must be objects")
            cve = item.get("cve", {})
            if not isinstance(cve, dict):
                raise TypeError("NVD cve values must be objects")
            descriptions = cve.get("descriptions", [])
            if not isinstance(descriptions, list):
                raise TypeError("NVD descriptions must be a list")
            if any(not isinstance(value, dict) for value in descriptions):
                raise TypeError("NVD description entries must be objects")
            description = next(
                (
                    item_description["value"]
                    for item_description in descriptions
                    if item_description.get("lang") == "en"
                ),
                "No description",
            )
            metrics = cve.get("metrics", {})
            if not isinstance(metrics, dict):
                raise TypeError("NVD metrics must be an object")
            cvss_metrics = (
                metrics.get("cvssMetricV31")
                or metrics.get("cvssMetricV30")
                or [{}]
            )
            if not isinstance(cvss_metrics, list) or not cvss_metrics:
                raise TypeError("NVD CVSS metrics must be a non-empty list")
            if not isinstance(cvss_metrics[0], dict):
                raise TypeError("NVD CVSS metric entries must be objects")
            cvss = cvss_metrics[0].get("cvssData", {})
            if not isinstance(cvss, dict):
                raise TypeError("NVD CVSS data must be an object")
            vulnerability = Vulnerability(
                cve.get("id", "unknown"),
                description,
                str(cvss.get("baseSeverity", "unknown")).lower(),
                float(cvss.get("baseScore", 0.0)),
                "NVD",
                cve.get("published", ""),
            )
            results.append(asdict(vulnerability))
        return results
