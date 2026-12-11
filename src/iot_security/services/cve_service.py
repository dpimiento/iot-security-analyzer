"""Optional NVD lookup with deterministic local fallback."""

import requests

from iot_security.models import Vulnerability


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


class CVEService:
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, enable_external: bool = False, timeout: float = 3.0):
        self.enable_external = enable_external
        self.timeout = timeout

    def lookup(self, keyword: str, limit: int = 3) -> list[Vulnerability]:
        if self.enable_external:
            try:
                response = requests.get(
                    self.BASE_URL,
                    params={
                        "keywordSearch": keyword,
                        "resultsPerPage": limit,
                    },
                    timeout=self.timeout,
                )
                response.raise_for_status()
                records = self._parse_nvd(response.json())
                if records:
                    return records
            except (
                requests.RequestException,
                ValueError,
                KeyError,
                TypeError,
            ):
                pass

        normalized_keyword = keyword.lower().replace(" ", "_")
        return SIMULATED_CVES.get(normalized_keyword, [])[:limit]

    @staticmethod
    def _parse_nvd(payload: dict) -> list[Vulnerability]:
        results = []
        for item in payload.get("vulnerabilities", []):
            cve = item.get("cve", {})
            descriptions = cve.get("descriptions", [])
            description = next(
                (
                    item_description["value"]
                    for item_description in descriptions
                    if item_description.get("lang") == "en"
                ),
                "No description",
            )
            metrics = cve.get("metrics", {})
            cvss_metrics = (
                metrics.get("cvssMetricV31")
                or metrics.get("cvssMetricV30")
                or [{}]
            )
            cvss = cvss_metrics[0].get("cvssData", {})
            score = float(cvss.get("baseScore", 0.0))
            severity = str(cvss.get("baseSeverity", "unknown")).lower()
            results.append(
                Vulnerability(
                    cve.get("id", "unknown"),
                    description,
                    severity,
                    score,
                    "NVD",
                )
            )
        return results
