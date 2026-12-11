import json
from unittest.mock import Mock

import pytest
import requests

from iot_security.services.cve_service import CVEService


NVD_RESPONSE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2025-1234",
                "published": "2025-01-02T03:04:05.000",
                "descriptions": [
                    {"lang": "en", "value": "A test description."}
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "baseScore": 7.5,
                                "baseSeverity": "HIGH",
                            }
                        }
                    ]
                },
            }
        }
    ]
}


def nvd_response(payload):
    response = Mock()
    response.json.return_value = payload
    response.raise_for_status.return_value = None
    return response


def test_external_lookup_returns_structured_result_and_records_full_query(
    tmp_path, monkeypatch
):
    request = Mock(return_value=nvd_response(NVD_RESPONSE))
    monkeypatch.setattr("iot_security.services.cve_service.requests.get", request)
    service = CVEService(enable_external=True, cache_path=tmp_path / "cve_cache.json")

    result = service.lookup("smart_tv", "Example Devices", "TV-SIM-1")

    expected_query = "smart_tv Example Devices TV-SIM-1"
    assert result["status"] == "ok"
    assert result["source"] == "NVD"
    assert result["query"] == expected_query
    assert result["queried_at"]
    assert result["records"][0]["cve_id"] == "CVE-2025-1234"
    request.assert_called_once_with(
        CVEService.BASE_URL,
        params={"keywordSearch": expected_query, "resultsPerPage": 3},
        timeout=3.0,
    )

    cache = json.loads((tmp_path / "cve_cache.json").read_text(encoding="utf-8"))
    cached_entry = cache["entries"][expected_query.casefold()]
    assert cache["version"] == 1
    assert cached_entry["cached_at"]


def test_successful_empty_nvd_response_is_no_matches_not_simulated(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        "iot_security.services.cve_service.requests.get",
        Mock(return_value=nvd_response({"vulnerabilities": []})),
    )
    service = CVEService(enable_external=True, cache_path=tmp_path / "cache.json")

    result = service.lookup("smart_tv", "Example Devices", "TV-SIM-1")

    assert result["status"] == "no_matches"
    assert result["source"] == "NVD"
    assert result["records"] == []


def test_malformed_nvd_response_shape_is_unavailable(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "iot_security.services.cve_service.requests.get",
        Mock(return_value=nvd_response({"vulnerabilities": "invalid"})),
    )
    service = CVEService(enable_external=True, cache_path=tmp_path / "cache.json")

    result = service.lookup("smart_tv", "Example Devices", "TV-SIM-1")

    assert result["status"] == "unavailable"
    assert result["source"] == "NVD"
    assert result["records"] == []


@pytest.mark.parametrize(
    "failure",
    [
        requests.Timeout("timeout"),
        requests.HTTPError("HTTP 500"),
        ValueError("malformed JSON"),
    ],
    ids=["timeout", "http-500", "malformed-json"],
)
def test_failed_nvd_query_without_cache_is_unavailable(
    tmp_path, monkeypatch, failure
):
    response = nvd_response({})
    if isinstance(failure, ValueError):
        response.json.side_effect = failure
        request = Mock(return_value=response)
    else:
        request = Mock(side_effect=failure)
    monkeypatch.setattr("iot_security.services.cve_service.requests.get", request)
    service = CVEService(enable_external=True, cache_path=tmp_path / "cache.json")

    result = service.lookup("smart_tv", "Example Devices", "TV-SIM-1")

    assert result["status"] == "unavailable"
    assert result["source"] == "NVD"
    assert result["records"] == []
    request.assert_called_once()


def test_failed_nvd_query_uses_versioned_cache_and_marks_source(tmp_path, monkeypatch):
    cache_path = tmp_path / "cve_cache.json"
    first_request = Mock(return_value=nvd_response(NVD_RESPONSE))
    monkeypatch.setattr("iot_security.services.cve_service.requests.get", first_request)
    service = CVEService(enable_external=True, cache_path=cache_path)
    service.lookup("smart_tv", "Example Devices", "TV-SIM-1")

    monkeypatch.setattr(
        "iot_security.services.cve_service.requests.get",
        Mock(side_effect=requests.Timeout("offline")),
    )
    cached_result = CVEService(
        enable_external=True,
        cache_path=cache_path,
    ).lookup("smart_tv", "Example Devices", "TV-SIM-1")

    assert cached_result["status"] == "unavailable"
    assert cached_result["source"] == "cache"
    assert cached_result["records"][0]["cve_id"] == "CVE-2025-1234"


def test_external_disabled_uses_simulated_fixture_without_network(monkeypatch):
    request = Mock(side_effect=AssertionError("network must not be used"))
    monkeypatch.setattr("iot_security.services.cve_service.requests.get", request)

    result = CVEService().lookup("smart_tv", "Example Devices", "TV-SIM-1")

    assert result["status"] == "simulated"
    assert result["source"] == "simulated_fixture"
    assert result["records"][0]["cve_id"].startswith("CVE-SIM-")
    request.assert_not_called()


def test_external_disabled_without_fixture_reports_disabled():
    result = CVEService().lookup("unknown_type", "Example Vendor", "Unknown Model")

    assert result["status"] == "disabled"
    assert result["source"] == "disabled"
    assert result["records"] == []


def test_simulated_references_can_be_disabled_for_evaluation():
    result = CVEService(include_simulated=False).lookup(
        "smart_tv",
        "Example Devices",
        "TV-SIM-1",
    )

    assert result["status"] == "disabled"
    assert result["records"] == []
