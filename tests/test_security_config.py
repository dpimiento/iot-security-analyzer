import json

from iot_security.services.security_config import is_version_older, load_security_config


def test_numeric_firmware_versions_compare_components_not_text():
    assert is_version_older("2.9.0", "2.10.0")
    assert not is_version_older("2.10.0", "2.9.0")
    assert not is_version_older("2.9", "2.9.0")


def test_security_config_loads_product_references_and_authorized_sources(tmp_path):
    path = tmp_path / "security_rules.json"
    path.write_text(
        json.dumps({
            "firmware_reference_versions": [
                {"vendor": "Example Devices", "model": "TV-SIM-1", "version": "2.10.0"}
            ],
            "authorized_sources": ["192.0.2.1"],
        }),
        encoding="utf-8",
    )

    config = load_security_config(path)

    assert config.firmware_reference_versions == {
        ("example devices", "tv-sim-1"): "2.10.0"
    }
    assert config.authorized_sources == frozenset({"192.0.2.1"})
    assert config.login_failed_threshold == 5
