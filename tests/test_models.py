"""Basic validation tests for the Stage 1 data models."""

import pytest

from iot_security.models import Device, Event, Vulnerability


def test_device_builds_from_json_like_mapping():
    device = Device.from_dict({
        "id": "tv-lab-01", "name": "Smart TV", "device_type": "smart_tv",
        "vendor": "Example", "model": "TV-SIM-1", "firmware_version": "1.0",
        "uses_default_password": False, "network_segment": "iot",
        "last_update_days": 4, "protocols": ["IEEE 802.11 Wi-Fi"],
    })
    assert device.protocols == ("IEEE 802.11 Wi-Fi",)


@pytest.mark.parametrize("updates", [
    {"id": " "}, {"last_update_days": -1}, {"last_update_days": True},
    {"uses_default_password": "false"}, {"protocols": (" ",)},
])
def test_device_rejects_invalid_values(updates):
    data = {
        "id": "tv-1", "name": "TV", "device_type": "smart_tv", "vendor": "Example",
        "model": "TV-SIM-1", "firmware_version": "1.0", "uses_default_password": False,
        "network_segment": "iot", "last_update_days": 1, "protocols": (),
    }
    data.update(updates)
    with pytest.raises(ValueError):
        Device(**data)


def test_event_requires_nonempty_identity_and_positive_count():
    assert Event("tv-1", "login_failed", count=1).count == 1
    with pytest.raises(ValueError):
        Event("tv-1", "login_failed", count=0)
    with pytest.raises(ValueError):
        Event(" ", "login_failed")


def test_vulnerability_accepts_simulated_fixture_and_bounds_score():
    item = Vulnerability("CVE-SIM-0001", "Synthetic issue", "high", 7.5)
    assert item.source == "simulated-fallback"
    with pytest.raises(ValueError):
        Vulnerability("CVE-SIM-0002", "Synthetic issue", "high", 10.1)
    with pytest.raises(ValueError):
        Vulnerability("CVE-SIM-0003", "Synthetic issue", "extreme", 8.0)
