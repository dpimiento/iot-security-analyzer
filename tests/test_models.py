"""Basic validation tests for the Stage 1 data models."""

import pytest

from iot_security.models import Device, Event, Vulnerability


def test_device_builds_from_json_like_mapping():
    device = Device.from_dict({
        "id": "tv-lab-01", "name": "Smart TV", "device_type": "smart_tv",
        "vendor": "Example", "model": "TV-SIM-1", "firmware_version": "1.0",
        "uses_default_password": False, "network_segment": "iot",
        "last_update_days": 4, "protocols": ["IEEE 802.11 Wi-Fi"],
        "ip_address": "192.0.2.20", "services": ["HTTP", "Telnet"],
    })
    assert device.protocols == ("IEEE 802.11 Wi-Fi",)
    assert device.ip_address == "192.0.2.20"
    assert device.services == ("HTTP", "Telnet")


@pytest.mark.parametrize("updates", [
    {"id": " "}, {"last_update_days": -1}, {"last_update_days": True},
    {"uses_default_password": "false"}, {"protocols": (" ",)},
    {"services": (" ",)}, {"ip_address": None},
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


def test_event_accepts_simulated_connection_metadata_and_validates_timestamp():
    event = Event(
        "tv-1",
        "connection",
        source="203.0.113.10",
        destination="192.0.2.20",
        timestamp="2026-01-02T03:04:05Z",
    )
    assert event.source == "203.0.113.10"
    assert event.destination == "192.0.2.20"
    assert event.timestamp == "2026-01-02T03:04:05Z"
    with pytest.raises(ValueError, match="ISO 8601"):
        Event("tv-1", "connection", timestamp="not-a-timestamp")


def test_vulnerability_accepts_simulated_fixture_and_bounds_score():
    item = Vulnerability("CVE-SIM-0001", "Synthetic issue", "high", 7.5)
    assert item.source == "simulated-fallback"
    with pytest.raises(ValueError):
        Vulnerability("CVE-SIM-0002", "Synthetic issue", "high", 10.1)
    with pytest.raises(ValueError):
        Vulnerability("CVE-SIM-0003", "Synthetic issue", "extreme", 8.0)
