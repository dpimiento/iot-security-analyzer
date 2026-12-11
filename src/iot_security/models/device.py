"""Typed representation of one device in a simulated IoT network."""

from dataclasses import dataclass
from typing import Any, Mapping

@dataclass(frozen=True)
class Device:
    """Inventory record; values describe a lab fixture, not a live host."""
    id: str
    name: str
    device_type: str
    vendor: str
    model: str
    firmware_version: str
    uses_default_password: bool
    network_segment: str
    last_update_days: int
    protocols: tuple[str, ...] = ()
    ip_address: str = ""
    services: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        required = ("id", "name", "device_type", "vendor", "model", "firmware_version", "network_segment")
        for field_name in required:
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must be a non-empty string")
        if not isinstance(self.uses_default_password, bool):
            raise ValueError("uses_default_password must be a boolean")
        if isinstance(self.last_update_days, bool) or not isinstance(self.last_update_days, int) or self.last_update_days < 0:
            raise ValueError("last_update_days must be a non-negative integer")
        if not isinstance(self.ip_address, str):
            raise ValueError("ip_address must be a string")
        if self.ip_address and not self.ip_address.strip():
            raise ValueError("ip_address must be empty or a non-empty string")
        if not isinstance(self.protocols, tuple) or any(not isinstance(item, str) or not item.strip() for item in self.protocols):
            raise ValueError("protocols must be a tuple of non-empty strings")
        if not isinstance(self.services, tuple) or any(not isinstance(item, str) or not item.strip() for item in self.services):
            raise ValueError("services must be a tuple of non-empty strings")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Device":
        """Build a device from a JSON-like mapping, normalizing protocols."""
        values = dict(data)
        protocols = values.get("protocols", ())
        if not isinstance(protocols, (list, tuple)):
            raise ValueError("protocols must be a list or tuple")
        values["protocols"] = tuple(protocols)
        services = values.get("services", ())
        if not isinstance(services, (list, tuple)):
            raise ValueError("services must be a list or tuple")
        values["services"] = tuple(services)
        return cls(**values)
