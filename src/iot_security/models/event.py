"""A synthetic event associated with an inventoried device."""

from dataclasses import dataclass
from datetime import datetime

@dataclass(frozen=True)
class Event:
    """One simulated observation; it does not represent captured traffic."""
    device_id: str
    event_type: str
    count: int = 1
    details: str = ""
    source: str = ""
    destination: str = ""
    timestamp: str = ""

    def __post_init__(self) -> None:
        for field_name in ("device_id", "event_type"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must be a non-empty string")
        if isinstance(self.count, bool) or not isinstance(self.count, int) or self.count < 1:
            raise ValueError("count must be a positive integer")
        if not isinstance(self.details, str):
            raise ValueError("details must be a string")
        for field_name in ("source", "destination", "timestamp"):
            value = getattr(self, field_name)
            if not isinstance(value, str):
                raise ValueError(f"{field_name} must be a string")
            if value and not value.strip():
                raise ValueError(f"{field_name} must be empty or a non-empty string")
        if self.timestamp:
            try:
                datetime.fromisoformat(self.timestamp.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("timestamp must be an ISO 8601 datetime") from exc
