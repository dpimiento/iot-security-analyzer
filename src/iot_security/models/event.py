"""A synthetic event associated with an inventoried device."""

from dataclasses import dataclass

@dataclass(frozen=True)
class Event:
    """One simulated observation; it does not represent captured traffic."""
    device_id: str
    event_type: str
    count: int = 1
    details: str = ""

    def __post_init__(self) -> None:
        for field_name in ("device_id", "event_type"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} must be a non-empty string")
        if isinstance(self.count, bool) or not isinstance(self.count, int) or self.count < 1:
            raise ValueError("count must be a positive integer")
        if not isinstance(self.details, str):
            raise ValueError("details must be a string")
