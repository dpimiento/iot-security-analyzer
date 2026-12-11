import json
from collections import Counter
from pathlib import Path
from iot_security.models import Device, Event
def load_scenario(path: str | Path) -> tuple[list[Device], list[Event]]:
 payload = json.loads(Path(path).read_text(encoding="utf-8"))
 devices = [Device.from_dict(d) for d in payload["devices"]]
 device_ids = [device.id for device in devices]
 duplicates = sorted(device_id for device_id, count in Counter(device_ids).items() if count > 1)
 if duplicates:
  raise ValueError(f"Scenario contains duplicate device_id values: {', '.join(duplicates)}")
 events = [Event(**event) for event in payload["events"]]
 return devices, events
