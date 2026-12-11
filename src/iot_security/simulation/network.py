import json
from pathlib import Path
from iot_security.models import Device, Event
def load_scenario(path: str | Path) -> tuple[list[Device], list[Event]]:
 payload = json.loads(Path(path).read_text(encoding="utf-8"))
 return [Device.from_dict(d) for d in payload["devices"]], [Event(**e) for e in payload["events"]]
