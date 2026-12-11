from pathlib import Path
from iot_security.simulation.network import load_scenario
from iot_security.main import run_assessment
def test_fixture_has_four_simulated_device_types():
 path=Path(__file__).parents[1]/"data"/"simulated_scenario.json"; devices, events=load_scenario(path)
 assert {d.device_type for d in devices} == {"smart_tv", "smartwatch", "ip_camera", "sensor"}; assert events and run_assessment(path)["total_findings"] > 0
