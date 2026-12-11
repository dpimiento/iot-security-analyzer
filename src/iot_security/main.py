import argparse
import json
from pathlib import Path
from iot_security.agents import AuditorAgent, MonitorAgent, AnalystAgent
from iot_security.simulation.network import load_scenario
from iot_security.services.cve_service import CVEService
def run_assessment(scenario_path: str | Path, enable_external_cve: bool = False) -> dict:
 devices, events = load_scenario(scenario_path)
 findings = AuditorAgent().assess(devices) + MonitorAgent().assess(events)
 return AnalystAgent(CVEService(enable_external=enable_external_cve)).analyze(findings, devices, events)
def main() -> None:
 default_path = Path(__file__).parents[2] / "data" / "simulated_scenario.json"
 parser = argparse.ArgumentParser(description="Assess a local simulated IoT scenario")
 parser.add_argument("--scenario", default=str(default_path)); parser.add_argument("--external-cve", action="store_true", help="opt in to public NVD query; requires Internet")
 args = parser.parse_args(); print(json.dumps(run_assessment(args.scenario, args.external_cve), indent=2, ensure_ascii=False))
if __name__ == "__main__": main()
