"""Read-only access to the most recent evaluation output."""

import json
from pathlib import Path
from typing import Any


def load_latest_evaluation_results(
    results_root: str | Path,
) -> dict[str, Any] | None:
    root = Path(results_root)
    if not root.is_dir():
        return None
    result_dirs = sorted(
        (
            path
            for path in root.iterdir()
            if path.is_dir() and (path / "metrics.json").is_file()
        ),
        key=lambda path: path.name,
    )
    if not result_dirs:
        return None

    latest = result_dirs[-1]
    metrics = json.loads((latest / "metrics.json").read_text(encoding="utf-8"))
    if not isinstance(metrics, dict):
        raise ValueError(f"Evaluation metrics must be a JSON object: {latest}")
    info_path = latest / "run_info.json"
    run_info = json.loads(info_path.read_text(encoding="utf-8")) if info_path.is_file() else {}
    if not isinstance(run_info, dict):
        raise ValueError(f"Evaluation run info must be a JSON object: {info_path}")
    return {
        "directory": latest,
        "metrics": metrics,
        "run_info": run_info,
    }
