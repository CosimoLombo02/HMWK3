#!/usr/bin/env python3
"""Run LOADER against deliberately invalid network.json variants.

This is a black-box demonstration: it invokes the actual loader.py executable,
prints the real terminal diagnostics, checks the process exit code, and checks
validation_report.json. The original data/network.json is never modified.

Project layout expected:
    HMWK3/
      data/network.json
      script/loader.py
      test/loader/run_loader_error_demo.py

Run from the project root:
    python test/loader/run_loader_error_demo.py

Or from HMWK3/test:
    python loader/run_loader_error_demo.py

Keep generated inputs/reports for inspection:
    python test/loader/run_loader_error_demo.py --keep-artifacts
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


SCRIPT_DIR = Path(__file__).resolve().parent


def find_project_root() -> Path:
    """Find HMWK3 by locating script/loader.py and data/network.json."""
    for candidate in (SCRIPT_DIR, *SCRIPT_DIR.parents):
        if (candidate / "script" / "loader.py").is_file() and (candidate / "data" / "network.json").is_file():
            return candidate
        # Support tests placed inside a project that keeps loader.py at root.
        if (candidate / "loader.py").is_file() and (candidate / "data" / "network.json").is_file():
            return candidate
    raise FileNotFoundError(
        "Cannot locate the project root. Expected data/network.json and "
        "script/loader.py (or loader.py at the project root)."
    )


PROJECT_ROOT = find_project_root()
LOADER_PATH = Path(os.environ.get("HW3_LOADER_PATH", PROJECT_ROOT / "script" / "loader.py")).resolve()
NETWORK_PATH = Path(os.environ.get("HW3_NETWORK_JSON", PROJECT_ROOT / "data" / "network.json")).resolve()


@dataclass(frozen=True)
class Scenario:
    name: str
    expected_text: str
    mutate: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    raw_text: str | None = None
    should_reject: bool = True


def mutate_missing_goals(data: dict[str, Any]) -> dict[str, Any]:
    del data["goals"]
    return data


def mutate_unknown_zone(data: dict[str, Any]) -> dict[str, Any]:
    data["network"]["hosts"][0]["zone"] = "unknown-zone"
    return data


def mutate_bad_firewall_port(data: dict[str, Any]) -> dict[str, Any]:
    data["network"]["firewall_rules"][0]["ports"] = [70000]
    return data


def mutate_unknown_trust_host(data: dict[str, Any]) -> dict[str, Any]:
    data["network"]["trust_relations"][0]["to_host"] = "H999"
    return data


def mutate_unknown_flow_endpoint(data: dict[str, Any]) -> dict[str, Any]:
    data["network"]["data_flows"][0]["dst"] = "H999"
    return data


def mutate_metadata_host_count(data: dict[str, Any]) -> dict[str, Any]:
    # This is intentionally a non-fatal inconsistency: it should warn, not fail.
    data["metadata"]["hosts"] = len(data["network"]["hosts"]) - 1
    return data


SCENARIOS: list[Scenario] = [
    Scenario(
        name="Invalid JSON syntax (trailing comma)",
        expected_text="Invalid JSON",
        raw_text='{"metadata": {"name": "ACME",}, "network": {}}',
    ),
    Scenario(
        name="Missing mandatory root key: goals",
        expected_text="missing required key 'goals'",
        mutate=mutate_missing_goals,
    ),
    Scenario(
        name="Host references an unknown zone",
        expected_text="unknown zone 'unknown-zone'",
        mutate=mutate_unknown_zone,
    ),
    Scenario(
        name="Firewall port outside the valid range",
        expected_text="must be an integer between 1 and 65535",
        mutate=mutate_bad_firewall_port,
    ),
    Scenario(
        name="Trust relation references an unknown host",
        expected_text="unknown host 'H999'",
        mutate=mutate_unknown_trust_host,
    ),
    Scenario(
        name="Data flow references an unknown endpoint",
        expected_text="unknown host 'H999'",
        mutate=mutate_unknown_flow_endpoint,
    ),
    Scenario(
        name="Metadata host-count mismatch (warning only)",
        expected_text="declares",
        mutate=mutate_metadata_host_count,
        should_reject=False,
    ),
]


def write_scenario_input(scenario: Scenario, base_config: dict[str, Any], case_dir: Path) -> Path:
    input_path = case_dir / "network_test.json"
    if scenario.raw_text is not None:
        input_path.write_text(scenario.raw_text, encoding="utf-8")
    else:
        config = copy.deepcopy(base_config)
        assert scenario.mutate is not None
        config = scenario.mutate(config)
        input_path.write_text(json.dumps(config, indent=2, ensure_ascii=False), encoding="utf-8")
    return input_path


def run_one(scenario: Scenario, base_config: dict[str, Any], case_dir: Path) -> bool:
    case_dir.mkdir(parents=True, exist_ok=True)
    input_path = write_scenario_input(scenario, base_config, case_dir)
    output_dir = case_dir / "loader_output"

    command = [
        sys.executable,
        str(LOADER_PATH),
        "--input", str(input_path),
        "--output", str(output_dir),
        "--no-render",
        "--no-visualizations",
    ]

    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
        timeout=90,
    )
    combined_output = "\n".join(part for part in (completed.stdout.strip(), completed.stderr.strip()) if part)

    report_path = output_dir / "validation_report.json"
    report: dict[str, Any] | None = None
    if report_path.is_file():
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            report = None

    graph_exists = (output_dir / "graph_model.json").exists()
    summary_exists = (output_dir / "loader_summary.json").exists()

    print("\n" + "=" * 88)
    print(f"CASE: {scenario.name}")
    print("COMMAND:")
    print("  " + " ".join(command))
    print("\nLOADER OUTPUT:")
    print(combined_output if combined_output else "  <no stdout/stderr>")
    print(f"\nEXIT CODE: {completed.returncode}")

    if report is not None:
        print("VALIDATION REPORT:")
        print(f"  valid:          {report.get('valid')}")
        print(f"  errors_count:   {report.get('errors_count')}")
        print(f"  warnings_count: {report.get('warnings_count')}")
        for error in report.get("errors", []):
            print(f"  error: {error}")
        for warning in report.get("warnings", []):
            print(f"  warning: {warning}")
    else:
        print("VALIDATION REPORT: <missing or unreadable>")

    expected_text_found = scenario.expected_text.lower() in combined_output.lower()
    report_valid = bool(report and report.get("valid") is True)
    report_has_errors = bool(report and report.get("errors_count", 0) > 0)

    if scenario.should_reject:
        passed = (
            completed.returncode != 0
            and expected_text_found
            and report is not None
            and report_valid is False
            and report_has_errors
            and not graph_exists
            and not summary_exists
        )
        print(f"GRAPH MODEL GENERATED: {graph_exists}")
        print(f"LOADER SUMMARY GENERATED: {summary_exists}")
        print("CHECK: " + ("PASS — invalid input rejected with a diagnostic." if passed else "FAIL — rejection behavior was not as expected."))
    else:
        passed = (
            completed.returncode == 0
            and expected_text_found
            and report is not None
            and report_valid is True
            and report.get("warnings_count", 0) > 0
            and graph_exists
            and summary_exists
        )
        print(f"GRAPH MODEL GENERATED: {graph_exists}")
        print(f"LOADER SUMMARY GENERATED: {summary_exists}")
        print("CHECK: " + ("PASS — non-fatal inconsistency accepted with a warning." if passed else "FAIL — warning behavior was not as expected."))

    return passed


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Demonstrate the actual error messages produced by LOADER for malformed network.json inputs."
    )
    parser.add_argument(
        "--keep-artifacts",
        action="store_true",
        help="Keep generated invalid JSON files and validation reports under test/loader/loader_error_demo_artifacts.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not LOADER_PATH.is_file():
        print(f"ERROR: loader.py not found: {LOADER_PATH}", file=sys.stderr)
        return 2
    if not NETWORK_PATH.is_file():
        print(f"ERROR: network.json not found: {NETWORK_PATH}", file=sys.stderr)
        return 2

    try:
        base_config = json.loads(NETWORK_PATH.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read the reference network.json: {exc}", file=sys.stderr)
        return 2

    print("ACME HW3 — LOADER ERROR MESSAGE DEMONSTRATION")
    print(f"Project root: {PROJECT_ROOT}")
    print(f"LOADER:       {LOADER_PATH}")
    print(f"Reference:    {NETWORK_PATH}")
    print("The original network.json will NOT be modified.")

    if args.keep_artifacts:
        artifacts_root = SCRIPT_DIR / "loader_error_demo_artifacts"
        artifacts_root.mkdir(parents=True, exist_ok=True)
        print(f"Generated test inputs and reports will be saved in: {artifacts_root}")
        passed_results = []
        for index, scenario in enumerate(SCENARIOS, start=1):
            case_dir = artifacts_root / f"case_{index:02d}"
            passed_results.append(run_one(scenario, base_config, case_dir))
    else:
        with tempfile.TemporaryDirectory(prefix="acme_loader_error_demo_") as tmp:
            root = Path(tmp)
            passed_results = [
                run_one(scenario, base_config, root / f"case_{index:02d}")
                for index, scenario in enumerate(SCENARIOS, start=1)
            ]

    passed_count = sum(passed_results)
    total_count = len(passed_results)
    print("\n" + "=" * 88)
    print(f"DEMONSTRATION RESULT: {passed_count}/{total_count} scenarios behaved as expected.")
    if passed_count == total_count:
        print("SUCCESS: LOADER prints diagnostics and rejects malformed inputs as expected.")
        return 0
    print("FAILURE: Review the failed scenario(s) above.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
