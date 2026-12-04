#!/usr/bin/env python3
"""Black-box validation tests for the ACME HW3 LOADER.

Expected project layout:
    HMWK3/
      data/network.json
      script/loader.py
      test/test_loader_validation.py

The tests use only the Python standard library. Each test writes a temporary
input file and a temporary output directory; the original network.json is
never modified.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any


TEST_DIR = Path(__file__).resolve().parent

# Find the project root even when this test file is nested in test/loader/.
def find_project_root() -> Path:
    for candidate in (TEST_DIR, *TEST_DIR.parents):
        if (candidate / "script" / "loader.py").is_file() and (candidate / "data" / "network.json").is_file():
            return candidate
        # Also support a flat layout where loader.py is in the project root.
        if (candidate / "loader.py").is_file() and (candidate / "data" / "network.json").is_file():
            return candidate
    raise FileNotFoundError(
        "Cannot locate project root. Expected script/loader.py and data/network.json "
        "(or loader.py and data/network.json). Set HW3_LOADER_PATH and HW3_NETWORK_JSON."
    )


PROJECT_ROOT = find_project_root()

# Optional overrides are useful if the project uses a different folder layout.
DEFAULT_LOADER = PROJECT_ROOT / "script" / "loader.py"
if not DEFAULT_LOADER.is_file():
    DEFAULT_LOADER = PROJECT_ROOT / "loader.py"

LOADER_PATH = Path(os.environ.get("HW3_LOADER_PATH", str(DEFAULT_LOADER))).resolve()
NETWORK_PATH = Path(
    os.environ.get("HW3_NETWORK_JSON", str(PROJECT_ROOT / "data" / "network.json"))
).resolve()


class LoaderValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not LOADER_PATH.is_file():
            raise FileNotFoundError(
                f"Cannot find loader.py at {LOADER_PATH}. "
                "Set HW3_LOADER_PATH or place loader.py in script/."
            )
        if not NETWORK_PATH.is_file():
            raise FileNotFoundError(
                f"Cannot find network.json at {NETWORK_PATH}. "
                "Set HW3_NETWORK_JSON or place network.json in data/."
            )
        with NETWORK_PATH.open("r", encoding="utf-8-sig") as handle:
            cls.valid_config: dict[str, Any] = json.load(handle)

    def run_loader(self, payload: Any = None, raw_text: str | None = None):
        """Run the real loader CLI against a temporary input file."""
        with tempfile.TemporaryDirectory(prefix="hw3_loader_test_") as tmp:
            tmp_path = Path(tmp)
            input_path = tmp_path / "test_network.json"
            output_path = tmp_path / "output"

            if raw_text is not None:
                input_path.write_text(raw_text, encoding="utf-8")
            else:
                input_path.write_text(
                    json.dumps(payload, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )

            command = [
                sys.executable,
                str(LOADER_PATH),
                "--input",
                str(input_path),
                "--output",
                str(output_path),
                "--no-render",
                "--no-visualizations",
            ]
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )

            report_path = output_path / "validation_report.json"
            report = None
            if report_path.is_file():
                report = json.loads(report_path.read_text(encoding="utf-8"))

            # Return copies of all evidence before TemporaryDirectory is removed.
            artifacts = {
                "report": report,
                "graph_model_exists": (output_path / "graph_model.json").exists(),
                "summary_exists": (output_path / "loader_summary.json").exists(),
            }
            return completed, artifacts

    def assert_rejected(self, payload: Any = None, raw_text: str | None = None,
                        expected_message: str | None = None) -> None:
        completed, artifacts = self.run_loader(payload=payload, raw_text=raw_text)
        combined_output = completed.stdout + completed.stderr

        self.assertNotEqual(
            completed.returncode, 0,
            msg="The malformed input was unexpectedly accepted.\n" + combined_output,
        )
        self.assertIn("ERROR", combined_output.upper(), msg=combined_output)
        self.assertIsNotNone(artifacts["report"], "A validation_report.json should be written")
        self.assertFalse(artifacts["graph_model_exists"], "Invalid input must not produce graph_model.json")
        self.assertFalse(artifacts["summary_exists"], "Invalid input must not produce loader_summary.json")

        if expected_message:
            self.assertIn(expected_message, combined_output, msg=combined_output)
            self.assertTrue(
                any(expected_message in error for error in artifacts["report"].get("errors", [])),
                msg=f"Expected error not present in validation_report.json: {artifacts['report']}",
            )

    def test_01_reference_network_is_accepted(self) -> None:
        completed, artifacts = self.run_loader(payload=self.valid_config)
        self.assertEqual(completed.returncode, 0, msg=completed.stdout + completed.stderr)
        self.assertTrue(artifacts["graph_model_exists"])
        self.assertTrue(artifacts["summary_exists"])
        self.assertTrue(artifacts["report"]["valid"])
        self.assertEqual(artifacts["report"]["errors"], [])

    def test_02_invalid_json_syntax_is_rejected(self) -> None:
        self.assert_rejected(
            raw_text='{"metadata": {"name": "ACME",}, "network": {}}',
        )
        completed, artifacts = self.run_loader(
            raw_text='{"metadata": {"name": "ACME",}, "network": {}}'
        )
        self.assertIn("Invalid JSON", completed.stderr)
        self.assertIn("line", completed.stderr)
        self.assertIn("column", completed.stderr)
        self.assertEqual(artifacts["report"]["errors_count"], 1)

    def test_03_json_root_must_be_an_object(self) -> None:
        self.assert_rejected(
            payload=["not", "an", "object"],
            expected_message="JSON root must be an object",
        )

    def test_04_required_root_key_must_exist(self) -> None:
        broken = copy.deepcopy(self.valid_config)
        del broken["goals"]
        self.assert_rejected(
            payload=broken,
            expected_message="missing required key 'goals'",
        )

    def test_05_network_collection_must_be_an_array(self) -> None:
        broken = copy.deepcopy(self.valid_config)
        broken["network"]["data_flows"] = {"F1": "not-an-array"}
        self.assert_rejected(
            payload=broken,
            expected_message="network.data_flows: must be an array",
        )

    def test_06_duplicate_zone_identifier_is_rejected(self) -> None:
        broken = copy.deepcopy(self.valid_config)
        broken["network"]["zones"].append(copy.deepcopy(broken["network"]["zones"][0]))
        self.assert_rejected(
            payload=broken,
            expected_message="duplicate zone id 'internet'",
        )

    def test_07_host_must_reference_an_existing_zone(self) -> None:
        broken = copy.deepcopy(self.valid_config)
        broken["network"]["hosts"][0]["zone"] = "unknown-zone"
        self.assert_rejected(
            payload=broken,
            expected_message="unknown zone 'unknown-zone'",
        )

    def test_08_firewall_rule_must_reference_a_valid_host(self) -> None:
        broken = copy.deepcopy(self.valid_config)
        broken["network"]["firewall_rules"][0]["dst_host"] = "H999"
        self.assert_rejected(
            payload=broken,
            expected_message="must be '*' or a known host ID; got 'H999'",
        )

    def test_09_firewall_port_must_be_in_valid_range(self) -> None:
        broken = copy.deepcopy(self.valid_config)
        broken["network"]["firewall_rules"][0]["ports"] = [70000]
        self.assert_rejected(
            payload=broken,
            expected_message="must be an integer between 1 and 65535",
        )

    def test_10_trust_relation_must_reference_known_hosts(self) -> None:
        broken = copy.deepcopy(self.valid_config)
        broken["network"]["trust_relations"][0]["to_host"] = "H999"
        self.assert_rejected(
            payload=broken,
            expected_message="unknown host 'H999'",
        )

    def test_11_data_flow_endpoint_must_be_known_or_external(self) -> None:
        broken = copy.deepcopy(self.valid_config)
        broken["network"]["data_flows"][0]["dst"] = "H999"
        self.assert_rejected(
            payload=broken,
            expected_message="unknown host 'H999'; external endpoints must use the 'ext-' prefix",
        )

    def test_12_patch_mitigation_must_reference_declared_cve(self) -> None:
        broken = copy.deepcopy(self.valid_config)
        patch = next(item for item in broken["mitigations"] if item["type"] == "patch")
        patch["targets"][0][1] = "CVE-2099-99999"
        self.assert_rejected(
            payload=broken,
            expected_message="is not declared on host",
        )

    def test_13_metadata_host_count_mismatch_is_a_warning_not_an_error(self) -> None:
        broken = copy.deepcopy(self.valid_config)
        broken["metadata"]["hosts"] = len(broken["network"]["hosts"]) - 1
        completed, artifacts = self.run_loader(payload=broken)
        self.assertEqual(completed.returncode, 0, msg=completed.stdout + completed.stderr)
        self.assertTrue(artifacts["report"]["valid"])
        self.assertEqual(artifacts["report"]["errors"], [])
        self.assertTrue(
            any("declares" in warning and "host objects were found" in warning
                for warning in artifacts["report"]["warnings"]),
            msg=f"Expected host-count warning: {artifacts['report']}",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
