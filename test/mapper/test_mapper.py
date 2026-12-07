import json
import os
import sys
import tempfile
import unittest
import pandas as pd

# Add project root to sys.path so 'script.mapper' can be imported cleanly
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, PROJECT_ROOT)

from script.mapper import run_mapper, DEFAULT_NETWORK_FILE, OUTPUT_DIR


class TestMapperSanityAndValidation(unittest.TestCase):
    """Sanity checks and malformed input tests for Task 3 (MAPPER)."""

    def test_01_missing_network_file_raises_error(self):
        """Ensure missing input file raises a clear FileNotFoundError."""
        fake_path = os.path.join(PROJECT_ROOT, "data", "non_existent_network.json")
        with self.assertRaises(FileNotFoundError):
            run_mapper(network_path=fake_path)

    def test_02_malformed_json_syntax_raises_error(self):
        """Ensure syntactically broken JSON is rejected with JSONDecodeError."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as tmp:
            tmp.write('{ "network": { "hosts": [ INVALID_JSON }')
            tmp_path = tmp.name

        try:
            with self.assertRaises(json.JSONDecodeError):
                run_mapper(network_path=tmp_path)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def test_03_missing_required_schema_keys_raises_error(self):
        """Ensure JSON missing 'network' or 'hosts' keys fails explicitly."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as tmp:
            json.dump({"metadata": {"name": "Incomplete Schema"}}, tmp)
            tmp_path = tmp.name

        try:
            with self.assertRaises(KeyError):
                run_mapper(network_path=tmp_path)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

    def test_04_valid_network_execution_and_outputs(self):
        """Verify end-to-end execution on data/network.json and check output artifacts."""
        self.assertTrue(
            os.path.exists(DEFAULT_NETWORK_FILE),
            f"Default network file missing at {DEFAULT_NETWORK_FILE}"
        )

        # Run mapper on the official scenario
        run_mapper(network_path=DEFAULT_NETWORK_FILE)

        csv_path = os.path.join(OUTPUT_DIR, "mapping_table.csv")
        heatmap_path = os.path.join(OUTPUT_DIR, "attack_tactic_heatmap.png")

        # 1. Verify output files exist and are non-empty
        self.assertTrue(os.path.exists(csv_path), "mapping_table.csv was not generated.")
        self.assertTrue(os.path.exists(heatmap_path), "attack_tactic_heatmap.png was not generated.")
        self.assertGreater(os.path.getsize(heatmap_path), 0, "Heatmap PNG is empty.")

        # 2. Verify CSV structure and completeness (22 unique CVEs + 2 misconfigurations = 24 rows)
        df = pd.read_csv(csv_path)
        expected_columns = {
            "ID", "Type", "Hosts", "CWE", "CAPEC",
            "ATTACK_Techniques", "ATTACK_Tactics", "STRIDE", "Status"
        }
        self.assertTrue(expected_columns.issubset(set(df.columns)), "Missing expected columns in CSV.")

        cve_rows = df[df["Type"] == "CVE"]
        mc_rows = df[df["Type"] == "Misconfiguration"]

        self.assertEqual(len(cve_rows), 22, "Expected all 22 unique CVEs to be retained (not dropped).")
        self.assertEqual(len(mc_rows), 2, "Expected 2 non-CVE misconfigurations (MC1, MC2).")

        # 3. Ensure unmapped entries are explicitly labeled rather than null/dropped
        self.assertFalse(df["Status"].isna().any(), "Status column contains NaN values.")
        self.assertFalse(df["ATTACK_Techniques"].isna().any(), "ATTACK_Techniques contains NaN values.")


if __name__ == "__main__":
    unittest.main(verbosity=2)
