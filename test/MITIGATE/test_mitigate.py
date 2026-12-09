#!/usr/bin/env python3
"""Tests for the ACME HW3 MITIGATE step."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = ROOT / "script"
sys.path.insert(0, str(SCRIPT_DIR))

import MITIGATE  # noqa: E402


class MitigateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        required = [ROOT / "data/network.json", ROOT / "output/attack_graph/attack_graph.json"]
        missing = [str(p) for p in required if not p.exists()]
        if missing:
            raise unittest.SkipTest("Integration inputs missing: " + ", ".join(missing))
        cls.network = MITIGATE.load_json(required[0])
        cls.graph = MITIGATE.load_json(required[1])
        cls.effects = MITIGATE.mitigation_effects(cls.network, cls.graph)
        cls.path_rows, cls.candidates, cls.candidate_bits, cls.indexes = MITIGATE._build_path_effect_index(
            cls.network, cls.graph, cls.effects
        )
        cls.mitigation_by_id = {m["id"]: m for m in cls.network["mitigations"]}

    def test_total_mitigation_cost_matches_json(self):
        self.assertEqual(sum(m["cost"] for m in self.network["mitigations"]),
                         self.network["total_mitigation_cost"])
        self.assertEqual(self.network["total_mitigation_cost"], 246700)

    def test_assignment_budgets_are_30_and_60_percent(self):
        total = self.network["total_mitigation_cost"]
        self.assertEqual(round(total * 0.30), 74010)
        self.assertEqual(round(total * 0.60), 148020)

    def test_patch_mitigation_matches_exact_host_and_cve(self):
        self.assertGreater(self.effects["M07"]["affected_edge_count"], 0)
        self.assertTrue(all(
            next(e for e in MITIGATE.all_edges(self.graph) if e["id"] == eid).get("target_host") == "H13"
            for eid in self.effects["M07"]["affected_edge_ids"]
        ))

    def test_block_flow_mitigation_resolves_zone_selectors(self):
        self.assertGreater(self.effects["M11"]["affected_edge_count"], 0)
        self.assertGreater(self.effects["M10"]["affected_edge_count"], 0)

    def test_remove_trust_control_does_not_silently_remove_t8(self):
        edges = {e["id"]: e for e in MITIGATE.all_edges(self.graph)}
        self.assertNotIn("T8", self.mitigation_by_id["M12"].get("trusts", []))
        self.assertNotIn("A0005", self.effects["M12"]["affected_edge_ids"])
        self.assertEqual(edges["A0005"].get("trust_id"), "T8")

    def test_fix_misconfiguration_control_matches_mc2(self):
        self.assertGreater(self.effects["M17"]["affected_edge_count"], 0)
        for eid in self.effects["M17"]["affected_edge_ids"]:
            edge = next(e for e in MITIGATE.all_edges(self.graph) if e["id"] == eid)
            self.assertEqual(edge.get("misconfiguration_id"), "MC2")

    def test_m14_scope_ambiguity_is_documented(self):
        m14 = next(m for m in self.network["mitigations"] if m["id"] == "M14")
        self.assertEqual(m14.get("scope"), "all-hosts")
        self.assertIn("all servers", m14.get("name", "").casefold())

    def test_m14_scales_time_and_likelihood_on_covered_paths(self):
        baseline = MITIGATE.evaluate_subset(self.path_rows, [], self.effects, self.network)
        after = MITIGATE.evaluate_subset(self.path_rows, ["M14"], self.effects, self.network)
        affected_before = {r["path_id"]: r for r in baseline["path_results"]}
        affected_after = [r for r in after["path_results"] if r["m14_applied"]]
        self.assertTrue(affected_after)
        sample = affected_after[0]
        original = affected_before[sample["path_id"]]
        self.assertLess(sample["residual_likelihood"], original["residual_likelihood"])
        self.assertGreater(sample["residual_mtao_hours"], original["baseline_mtao_hours"])

    def test_m18_detection_only_has_no_quantified_risk_effect(self):
        before = MITIGATE.evaluate_subset(self.path_rows, [], self.effects, self.network)
        after = MITIGATE.evaluate_subset(self.path_rows, ["M18"], self.effects, self.network)
        self.assertEqual(before["aggregate_residual_path_risk"], after["aggregate_residual_path_risk"])
        self.assertEqual(before["surviving_paths"], after["surviving_paths"])
        self.assertEqual(self.effects["M18"]["effect_kind"], "detection_only")

    def test_manual_subset_recomputes_paths_and_cost(self):
        result = MITIGATE.apply_any_subset(self.network, self.graph, ["M01", "M07"])
        self.assertEqual(result["spent_eur"], 7000)
        self.assertLess(result["surviving_paths"], len(self.graph["attack_paths"]))
        self.assertIn("goal_results", result)

    def test_manual_subset_rejects_unknown_control(self):
        with self.assertRaises(ValueError):
            MITIGATE.apply_any_subset(self.network, self.graph, ["M99"])

    def test_manual_subset_rejects_budget_overrun(self):
        with self.assertRaises(ValueError):
            MITIGATE.apply_any_subset(self.network, self.graph, ["M01", "M06"], budget_eur=1000)

    def test_greedy_respects_30_percent_budget(self):
        effects = self.effects
        candidates = self.candidates
        result = MITIGATE.greedy_optimize(self.path_rows, candidates, self.mitigation_by_id,
                                           effects, self.network, 74010)
        self.assertLessEqual(result["spent_eur"], 74010)
        self.assertGreater(result["objective_risk"], -0.001)

    def test_exact_respects_30_percent_budget_and_enumerates_subsets(self):
        result = MITIGATE.exact_optimize(
            self.candidates, self.mitigation_by_id, self.candidate_bits, self.indexes["groups"],
            self.indexes["scale_id"], self.indexes["scale_factor"], 74010
        )
        self.assertLessEqual(result["spent_eur"], 74010)
        self.assertEqual(result["subsets_considered"], 1 << len(self.candidates))
        self.assertGreater(result["feasible_subsets"], 0)

    def test_exact_is_not_worse_than_greedy_for_same_budget(self):
        greedy = MITIGATE.greedy_optimize(self.path_rows, self.candidates, self.mitigation_by_id,
                                           self.effects, self.network, 74010)
        exact = MITIGATE.exact_optimize(
            self.candidates, self.mitigation_by_id, self.candidate_bits, self.indexes["groups"],
            self.indexes["scale_id"], self.indexes["scale_factor"], 74010
        )
        self.assertLessEqual(exact["objective_risk"], greedy["objective_risk"] + 1e-8)

    def test_goal_summary_reports_baseline_and_residual_risk(self):
        baseline = MITIGATE.evaluate_subset(self.path_rows, [], self.effects, self.network)
        after = MITIGATE.evaluate_subset(self.path_rows, ["M01", "M06", "M07", "M17"], self.effects, self.network)
        self.assertEqual({r["goal_id"] for r in baseline["goal_results"]}, {"G1", "G2", "G3"})
        self.assertEqual(sum(r["surviving_paths"] for r in after["goal_results"]), after["surviving_paths"])

    def test_critical_edge_is_counted_by_distinct_paths(self):
        edge_rows, _ = MITIGATE._critical_edge_rows(self.graph)
        self.assertEqual(edge_rows[0]["edge_id"], "A0005")
        self.assertEqual(edge_rows[0]["paths_broken_if_removed"], 153)

    def test_critical_vulnerability_counts_paths_across_all_edges(self):
        _, vuln_rows = MITIGATE._critical_edge_rows(self.graph)
        critical = next(r for r in vuln_rows if r["cve"] == "CVE-2020-1472" and r["target_host"] == "H13")
        self.assertEqual(critical["paths_broken_if_all_edges_removed"], 208)

    def test_cvss_reference_shows_high_score_with_zero_goal_path_relevance(self):
        cvss_path = ROOT / "data/cvss_reference.csv"
        if not cvss_path.exists():
            self.skipTest("CVSS reference CSV not installed")
        rows = MITIGATE.read_csv(cvss_path)
        vuln_rows = MITIGATE._critical_edge_rows(self.graph)[1]
        comp = MITIGATE._cvss_comparison_rows(rows, vuln_rows, self.network)
        log4shell = next(r for r in comp if r["cve"] == "CVE-2021-44228")
        self.assertEqual(float(log4shell["cvss_base_score"]), 10.0)
        self.assertEqual(int(log4shell["goal_paths_affected"]), 0)

    def test_task2_threats_receive_treatment_recommendations(self):
        threat_path = ROOT / "output/stride/threat_table.csv"
        if not threat_path.exists():
            self.skipTest("Task 2 STRIDE threat table not installed")
        threats = MITIGATE.read_csv(threat_path)
        portfolios = [{"strategy": "TEST", "budget_percent": 30, "selected_ids": ["M01", "M06", "M07", "M17"]}]
        rows = MITIGATE._threat_coverage_rows(threats, self.network, self.graph, portfolios)
        self.assertEqual(len(rows), len(threats))
        self.assertTrue(all(r["recommended_treatment"] in {"REDUCE", "ACCEPT", "TRANSFER", "AVOID"} for r in rows))
        self.assertTrue(any(r["coverage_status"] == "NO_DIRECT_PREVENTIVE_CONTROL" for r in rows))
        repudiation = next(r for r in rows if r["stride_category"] == "Repudiation")
        self.assertNotEqual(repudiation["coverage_status"], "DIRECT_PREVENTIVE_CONTROL_SELECTED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
