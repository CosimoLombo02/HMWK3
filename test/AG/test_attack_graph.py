import copy
import csv
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "script"))
import AG as attack_graph
import stride


class AttackGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.network_path = ROOT / "data/network.json"
        cls.loader_dir = ROOT / "output/loader"
        cls.mapper_dir = ROOT / "output/mapper"
        cls.rules_path = ROOT / "data/stride_cve_rules.json"
        cls.network = attack_graph.load_json(cls.network_path)
        cls.loader_graph = attack_graph.load_json(cls.loader_dir / "graph_model.json")
        data, graph, audit, rules, _ = stride.checked_inputs(
            cls.network_path, cls.loader_dir, cls.rules_path
        )
        cls.rules = rules
        cls.threat_rows = stride.ThreatModel(data, graph, audit, rules["rules"]).enumerate()
        with (cls.mapper_dir / "mapping_table.csv").open(newline="", encoding="utf-8-sig") as handle:
            cls.mapping_rows = list(csv.DictReader(handle))
        cls.result = attack_graph.build_model(
            cls.network, cls.loader_graph, cls.threat_rows, cls.rules, cls.mapping_rows
        )

    def test_nodes_are_exact_privilege_host_pairs(self):
        self.assertTrue(self.result["nodes"])
        for node in self.result["nodes"]:
            self.assertEqual(node["id"], f"<{node['privilege']},{node['host_id']}>")

    def test_primary_multigraph_edges_are_cve_exploits_only(self):
        self.assertTrue(self.result["edges"])
        for edge in self.result["edges"]:
            self.assertEqual(edge["kind"], "vulnerability_exploit")
            self.assertTrue(edge.get("cve", "").startswith("CVE-"))
            self.assertNotIn("trust_id", edge)
            self.assertNotIn("misconfiguration_id", edge)

    def test_edge_has_explicit_source_preconditions_and_target_postconditions(self):
        edge = next(e for e in self.result["edges"] if e.get("cve") == "CVE-2017-5638" and e["source"] == "<user,H10>")
        self.assertEqual(edge["target"], "<user,H17>")
        self.assertIn("source_state", edge["preconditions"])
        self.assertIn("target_state", edge["postconditions"])
        self.assertEqual(edge["postconditions"]["privilege_gained"], "user")

    def test_remote_exploit_requires_exact_service_port_firewall_evidence(self):
        edge_by_id = {e["id"]: e for e in self.result["edges"]}
        allowed = {
            (e["source_host"], e["target_host"], e["port"], e["firewall_rule_id"])
            for e in self.result["edges"] if e.get("mode") == "remote"
        }
        self.assertTrue(allowed)
        for edge in self.result["edges"]:
            if edge.get("mode") == "remote":
                self.assertGreater(edge["port"], 0)
                self.assertTrue(edge.get("firewall_rule_id"))
                self.assertEqual(edge["preconditions"]["target_port"], edge["port"])

    def test_local_privilege_escalation_requires_host_user_foothold(self):
        local_dirty_cow = [e for e in self.result["edges"] if e.get("cve") == "CVE-2016-5195"]
        self.assertTrue(local_dirty_cow)
        self.assertTrue(all(e["source"] == "<user,H20>" for e in local_dirty_cow))
        self.assertTrue(all(e["target"] == "<root,H20>" for e in local_dirty_cow))
        self.assertFalse(any(e["source"] == "<database_user,H20>" for e in local_dirty_cow))

    def test_database_authentication_does_not_become_host_shell(self):
        mysql_edges = [e for e in self.result["edges"] if e.get("cve") == "CVE-2012-2122"]
        self.assertTrue(mysql_edges)
        self.assertTrue(all(e["target"] == "<database_user,H20>" for e in mysql_edges))
        self.assertTrue(all(e["postconditions"]["scope"] == "database" for e in mysql_edges))

    def test_domain_takeover_has_domain_admin_postcondition_not_os_root_claim(self):
        edges = [e for e in self.result["edges"] if e.get("cve") == "CVE-2020-1472"]
        self.assertTrue(edges)
        self.assertTrue(all(e["target"] == "<domain_admin,H13>" for e in edges))
        self.assertTrue(all("distinct from an OS root shell" in e["postconditions"]["basis"] for e in edges))

    def test_trusts_are_separate_supporting_transitions(self):
        self.assertTrue(self.result["supporting_transitions"])
        self.assertFalse(any(e.get("trust_id") for e in self.result["edges"]))
        trust_ids = {e.get("trust_id") for e in self.result["supporting_transitions"]}
        self.assertIn("T9", trust_ids)
        self.assertIn("T2", trust_ids)

    def test_ssh_key_t2_is_conditional_because_h20_has_no_ssh_listener(self):
        t2 = [e for e in self.result["supporting_transitions"] if e.get("trust_id") == "T2"]
        self.assertTrue(t2)
        self.assertTrue(all(e["status"] == "CONDITIONAL" for e in t2))
        self.assertTrue(all(e["port"] is None for e in t2))
        self.assertTrue(all(e["target"] == "<user,H20>" for e in t2))

    def test_t1_ssh_key_is_supported_only_with_ssh_22_and_firewall_rule(self):
        t1 = [e for e in self.result["supporting_transitions"] if e.get("trust_id") == "T1"]
        self.assertTrue(t1)
        self.assertTrue(all(e["status"] == "SUPPORTED" for e in t1))
        self.assertTrue(all(e["port"] == 22 for e in t1))

    def test_multigraph_preserves_parallel_edges_between_same_nodes(self):
        network = copy.deepcopy(self.network)
        rules = copy.deepcopy(self.rules)
        host = next(h for h in network["network"]["hosts"] if h["id"] == "H07")
        host["vulnerabilities"].append({"cve": "CVE-9999-0001", "service": "smb"})
        rules["rules"]["CVE-9999-0001"] = {
            "categories": ["E"], "mode": "remote",
            "effect": "Synthetic test RCE for multigraph parallel-edge validation.",
            "condition": "Test-only condition.",
        }
        fake_outcome = {
            "category": "E", "privilege": "root", "scope": "host",
            "effect": "Synthetic test outcome.",
            "basis": "Synthetic test-only mapping.",
            "force_conditional": False,
        }
        with patch.dict(attack_graph.CVE_OUTCOMES, {"CVE-9999-0001": fake_outcome}):
            result = attack_graph.build_model(
                network, self.loader_graph, self.threat_rows, rules, self.mapping_rows
            )
        pair_edges = [
            e for e in result["edges"]
            if e["source"] == "<user,H26>" and e["target"] == "<root,H07>"
        ]
        self.assertGreaterEqual(len(pair_edges), 2)
        self.assertIn("CVE-2017-0144", {e["cve"] for e in pair_edges})
        self.assertIn("CVE-9999-0001", {e["cve"] for e in pair_edges})
        self.assertEqual(len({e["id"] for e in pair_edges}), len(pair_edges))

    def test_paths_distinguish_pure_multigraph_from_extended_analysis(self):
        models = {p["path_model"] for p in self.result["attack_paths"]}
        self.assertIn("MULTIGRAPH", models)
        self.assertIn("EXTENDED_WITH_SUPPORTING_TRANSITIONS", models)
        self.assertTrue(self.result["multigraph_paths"])
        self.assertTrue(any(p["goal_id"] == "G3" for p in self.result["attack_paths"]))

    def test_risk_formula_and_goal_summaries(self):
        for path in self.result["attack_paths"]:
            self.assertEqual(path["risk_score"], path["likelihood_score"] * path["impact_score"])
        self.assertEqual({row["goal_id"] for row in self.result["goal_summary"]}, {"G1", "G2", "G3"})

    def test_partial_data_access_nodes_are_distinguished_from_formal_goals(self):
        partial = [n for n in self.result["nodes"] if "G1" in n.get("partial_goal_ids", [])]
        self.assertTrue(partial)
        node = partial[0]
        style = attack_graph._node_style(node, set(), {node["id"]})
        self.assertEqual(style[2], "#D97706")  # orange double border
        self.assertNotIn("G1", node.get("goal_ids", []))

    def test_legend_explains_node_and_edge_semantics(self):
        legend = self.result["legend"]
        self.assertEqual(legend["node_identity"], "<privilege,host>")
        self.assertIn("SUPPORTED", legend["edges"]["green_solid"])
        self.assertIn("CONDITIONAL", legend["edges"]["orange_dashed"])
        self.assertIn("Source node", legend["edges"]["arrow"])
        self.assertIn("Partial data-access", legend["node_styles"]["orange_double_border"])

    def test_supporting_graph_has_its_own_non_cve_legend(self):
        with tempfile.TemporaryDirectory() as tmp:
            dot_path = attack_graph.render_supporting_dot(self.result, Path(tmp))
            dot = dot_path.read_text(encoding="utf-8")
        self.assertIn("SUPPORTING RELATIONSHIPS — NOT VULNERABILITY EXPLOITS", dot)
        self.assertIn("Trust T1–T9", dot)
        self.assertNotIn("LEGEND — HOW TO READ THIS MULTIGRAPH", dot)

    def test_non_privilege_disclosure_cves_are_not_misrepresented_as_privilege_edges(self):
        excluded = {item["cve"] for item in self.result["non_privilege_effects"]}
        self.assertIn("CVE-2019-11510", excluded)
        self.assertIn("CVE-2018-15473", excluded)
        self.assertNotIn("CVE-2019-11510", {e["cve"] for e in self.result["edges"]})

    def test_each_path_has_mtao_likelihood_impact_risk_and_rank(self):
        self.assertTrue(self.result["attack_paths"])
        edge_times = {e["id"]: float(e["estimated_time_hours"]) for e in self.result["edges"]}
        edge_times.update({e["id"]: float(e["estimated_time_hours"]) for e in self.result["supporting_transitions"]})
        for path in self.result["attack_paths"]:
            self.assertGreater(path["mtao_hours"], 0)
            self.assertEqual(path["risk_score"], path["likelihood_score"] * path["impact_score"])
            self.assertGreaterEqual(path["risk_rank_global"], 1)
            self.assertGreaterEqual(path["risk_rank_within_goal"], 1)
            expected_mtao = round(sum(edge_times[eid] for eid in path["steps"]), 3)
            self.assertEqual(path["mtao_hours"], expected_mtao)

    def test_top_three_paths_are_ranked_and_available_for_visualization(self):
        self.assertEqual(len(self.result["top_three_multigraph_paths"]), 3)
        self.assertEqual(len(self.result["top_three_paths"]), 3)
        self.assertTrue(all(p["path_model"] == "MULTIGRAPH" for p in self.result["top_three_multigraph_paths"]))
        ranks = [p["risk_rank_global"] for p in self.result["top_three_paths"]]
        self.assertEqual(ranks, sorted(ranks))
        with tempfile.TemporaryDirectory() as tmp:
            dot_path = attack_graph._render_graph_dot(self.result, Path(tmp))
            dot = dot_path.read_text(encoding="utf-8")
            self.assertIn("TOP 1", dot)
            self.assertIn("TOP 2", dot)
            self.assertIn("TOP 3", dot)
            top3_dot = attack_graph.render_top_three_risk_paths_dot(self.result, Path(tmp))
            top3_text = top3_dot.read_text(encoding="utf-8")
            self.assertIn("Top Three Ranked Risk Paths", top3_text)
            self.assertIn("SUPPORT", top3_text)

    def test_path_enumeration_reports_scalability_truncation(self):
        limited = attack_graph.build_model(
            self.network, self.loader_graph, self.threat_rows, self.rules, self.mapping_rows,
            max_hops=10, max_paths_per_goal=1,
        )
        self.assertFalse(limited["path_enumeration"]["complete"])
        self.assertTrue(limited["path_enumeration"]["truncated_scenario_goals"])
        self.assertTrue(any("truncated" in warning.casefold() for warning in limited["warnings"]))

    def test_computation_metrics_are_reported_by_model_builder(self):
        metrics = self.result["computation_metrics"]
        self.assertGreaterEqual(metrics["graph_construction_seconds"], 0)
        self.assertGreaterEqual(metrics["path_enumeration_seconds"], 0)
        self.assertGreaterEqual(metrics["build_model_seconds"], 0)
        self.assertIn("complete", self.result["path_enumeration"])

    def test_precondition_and_postcondition_functions_are_explicit(self):
        remote = attack_graph.evaluate_remote_preconditions(
            "<user,H10>", "user", "H10", "H17",
            {"name": "Apache Struts", "port": 8080}, 8080,
            {"port": 8080, "rule_id": "FW-test"},
            {"condition": "test condition"},
        )
        self.assertTrue(remote["satisfied"])
        self.assertTrue(all(remote["checks"].values()))

        local_bad = attack_graph.evaluate_local_preconditions(
            "<database_user,H20>", "database_user", "H20", "H20",
            {"name": "kernel", "port": 0}, {"mode": "local"},
        )
        self.assertFalse(local_bad["satisfied"])
        self.assertFalse(local_bad["checks"]["source_state_is_host_user"])

        post = attack_graph.build_exploit_postcondition(
            "CVE-2016-5195", "<root,H20>",
            {"privilege": "root", "scope": "host", "effect": "local privilege escalation", "basis": "test mapping"},
        )
        self.assertEqual(post["target_state"], "<root,H20>")
        self.assertEqual(post["privilege_gained"], "root")
        self.assertEqual(post["cve"], "CVE-2016-5195")

    def test_run_exports_computation_and_path_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "attack_graph"
            model = attack_graph.run(
                self.network_path, self.loader_dir, ROOT / "output/stride",
                self.mapper_dir, output, max_hops=10, max_paths_per_goal=500,
            )
            with (output / "computation_metrics.csv").open(newline="", encoding="utf-8-sig") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 1)
            metrics = rows[0]
            self.assertGreater(float(metrics["total_execution_seconds"]), 0)
            self.assertEqual(metrics["path_enumeration_complete"], "True")
            self.assertEqual(int(metrics["all_risk_paths"]), len(model["attack_paths"]))
            expected = {
                "attack_graph.json", "attack_graph.png", "top_three_risk_paths.png",
                "attack_paths.csv", "risk_summary.csv", "computation_metrics.csv",
            }
            self.assertEqual({p.name for p in output.iterdir()}, expected)



if __name__ == "__main__":
    unittest.main(verbosity=2)
