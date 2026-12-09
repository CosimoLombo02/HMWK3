#!/usr/bin/env python3
"""ACME HW3 - MITIGATE: apply controls and optimize portfolios.

The optimizer evaluates the enumerated attack paths in the Step 4 MultiGraph.
Blocking controls remove the matching CVE/supporting edges from every path that
uses them. M14 (EDR) increases estimated path time and halves the path
likelihood score once per affected path, as an explicit scenario assumption.
M18 is detection-only and has no quantified prevention effect in the supplied
model; it is retained for manual selection but excluded from risk-minimizing
portfolios as a dominated/no-quantified-effect control.

Exact optimization exhaustively evaluates all subsets of the preventive
controls with a quantified effect (18 controls minus M18 and any zero-coverage
controls). The objective is the sum of residual ordinal path-risk scores.
Tie-breaks: fewer surviving paths, lower spend, fewer selected controls.
"""
from __future__ import annotations

import argparse
import csv
import itertools
import json
import math
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_NETWORK = ROOT / "data/network.json"
DEFAULT_GRAPH = ROOT / "output/attack_graph/attack_graph.json"
DEFAULT_THREATS = ROOT / "output/stride/threat_table.csv"
DEFAULT_CVSS = ROOT / "data/cvss_reference.csv"
DEFAULT_OUTPUT = ROOT / "output/mitigation"

RISK_BANDS = ((4, "Low"), (9, "Moderate"), (14, "High"), (20, "Critical"))


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def read_csv(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open("r", newline="", encoding="utf-8-sig") as handle:
        return list(csv.DictReader(handle))


def _get_id(edge: dict[str, Any]) -> str:
    return str(edge.get("id", ""))


def _risk_level(score: float) -> str:
    for upper, label in RISK_BANDS:
        if score <= upper:
            return label
    return "Critical"


def _zone(host_id: str | None, hosts: dict[str, dict[str, Any]]) -> str | None:
    if not host_id:
        return None
    if host_id == "INTERNET":
        return "internet"
    host = hosts.get(host_id)
    return str(host.get("zone")) if host else None


def _flow_matches(flow: list[Any], edge: dict[str, Any], hosts: dict[str, dict[str, Any]]) -> bool:
    """Match one (source selector, destination selector, port) mitigation flow."""
    if len(flow) != 3:
        return False
    source_selector, target_selector, port = flow
    edge_source = edge.get("source_host")
    edge_target = edge.get("target_host")
    edge_port = edge.get("port")
    if edge_source is None or edge_target is None or edge_port is None:
        return False
    src_match = str(source_selector) in {str(edge_source), str(_zone(str(edge_source), hosts))}
    dst_match = str(target_selector) in {str(edge_target), str(_zone(str(edge_target), hosts))}
    try:
        port_match = int(port) == int(edge_port)
    except (TypeError, ValueError):
        return False
    return src_match and dst_match and port_match


def all_edges(attack_graph: dict[str, Any]) -> list[dict[str, Any]]:
    """Return CVE edges and separately modeled trust/misconfiguration transitions."""
    return list(attack_graph.get("edges", [])) + list(attack_graph.get("supporting_transitions", []))


def mitigation_effects(network: dict[str, Any], attack_graph: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Map every declared mitigation to the exact model edges it changes."""
    hosts = {h["id"]: h for h in network["network"]["hosts"]}
    edges = all_edges(attack_graph)
    result: dict[str, dict[str, Any]] = {}

    for mitigation in network.get("mitigations", []):
        mid = mitigation["id"]
        mtype = mitigation["type"]
        affected: list[str] = []
        effect_kind = "none"
        factor = None
        rationale = "No quantified effect on attack-path feasibility or risk is specified."

        if mtype == "patch":
            target_pairs = {(str(t[0]), str(t[1])) for t in mitigation.get("targets", [])
                            if isinstance(t, list) and len(t) == 2}
            affected = [e["id"] for e in edges
                        if e.get("kind") == "vulnerability_exploit"
                        and (str(e.get("target_host")), str(e.get("cve"))) in target_pairs]
            effect_kind = "block_edges"
            rationale = "Removes CVE exploit transitions matching the exact host/CVE targets."

        elif mtype == "block_flow":
            flows = mitigation.get("flows", [])
            affected = [e["id"] for e in edges if any(_flow_matches(f, e, hosts) for f in flows)]
            effect_kind = "block_edges"
            rationale = "Removes attack transitions whose source, destination and port match a blocked host/zone flow."

        elif mtype == "remove_trust":
            trust_ids = set(mitigation.get("trusts", []))
            affected = [e["id"] for e in edges if e.get("trust_id") in trust_ids]
            effect_kind = "block_edges"
            rationale = "Removes supporting transitions that use one of the revoked trust relationships."

        elif mtype == "fix_misconfig":
            target_ids = set(mitigation.get("targets", []))
            affected = [e["id"] for e in edges if e.get("misconfiguration_id") in target_ids]
            effect_kind = "block_edges"
            rationale = "Removes supporting transitions that depend on the specified misconfiguration."

        elif mtype == "scale_time":
            effect_kind = "scale_likelihood_time"
            factor = float(mitigation.get("factor", 1.0))
            scope = mitigation.get("scope", "all-hosts")
            affected = [e["id"] for e in edges
                        if e.get("kind") == "vulnerability_exploit"
                        and e.get("target_host")
                        and (scope == "all-hosts" or e.get("target_host") == scope)]
            rationale = (f"For paths using a covered CVE exploit, multiplies the affected transition-time "
                         f"components by {factor:g} and applies a 1/{factor:g} likelihood multiplier once per path. "
                         "This is the supplied M14 scenario assumption, not measured EDR efficacy.")

        elif mtype == "detect_only":
            effect_kind = "detection_only"
            rationale = "Detection-only control. It does not remove a path or have a quantified risk effect in this model."

        result[mid] = {
            "id": mid,
            "name": mitigation["name"],
            "type": mtype,
            "cost_eur": int(mitigation["cost"]),
            "effect_kind": effect_kind,
            "affected_edge_ids": sorted(set(affected)),
            "affected_edge_count": len(set(affected)),
            "factor": factor,
            "rationale": rationale,
        }
    return result


def _path_base_values(path: dict[str, Any]) -> tuple[float, float, float]:
    likelihood = float(path.get("likelihood_score", path.get("likelihood", 0)))
    impact = float(path.get("impact_score", path.get("impact", 0)))
    risk = float(path.get("risk_score", path.get("risk", likelihood * impact)))
    return likelihood, impact, risk


def _build_path_effect_index(network: dict[str, Any], attack_graph: dict[str, Any],
                             effects: dict[str, dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str], dict[str, int], dict[str, Any]]:
    paths = list(attack_graph.get("attack_paths", []))
    if not paths:
        raise ValueError("attack_graph.json has no attack_paths; run the Step 4 AG script first.")

    # Controls with preventive edge-removal effects are optimization candidates.
    candidates = [m["id"] for m in network.get("mitigations", [])
                  if effects[m["id"]]["effect_kind"] == "block_edges"
                  and effects[m["id"]]["affected_edge_ids"]]
    scale_controls = [m["id"] for m in network.get("mitigations", [])
                      if effects[m["id"]]["effect_kind"] == "scale_likelihood_time"
                      and effects[m["id"]]["affected_edge_ids"]]
    candidates.extend(scale_controls)
    candidates = sorted(set(candidates), key=lambda x: int(x[1:]))
    candidate_bit = {mid: 1 << idx for idx, mid in enumerate(candidates)}

    edge_by_id = {_get_id(e): e for e in all_edges(attack_graph)}
    path_rows = []
    grouped: dict[tuple[int, bool, str], dict[str, Any]] = {}

    scale_id = scale_controls[0] if scale_controls else None
    scale_effect = effects.get(scale_id, {}) if scale_id else {}
    scale_edges = set(scale_effect.get("affected_edge_ids", []))
    scale_factor = float(scale_effect.get("factor") or 1.0) if scale_id else 1.0

    for path in paths:
        step_ids = set(path.get("steps", []))
        blocker_mask = 0
        for mid in candidates:
            effect = effects[mid]
            if effect["effect_kind"] == "block_edges" and step_ids.intersection(effect["affected_edge_ids"]):
                blocker_mask |= candidate_bit[mid]
        scale_eligible_edges = sorted(step_ids.intersection(scale_edges))
        scale_eligible = bool(scale_eligible_edges)
        likelihood, impact, base_risk = _path_base_values(path)
        base_mtao = float(path.get("mtao_hours", path.get("mtao", 0)))
        extra_time = 0.0
        for edge_id in scale_eligible_edges:
            edge = edge_by_id.get(edge_id, {})
            extra_time += float(edge.get("estimated_time_hours", 0)) * max(0.0, scale_factor - 1.0)

        row = {
            "path_id": path["id"],
            "scenario_id": path.get("scenario_id", ""),
            "goal_id": path.get("goal_id", ""),
            "goal_status": path.get("goal_status", ""),
            "path_model": path.get("path_model", ""),
            "steps": sorted(step_ids),
            "base_likelihood": likelihood,
            "impact": impact,
            "base_risk": base_risk,
            "base_mtao_hours": base_mtao,
            "blocker_mask": blocker_mask,
            "scale_eligible": scale_eligible,
            "scale_edge_ids": scale_eligible_edges,
            "scale_extra_time_hours": extra_time,
            "scale_factor": scale_factor,
        }
        path_rows.append(row)

        group_key = (blocker_mask, scale_eligible, row["goal_id"])
        group = grouped.setdefault(group_key, {"risk_sum": 0.0, "count": 0, "path_ids": []})
        group["risk_sum"] += base_risk
        group["count"] += 1
        group["path_ids"].append(row["path_id"])

    # All edge/path metadata remains available for exact per-path reporting.
    return path_rows, candidates, candidate_bit, {"groups": grouped, "edge_by_id": edge_by_id,
                                                  "scale_id": scale_id, "scale_factor": scale_factor}


def evaluate_subset(path_rows: list[dict[str, Any]], selected_ids: Iterable[str],
                    effects: dict[str, dict[str, Any]], network: dict[str, Any]) -> dict[str, Any]:
    selected = set(selected_ids)
    edge_blockers: dict[str, list[str]] = defaultdict(list)
    for mid in selected:
        effect = effects[mid]
        if effect["effect_kind"] == "block_edges":
            for eid in effect["affected_edge_ids"]:
                edge_blockers[eid].append(mid)

    scale_controls = [m for m in network.get("mitigations", [])
                      if m["id"] in selected and effects[m["id"]]["effect_kind"] == "scale_likelihood_time"]
    scale_factor = max((float(m.get("factor", 1.0)) for m in scale_controls), default=1.0)
    scaled = bool(scale_controls)

    path_results = []
    by_goal: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for p in path_rows:
        blocking = sorted({mid for eid in p["steps"] for mid in edge_blockers.get(eid, [])})
        survives = not blocking
        likelihood_after = p["base_likelihood"]
        impact_after = p["impact"]
        mtao_after = p["base_mtao_hours"]
        applied_scale = bool(survives and scaled and p["scale_eligible"])
        if applied_scale:
            likelihood_after = likelihood_after / scale_factor
            # Increase only the estimated time of the transitions covered by EDR.
            mtao_after += p["scale_extra_time_hours"]
        residual_risk = likelihood_after * impact_after if survives else 0.0
        result = {
            "path_id": p["path_id"],
            "scenario_id": p["scenario_id"],
            "goal_id": p["goal_id"],
            "goal_status": p["goal_status"],
            "path_model": p["path_model"],
            "survives": survives,
            "treatment": "PREVENTED" if not survives else ("REDUCED" if applied_scale else "REMAINS"),
            "blocking_mitigations": ";".join(blocking),
            "baseline_likelihood": p["base_likelihood"],
            "residual_likelihood": round(likelihood_after, 4) if survives else 0.0,
            "impact": impact_after,
            "baseline_risk": p["base_risk"],
            "residual_risk": round(residual_risk, 4),
            "baseline_mtao_hours": p["base_mtao_hours"],
            "residual_mtao_hours": round(mtao_after, 4) if survives else "",
            "m14_applied": applied_scale,
        }
        path_results.append(result)
        by_goal[p["goal_id"]].append(result)

    goal_results = []
    for goal_id in sorted(by_goal):
        rows = by_goal[goal_id]
        surviving = [r for r in rows if r["survives"]]
        baseline_risk = max((float(r["baseline_risk"]) for r in rows), default=0.0)
        residual_risk = max((float(r["residual_risk"]) for r in surviving), default=0.0)
        baseline_formal = sum(r["goal_status"] == "FORMAL_GOAL" for r in rows)
        residual_formal = sum(r["survives"] and r["goal_status"] == "FORMAL_GOAL" for r in rows)
        baseline_partial = sum(r["goal_status"] == "PARTIAL_DATA_ACCESS" for r in rows)
        residual_partial = sum(r["survives"] and r["goal_status"] == "PARTIAL_DATA_ACCESS" for r in rows)
        goal_results.append({
            "goal_id": goal_id,
            "baseline_target_risk": round(baseline_risk, 4),
            "residual_target_risk": round(residual_risk, 4),
            "baseline_paths": len(rows),
            "surviving_paths": len(surviving),
            "prevented_paths": len(rows) - len(surviving),
            "baseline_formal_paths": baseline_formal,
            "surviving_formal_paths": residual_formal,
            "baseline_partial_paths": baseline_partial,
            "surviving_partial_paths": residual_partial,
            "residual_risk_level": _risk_level(residual_risk),
        })

    total_path_risk = sum(float(r["residual_risk"]) for r in path_results)
    total_survivors = sum(bool(r["survives"]) for r in path_results)
    return {
        "selected_mitigation_ids": sorted(selected),
        "path_results": path_results,
        "goal_results": goal_results,
        "aggregate_residual_path_risk": round(total_path_risk, 6),
        "surviving_paths": int(total_survivors),
        "prevented_paths": len(path_results) - int(total_survivors),
    }


def _grouped_objective(mask: int, candidates: list[str], candidate_bit: dict[str, int],
                       grouped: dict[tuple[int, bool, str], dict[str, Any]],
                       scale_id: str | None, scale_factor: float) -> tuple[float, int]:
    selected_scale = bool(scale_id and (mask & candidate_bit[scale_id]))
    total_risk = 0.0
    survivors = 0
    for (blocker_mask, scale_eligible, _goal), group in grouped.items():
        if blocker_mask & mask:
            continue
        mult = (1.0 / scale_factor) if selected_scale and scale_eligible and scale_factor > 0 else 1.0
        total_risk += group["risk_sum"] * mult
        survivors += group["count"]
    return total_risk, survivors


def _subset_costs(candidates: list[str], mitigation_by_id: dict[str, dict[str, Any]]) -> list[int]:
    n = len(candidates)
    costs = [int(mitigation_by_id[mid]["cost"]) for mid in candidates]
    table = [0] * (1 << n)
    for mask in range(1, 1 << n):
        lsb = mask & -mask
        idx = lsb.bit_length() - 1
        table[mask] = table[mask ^ lsb] + costs[idx]
    return table


def exact_optimize(candidates: list[str], mitigation_by_id: dict[str, dict[str, Any]],
                   candidate_bit: dict[str, int], grouped: dict[tuple[int, bool, str], dict[str, Any]],
                   scale_id: str | None, scale_factor: float, budget: int) -> dict[str, Any]:
    """Exhaustive exact search over all subsets of quantified preventive controls."""
    if budget < 0:
        raise ValueError("Budget must be non-negative.")
    start = time.perf_counter()
    costs = _subset_costs(candidates, mitigation_by_id)
    full = 1 << len(candidates)
    best_mask = 0
    base_risk, base_survivors = _grouped_objective(0, candidates, candidate_bit, grouped, scale_id, scale_factor)
    best_key = (round(base_risk, 8), base_survivors, 0, 0)
    feasible = 0
    for mask in range(full):
        spend = costs[mask]
        if spend > budget:
            continue
        feasible += 1
        risk, survivors = _grouped_objective(mask, candidates, candidate_bit, grouped, scale_id, scale_factor)
        key = (round(risk, 8), survivors, spend, mask.bit_count())
        if key < best_key:
            best_key = key
            best_mask = mask
    chosen = [mid for mid in candidates if best_mask & candidate_bit[mid]]
    elapsed = time.perf_counter() - start
    return {
        "selected_ids": chosen,
        "spent_eur": costs[best_mask],
        "objective_risk": best_key[0],
        "objective_surviving_paths": best_key[1],
        "subsets_considered": full,
        "feasible_subsets": feasible,
        "optimization_seconds": round(elapsed, 6),
        "method": "Exact exhaustive subset search; all subsets of quantified preventive controls evaluated.",
    }


def greedy_optimize(path_rows: list[dict[str, Any]], candidates: list[str],
                    mitigation_by_id: dict[str, dict[str, Any]], effects: dict[str, dict[str, Any]],
                    network: dict[str, Any], budget: int) -> dict[str, Any]:
    """Dynamic greedy baseline: highest marginal aggregate-risk reduction per euro."""
    if budget < 0:
        raise ValueError("Budget must be non-negative.")
    start = time.perf_counter()
    selected: list[str] = []
    spent = 0
    trace = []
    current = evaluate_subset(path_rows, selected, effects, network)
    while True:
        choices = []
        for mid in candidates:
            if mid in selected:
                continue
            cost = int(mitigation_by_id[mid]["cost"])
            if spent + cost > budget:
                continue
            trial = evaluate_subset(path_rows, selected + [mid], effects, network)
            marginal = current["aggregate_residual_path_risk"] - trial["aggregate_residual_path_risk"]
            if marginal <= 1e-10:
                continue
            ratio = marginal / cost if cost else float("inf")
            paths_prevented = trial["prevented_paths"] - current["prevented_paths"]
            choices.append((ratio, marginal, paths_prevented, -cost, mid, trial))
        if not choices:
            break
        choices.sort(reverse=True, key=lambda x: (x[0], x[1], x[2], x[3], x[4]))
        ratio, marginal, newly_prevented, _neg_cost, mid, trial = choices[0]
        cost = int(mitigation_by_id[mid]["cost"])
        selected.append(mid)
        spent += cost
        trace.append({"selected_id": mid, "cost_eur": cost,
                      "marginal_risk_reduction": round(marginal, 6),
                      "risk_reduction_per_eur": round(ratio, 8),
                      "additional_paths_prevented": newly_prevented})
        current = trial
    elapsed = time.perf_counter() - start
    return {
        "selected_ids": selected,
        "spent_eur": spent,
        "objective_risk": current["aggregate_residual_path_risk"],
        "objective_surviving_paths": current["surviving_paths"],
        "greedy_trace": trace,
        "optimization_seconds": round(elapsed, 6),
        "method": "Dynamic greedy baseline; at each iteration selects the largest marginal path-risk reduction per euro.",
    }


def _portfolio_record(strategy: str, budget_percent: int, budget_eur: int,
                      optimizer: dict[str, Any], evaluation: dict[str, Any],
                      baseline: dict[str, Any]) -> dict[str, Any]:
    return {
        "strategy": strategy,
        "budget_percent": budget_percent,
        "budget_eur": budget_eur,
        "spent_eur": optimizer["spent_eur"],
        "unused_budget_eur": budget_eur - optimizer["spent_eur"],
        "selected_ids": optimizer["selected_ids"],
        "aggregate_baseline_path_risk": baseline["aggregate_residual_path_risk"],
        "aggregate_residual_path_risk": evaluation["aggregate_residual_path_risk"],
        "aggregate_risk_reduction_percent": round(
            100 * (baseline["aggregate_residual_path_risk"] - evaluation["aggregate_residual_path_risk"])
            / baseline["aggregate_residual_path_risk"], 2
        ) if baseline["aggregate_residual_path_risk"] else 0.0,
        "baseline_paths": len(baseline["path_results"]),
        "surviving_paths": evaluation["surviving_paths"],
        "prevented_paths": evaluation["prevented_paths"],
        "optimization_seconds": optimizer["optimization_seconds"],
        "method": optimizer["method"],
        "greedy_trace": optimizer.get("greedy_trace", []),
        "exact_subsets_considered": optimizer.get("subsets_considered"),
        "exact_feasible_subsets": optimizer.get("feasible_subsets"),
    }


def _host_from_element(element: str) -> str | None:
    parts = element.split(":")
    if len(parts) >= 2 and parts[0] in {"process", "datastore"} and parts[1].startswith("H"):
        return parts[1]
    return None


def _threat_related_hosts(threat: dict[str, str], network: dict[str, Any]) -> set[str]:
    element = threat.get("element", "")
    host = _host_from_element(element)
    if host:
        return {host}
    flow_map = {f["id"]: f for f in network["network"].get("data_flows", [])}
    if element in flow_map:
        f = flow_map[element]
        return {v for v in (f.get("src"), f.get("dst")) if isinstance(v, str) and v.startswith("H")}
    if element.startswith("external:"):
        ext = element.split(":", 1)[1]
        return {f["dst"] for f in network["network"].get("data_flows", [])
                if f.get("src") == ext and str(f.get("dst", "")).startswith("H")}
    return set()


def _threat_coverage_rows(threats: list[dict[str, str]], network: dict[str, Any],
                          graph: dict[str, Any], portfolio_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Map Task 2 STRIDE threats to controls conservatively.

    A patch is not treated as a universal control for every STRIDE property on
    a host. Vulnerability patches are direct for Information Disclosure,
    Tampering and Elevation of Privilege rows; for Spoofing, Repudiation and
    Denial of Service they are reported as indirect/partial at most.
    """
    hosts = {h["id"]: h for h in network["network"]["hosts"]}
    mitigations = network.get("mitigations", [])
    edges = all_edges(graph)
    edge_by_id = {_get_id(e): e for e in edges}
    flow_map = {f["id"]: f for f in network["network"].get("data_flows", [])}
    protocol_ports = {"HTTP": 80, "HTTPS": 443, "FTP": 21, "SSH": 22,
                      "MYSQL": 3306, "POSTGRESQL": 5432, "RDP": 3389, "SMB": 445}
    direct_patch_categories = {"Information Disclosure", "Tampering", "Elevation of Privilege"}
    rows = []

    for portfolio in portfolio_rows:
        selected = set(portfolio["selected_ids"])
        for threat in threats:
            element = threat.get("element", "")
            stride = threat.get("stride_category", "")
            description = threat.get("description", "")
            related_hosts = _threat_related_hosts(threat, network)
            explicit_cves = set(re.findall(r"CVE-\d{4}-\d+", description))
            host_cves = set()
            for host_id in related_hosts:
                for vuln in hosts.get(host_id, {}).get("vulnerabilities", []):
                    if not explicit_cves or vuln.get("cve") in explicit_cves:
                        host_cves.add(vuln.get("cve"))
            if explicit_cves:
                host_cves = host_cves.intersection(explicit_cves) if host_cves else set(explicit_cves)

            relevant_path_ids = set()
            for path in graph.get("attack_paths", []):
                path_edges = [edge_by_id[eid] for eid in path.get("steps", []) if eid in edge_by_id]
                host_match = bool(related_hosts and any(
                    e.get("source_host") in related_hosts or e.get("target_host") in related_hosts
                    for e in path_edges
                ))
                cve_match = bool(explicit_cves and any(e.get("cve") in explicit_cves for e in path_edges))
                if host_match or cve_match:
                    relevant_path_ids.add(path["id"])

            matching_controls: list[str] = []
            selected_controls: list[str] = []
            selected_direct: list[str] = []
            selected_indirect: list[str] = []
            for m in mitigations:
                mid = m["id"]
                matched = False
                is_direct = False
                if m["type"] == "patch":
                    targets = {(str(x[0]), str(x[1])) for x in m.get("targets", [])
                               if isinstance(x, list) and len(x) == 2}
                    matched = any((h, c) in targets for h in related_hosts for c in host_cves)
                    is_direct = matched and stride in direct_patch_categories
                elif m["type"] == "remove_trust":
                    trust_ids = set(m.get("trusts", []))
                    matched = any(re.search(rf"\b{re.escape(tid)}\b", description) for tid in trust_ids)
                    is_direct = matched
                elif m["type"] == "fix_misconfig":
                    target_ids = set(m.get("targets", []))
                    matched = any(re.search(rf"\b{re.escape(target)}\b", description) for target in target_ids)
                    is_direct = matched
                elif m["type"] == "block_flow" and element in flow_map:
                    flow = flow_map[element]
                    port = protocol_ports.get(str(flow.get("protocol", "")).upper())
                    if port is not None:
                        for selector in m.get("flows", []):
                            if len(selector) != 3:
                                continue
                            edge_like = {"source_host": flow.get("src"), "target_host": flow.get("dst"), "port": port}
                            if _flow_matches(selector, edge_like, hosts):
                                matched = True
                                is_direct = True
                if matched:
                    matching_controls.append(mid)
                    if mid in selected:
                        selected_controls.append(mid)
                        (selected_direct if is_direct else selected_indirect).append(mid)

            m14_relevant = bool(related_hosts and relevant_path_ids and "M14" in selected)
            if selected_direct:
                coverage = "DIRECT_PREVENTIVE_CONTROL_SELECTED"
                rationale = "A selected control directly targets the vulnerability, trust, misconfiguration or flow associated with this STRIDE threat. Residual risk still requires validation."
            elif selected_indirect:
                coverage = "INDIRECT_OR_PARTIAL_CONTROL_SELECTED"
                rationale = "A selected technical control affects a related host/path, but it does not fully address this STRIDE property. Add a property-specific control."
            elif matching_controls:
                coverage = "CONTROL_AVAILABLE_NOT_SELECTED"
                rationale = "A matching mitigation exists in the catalogue but was not selected under this portfolio's budget."
            elif m14_relevant:
                coverage = "PARTIAL_LIKELIHOOD_REDUCTION"
                rationale = "M14 reduces modeled exploit likelihood/time for related paths but does not remove this STRIDE threat."
            else:
                coverage = "NO_DIRECT_PREVENTIVE_CONTROL"
                rationale = {
                    "Repudiation": "REDUCE: introduce tamper-evident audit logging, signed events, synchronized time and protected log retention.",
                    "Denial of Service": "REDUCE: introduce rate limiting, DDoS protection, capacity controls and service redundancy.",
                    "Spoofing": "REDUCE: introduce phishing-resistant MFA, mutual authentication and credential lifecycle controls.",
                    "Tampering": "REDUCE: introduce code signing, integrity monitoring, change control and least privilege.",
                    "Information Disclosure": "REDUCE: introduce encryption/tokenization, least privilege and segmentation around sensitive data.",
                    "Elevation of Privilege": "REDUCE: introduce patch governance, PAM, tiered administration and endpoint hardening.",
                }.get(stride, "REDUCE: design a threat-specific preventive control and assign an accountable risk owner.")

            # Detection-only IDS is deliberately not counted as prevention.
            detection_available = "M18" if any(m["id"] == "M18" for m in mitigations) else ""
            rows.append({
                "strategy": portfolio["strategy"],
                "budget_percent": portfolio["budget_percent"],
                "threat_id": threat.get("id", ""),
                "element": element,
                "stride_category": stride,
                "violated_property": threat.get("violated_property", ""),
                "related_hosts": ";".join(sorted(related_hosts)),
                "related_cves": ";".join(sorted(c for c in host_cves if c)),
                "related_attack_path_count": len(relevant_path_ids),
                "available_matching_controls": ";".join(matching_controls),
                "selected_matching_controls": ";".join(selected_controls),
                "selected_direct_controls": ";".join(selected_direct),
                "selected_indirect_controls": ";".join(selected_indirect),
                "detection_only_control_available": detection_available,
                "coverage_status": coverage,
                "recommended_treatment": "REDUCE",
                "treatment_rationale": rationale,
            })
    return rows


def _critical_edge_rows(graph: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    edges = all_edges(graph)
    edge_by_id = {_get_id(e): e for e in edges}
    paths_by_edge: dict[str, set[str]] = defaultdict(set)
    goals_by_edge: dict[str, set[str]] = defaultdict(set)
    for path in graph.get("attack_paths", []):
        for edge_id in set(path.get("steps", [])):
            paths_by_edge[edge_id].add(path["id"])
            goals_by_edge[edge_id].add(path.get("goal_id", ""))
    edge_rows = []
    vuln_paths: dict[tuple[str, str], set[str]] = defaultdict(set)
    for edge_id, edge in edge_by_id.items():
        cve = edge.get("cve")
        if cve and edge.get("kind") == "vulnerability_exploit":
            key = (str(edge.get("target_host", "")), str(cve))
            vuln_paths[key].update(paths_by_edge.get(edge_id, set()))
        edge_rows.append({
            "edge_id": edge_id,
            "edge_kind": edge.get("kind", ""),
            "label": edge.get("label", ""),
            "cve": edge.get("cve", ""),
            "trust_id": edge.get("trust_id", ""),
            "misconfiguration_id": edge.get("misconfiguration_id", ""),
            "source": edge.get("source", ""),
            "target": edge.get("target", ""),
            "source_host": edge.get("source_host", ""),
            "target_host": edge.get("target_host", ""),
            "paths_broken_if_removed": len(paths_by_edge.get(edge_id, set())),
            "affected_goals": ";".join(sorted(g for g in goals_by_edge.get(edge_id, set()) if g)),
            "recommendation": "Prioritize review/removal if operationally valid; edge count is based on enumerated paths, not exploit probability.",
        })
    edge_rows.sort(key=lambda r: (-int(r["paths_broken_if_removed"]), r["edge_id"]))
    vuln_rows = [{
        "target_host": host,
        "cve": cve,
        "paths_broken_if_all_edges_removed": len(path_ids),
        "path_ids": ";".join(sorted(path_ids)),
    } for (host, cve), path_ids in vuln_paths.items()]
    vuln_rows.sort(key=lambda r: (-int(r["paths_broken_if_all_edges_removed"]), r["cve"], r["target_host"]))
    return edge_rows, vuln_rows


def _cvss_comparison_rows(cvss_rows: list[dict[str, str]], vuln_criticality: list[dict[str, Any]],
                          network: dict[str, Any]) -> list[dict[str, Any]]:
    host_names = {h["id"]: h.get("name", "") for h in network["network"]["hosts"]}
    by_key = {(r["target_host"], r["cve"]): r for r in vuln_criticality}
    mitigation_lookup = []
    for m in network.get("mitigations", []):
        for target in m.get("targets", []):
            if isinstance(target, list) and len(target) == 2:
                mitigation_lookup.append((str(target[0]), str(target[1]), m["id"]))
    out = []
    for row in cvss_rows:
        cve = row.get("cve", "").strip()
        for host in network["network"]["hosts"]:
            if any(v.get("cve") == cve for v in host.get("vulnerabilities", [])):
                key = (host["id"], cve)
                cov = by_key.get(key, {})
                out.append({
                    "host_id": host["id"],
                    "host_name": host_names.get(host["id"], ""),
                    "cve": cve,
                    "cvss_version": row.get("cvss_version", "CVSS v3.1"),
                    "cvss_base_score": row.get("cvss_base_score", ""),
                    "severity": row.get("severity", ""),
                    "goal_paths_affected": cov.get("paths_broken_if_all_edges_removed", 0),
                    "matching_patch_mitigations": ";".join(mid for h, c, mid in mitigation_lookup if h == host["id"] and c == cve),
                    "nvd_url": row.get("nvd_url", ""),
                })
    out.sort(key=lambda r: (-float(r["cvss_base_score"] or 0), -int(r["goal_paths_affected"]), r["cve"]))
    return out


def _build_report(network: dict[str, Any], graph: dict[str, Any], portfolios: list[dict[str, Any]],
                  threat_rows: list[dict[str, Any]], critical_edges: list[dict[str, Any]],
                  critical_vulns: list[dict[str, Any]], total_cost: int) -> str:
    lines = [
        "# Step 5 — Mitigation application and budget optimization", "",
        "## Scope and model", "",
        "MITIGATE applies preventive controls to the Step 4 path model. Patch controls remove matching (host, CVE) edges; flow controls remove transitions matching source, destination and port; trust and misconfiguration controls remove their corresponding supporting transitions. M14 increases MTAO and lowers likelihood as specified below. M18 is detection-only and has no quantified preventive risk effect in the supplied model.", "",
        f"Total mitigation-cost universe: **€{total_cost:,}**. Budget 30%: **€{round(total_cost * 0.30):,}**. Budget 60%: **€{round(total_cost * 0.60):,}**.", "",
        "## Optimization methodology", "",
        "The greedy baseline repeatedly selects the control with the highest current marginal reduction in the sum of residual path-risk scores per euro spent. The exact method exhaustively evaluates all subsets of preventive controls with a quantified effect. Detection-only M18 is excluded from that risk-minimization search because the supplied model assigns it no path-feasibility or quantitative risk effect. Ties are resolved by fewer surviving paths, lower spend and fewer controls. The exact search reports the number of subsets considered and feasible under each budget in `portfolio_comparison.csv`.", "",
        "The Step 4 risk model defines path risk as the path likelihood score multiplied by target-host impact. Likelihood is an ordinal evidence score (SUPPORTED=4, CONDITIONAL=2), not a calibrated probability; impact is host criticality on a 1–5 scale. MTAO is the sum of analyst-assigned mean transition-time estimates along a path (remote=2.0 h, local=1.0 h, trust=0.5 h, misconfiguration=1.0 h). MTAO is reported separately from risk; it is not itself a probability or a financial-loss measure.", "",
        "The optimization objective is a decision-support sum of ordinal path-risk scores, not expected monetary loss. For each goal, target risk after mitigation is the maximum residual path risk among surviving paths. A prevented path has residual risk zero. M14 multiplies the time contributions of covered CVE exploit edges by its declared factor and divides path likelihood by that factor once per affected path; this is a scenario assumption, not empirical EDR efficacy.", "",
        "## Portfolio comparison", "",
        "| Budget | Method | Spent | Aggregate path risk reduction | Surviving paths | Selected controls |", "|---:|---|---:|---:|---:|---|",
    ]
    for p in portfolios:
        lines.append(f"| {p['budget_percent']}% (€{p['budget_eur']:,}) | {p['strategy']} | €{p['spent_eur']:,} | {p['aggregate_risk_reduction_percent']:.1f}% | {p['surviving_paths']} / {p['baseline_paths']} | {', '.join(p['selected_ids']) or '—'} |")
    lines += ["", "## Before-and-after risk by goal", "", "| Budget | Method | Goal | Baseline target risk | Residual target risk | Surviving paths | Budget spent |", "|---:|---|---|---:|---:|---:|---:|"]
    for p in portfolios:
        for goal in p["goal_results"]:
            lines.append(f"| {p['budget_percent']}% | {p['strategy']} | {goal['goal_id']} | {goal['baseline_target_risk']:.2f} | {goal['residual_target_risk']:.2f} | {goal['surviving_paths']} / {goal['baseline_paths']} | €{p['spent_eur']:,} |")
    exact_rows = [p for p in portfolios if p["strategy"] == "EXACT"]
    if exact_rows:
        lines += ["", "## Exact-search completeness", ""]
        for p in exact_rows:
            lines.append(f"- **{p['budget_percent']}% budget:** {p.get('exact_subsets_considered', 0)} subsets evaluated; {p.get('exact_feasible_subsets', 0)} within budget; optimizer time {p['optimization_seconds']:.6f} seconds.")
    lines += ["", "## Critical edge and vulnerability", ""]
    if critical_edges:
        e = critical_edges[0]
        lines.append(f"The single most path-central edge is **{e['edge_id']} — {e['label']}**, which appears in **{e['paths_broken_if_removed']}** enumerated paths. Its type is `{e['edge_kind']}`. This is path centrality in the current enumerated graph, not proof of exploit probability or a claim that operational removal is safe.")
    if critical_vulns:
        v = critical_vulns[0]
        lines.append(f"The most path-central vulnerability is **{v['cve']} on {v['target_host']}**, appearing in **{v['paths_broken_if_all_edges_removed']}** paths when all of its modeled exploit edges are removed.")
    lines += ["", "## Why the highest CVSS is not automatically the best first patch", "",
              "CVSS is a severity measure for a vulnerability's technical characteristics; it is not the same as organization-specific risk. Patch priority also depends on whether the vulnerability appears on paths to the defined goals, the impact of those goals, the vulnerability's position in those paths, and remediation cost. In this network, CVE-2021-44228 on H19 has NVD CVSS v3.1 10.0 but appears in zero enumerated paths to G1–G3. By contrast, CVE-2017-5638 on H17 has NVD CVSS v3.1 9.8, appears in many G1 paths, and has a matching €5,000 patch control M06. This does not mean H19 should remain unpatched: it means the next remediation decision should combine CVSS with asset relevance, path coverage and cost. NVD explicitly states that CVSS is not a measure of risk; reference scores and URLs are in `cvss_priority_comparison.csv`.", "",
              "## Task 2 residual-threat coverage and treatments", ""]
    if threat_rows:
        portfolio_keys = sorted({(r["strategy"], int(r["budget_percent"])) for r in threat_rows})
        for strategy, pct in portfolio_keys:
            subset = [r for r in threat_rows if r["strategy"] == strategy and int(r["budget_percent"]) == pct]
            counts = Counter(r["coverage_status"] for r in subset)
            uncovered = [r for r in subset if r["coverage_status"] == "NO_DIRECT_PREVENTIVE_CONTROL"]
            categories = Counter(r["stride_category"] for r in uncovered)
            lines.append(f"- **{pct}% {strategy}:** {counts.get('DIRECT_PREVENTIVE_CONTROL_SELECTED', 0)} direct preventive, "
                         f"{counts.get('INDIRECT_OR_PARTIAL_CONTROL_SELECTED', 0)} indirect/partial, "
                         f"{counts.get('CONTROL_AVAILABLE_NOT_SELECTED', 0)} available but not selected, "
                         f"{len(uncovered)} without a direct preventive control.")
            if categories:
                lines.append("  Less-covered STRIDE categories: " + ", ".join(f"{k} ({v})" for k, v in categories.most_common()) + ".")
        lines.append("Recommended treatment for uncovered threats is **REDUCE** because the input does not provide risk appetite, insurance terms or business-continuity constraints that would justify accepting, transferring or avoiding the exposure. The CSV proposes category-specific controls: tamper-evident logging for Repudiation; DDoS protection, rate limiting and redundancy for Denial of Service; phishing-resistant MFA and mutual authentication for Spoofing; patching, least privilege, segmentation and encryption for Information Disclosure/Tampering/Elevation of Privilege. Transfer (e.g. cyber-insurance) may complement but does not replace technical risk reduction; acceptance requires explicit risk-owner approval.")
    lines += [
        "",
        "## Important input caveats", "",
        "- The JSON mitigation descriptions and target lists are authoritative. M12 lists T6, T9 and T4; it does not list T8. The optimizer does not silently expand M12 to T8.",
        "- M10/M11/M13 block only the exact flow selectors and ports in `network.json`.",
        "- M14 has an input-scope ambiguity: its description says 'all servers', while the machine-readable scope is 'all-hosts'. The implementation follows the explicit scope field and flags this for confirmation before operational deployment.",
        "- M18 is detection-only and has no quantified reduction in attack-path feasibility or risk in this implementation.",
        "- `cvss_priority_comparison.csv` contains a small, sourced NVD reference set for comparison; it is not a complete CVSS inventory. The local network and mapping files do not themselves contain CVSS scores.",
        "- A zero residual path-risk score means no currently enumerated path remains under the modeled controls. It does not mean organizational residual risk is zero: uncovered Task 2 threats, unmodeled dependencies and operational failures remain.",
        "- Results inherit the completeness limits and assumptions of the Step 4 attack-path enumeration.",
        "",
        "## References",
        "",
        "- NVD, CVE-2021-44228 (CVSS v3.1 Base Score 10.0): https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
        "- NVD, CVE-2017-5638 (CVSS v3.1 Base Score 9.8): https://nvd.nist.gov/vuln/detail/CVE-2017-5638",
        "- NVD, CVE-2011-2523 (CVSS v3.1 Base Score 9.8): https://nvd.nist.gov/vuln/detail/CVE-2011-2523",
        "- NVD, CVE-2019-0708 (CVSS v3.1 Base Score 9.8): https://nvd.nist.gov/vuln/detail/CVE-2019-0708",
        "- NVD, CVE-2022-26134 (CVSS v3.1 Base Score 9.8): https://nvd.nist.gov/vuln/detail/CVE-2022-26134",
        "- NVD, Vulnerability Metrics / CVSS: https://nvd.nist.gov/vuln-metrics/cvss",
        "",
    ]
    return "\n".join(lines)


def run(network_path: Path = DEFAULT_NETWORK, graph_path: Path = DEFAULT_GRAPH,
        threats_path: Path = DEFAULT_THREATS, cvss_path: Path = DEFAULT_CVSS,
        output_dir: Path = DEFAULT_OUTPUT, budget_percents: tuple[int, ...] = (30, 60),
        methods: tuple[str, ...] = ("greedy", "exact"), manual_selection: list[str] | None = None,
        manual_budget: int | None = None) -> dict[str, Any]:
    run_start = time.perf_counter()
    for p in (network_path, graph_path):
        if not p.exists():
            raise FileNotFoundError(f"Required input not found: {p}")
    network = load_json(network_path)
    graph = load_json(graph_path)
    threats = read_csv(threats_path)
    cvss_rows = read_csv(cvss_path)

    mitigations = list(network.get("mitigations", []))
    mitigation_by_id = {m["id"]: m for m in mitigations}
    if not mitigations:
        raise ValueError("network.json does not define mitigations.")
    total_cost = int(network.get("total_mitigation_cost", sum(int(m["cost"]) for m in mitigations)))
    computed_cost = sum(int(m["cost"]) for m in mitigations)
    if computed_cost != total_cost:
        raise ValueError(f"Mitigation cost mismatch: metadata={total_cost}, sum of controls={computed_cost}.")

    effects = mitigation_effects(network, graph)
    path_rows, candidates, candidate_bit, indexes = _build_path_effect_index(network, graph, effects)
    baseline_eval = evaluate_subset(path_rows, [], effects, network)
    grouped = indexes["groups"]
    scale_id = indexes["scale_id"]
    scale_factor = indexes["scale_factor"]

    portfolio_rows: list[dict[str, Any]] = []
    portfolio_evaluations: dict[tuple[int, str], dict[str, Any]] = {}
    optimizer_records: dict[tuple[int, str], dict[str, Any]] = {}
    for percent in budget_percents:
        if percent not in (30, 60):
            raise ValueError("The assignment budgets are 30% and 60%; only 30 and 60 are accepted.")
        budget = round(total_cost * percent / 100)
        for method in methods:
            if method == "greedy":
                optimizer = greedy_optimize(path_rows, candidates, mitigation_by_id, effects, network, budget)
            elif method == "exact":
                optimizer = exact_optimize(candidates, mitigation_by_id, candidate_bit, grouped,
                                           scale_id, scale_factor, budget)
            else:
                raise ValueError(f"Unknown method: {method}")
            evaluation = evaluate_subset(path_rows, optimizer["selected_ids"], effects, network)
            record = _portfolio_record(method.upper(), percent, budget, optimizer, evaluation, baseline_eval)
            record["goal_results"] = evaluation["goal_results"]
            portfolio_rows.append(record)
            portfolio_evaluations[(percent, method)] = evaluation
            optimizer_records[(percent, method)] = optimizer

    # Optional arbitrary mitigation subset for the explicit 
    # Optional arbitrary mitigation subset for the explicit apply-any-subset requirement.
    manual_result = None
    if manual_selection is not None:
        unknown = set(manual_selection) - set(mitigation_by_id)
        if unknown:
            raise ValueError("Unknown mitigation ID(s): " + ", ".join(sorted(unknown)))
        manual_cost = sum(int(mitigation_by_id[mid]["cost"]) for mid in set(manual_selection))
        budget = manual_budget if manual_budget is not None else total_cost
        if manual_cost > budget:
            raise ValueError(f"Manual selection costs €{manual_cost:,}, exceeding budget €{budget:,}.")
        manual_eval = evaluate_subset(path_rows, manual_selection, effects, network)
        manual_result = {"budget_eur": budget, "spent_eur": manual_cost,
                         "selected_ids": sorted(set(manual_selection)),
                         "evaluation": manual_eval}

    # Critical single edge and critical (host,CVE) aggregate: count distinct paths.
    edge_rows, critical_vulns = _critical_edge_rows(graph)
    cvss_comparison = _cvss_comparison_rows(cvss_rows, critical_vulns, network)

    overview_rows = []
    goal_rows = []
    selected_rows = []
    residual_rows = []
    coverage_rows = []
    for p in portfolio_rows:
        key = (p["budget_percent"], p["strategy"].lower())
        evaluation = portfolio_evaluations[key]
        for goal in evaluation["goal_results"]:
            goal_rows.append({
                "strategy": p["strategy"], "budget_percent": p["budget_percent"],
                "budget_eur": p["budget_eur"], "spent_eur": p["spent_eur"],
                "goal_id": goal["goal_id"], "baseline_target_risk": goal["baseline_target_risk"],
                "residual_target_risk": goal["residual_target_risk"],
                "baseline_paths": goal["baseline_paths"], "surviving_paths": goal["surviving_paths"],
                "prevented_paths": goal["prevented_paths"],
                "baseline_formal_paths": goal["baseline_formal_paths"],
                "surviving_formal_paths": goal["surviving_formal_paths"],
                "baseline_partial_paths": goal["baseline_partial_paths"],
                "surviving_partial_paths": goal["surviving_partial_paths"],
                "residual_risk_level": goal["residual_risk_level"],
            })
        overview_rows.append({k: p[k] for k in ["strategy", "budget_percent", "budget_eur", "spent_eur",
                                               "unused_budget_eur", "aggregate_baseline_path_risk",
                                               "aggregate_residual_path_risk", "aggregate_risk_reduction_percent",
                                               "baseline_paths", "surviving_paths", "prevented_paths",
                                               "optimization_seconds", "exact_subsets_considered", "exact_feasible_subsets"]})
        for mid in p["selected_ids"]:
            m = mitigation_by_id[mid]
            effect = effects[mid]
            selected_rows.append({
                "strategy": p["strategy"], "budget_percent": p["budget_percent"],
                "budget_eur": p["budget_eur"], "spent_eur": p["spent_eur"],
                "mitigation_id": mid, "name": m["name"], "type": m["type"],
                "cost_eur": int(m["cost"]), "effect_kind": effect["effect_kind"],
                "affected_edge_count": effect["affected_edge_count"], "rationale": effect["rationale"],
            })
        for r in evaluation["path_results"]:
            residual_rows.append({"strategy": p["strategy"], "budget_percent": p["budget_percent"],
                                  "budget_eur": p["budget_eur"], "spent_eur": p["spent_eur"], **r})

    for mid, effect in effects.items():
        edge_ids = set(effect["affected_edge_ids"])
        affected_paths = [p for p in path_rows if edge_ids.intersection(p["steps"])]
        coverage_rows.append({
            "mitigation_id": mid, "name": effect["name"], "type": effect["type"],
            "cost_eur": effect["cost_eur"], "effect_kind": effect["effect_kind"],
            "affected_edge_count": effect["affected_edge_count"],
            "affected_path_count": len(affected_paths),
            "affected_goal_ids": ";".join(sorted({p["goal_id"] for p in affected_paths})),
            "rationale": effect["rationale"],
        })

    threat_portfolios = [{"strategy": p["strategy"], "budget_percent": p["budget_percent"],
                          "selected_ids": p["selected_ids"]} for p in portfolio_rows]
    threat_rows = _threat_coverage_rows(threats, network, graph, threat_portfolios) if threats else []

    result = {
        "schema_version": "2.0",
        "total_mitigation_cost_eur": total_cost,
        "budgets": {str(p): round(total_cost * p / 100) for p in budget_percents},
        "path_count": len(path_rows),
        "baseline": {
            "aggregate_path_risk": baseline_eval["aggregate_residual_path_risk"],
            "surviving_paths": baseline_eval["surviving_paths"],
            "goals": baseline_eval["goal_results"],
        },
        "optimization_objective": "Minimize the sum of residual ordinal attack-path risk scores; tie-break by surviving path count, spend, and number of controls.",
        "strategies": portfolio_rows,
        "mitigation_effects": effects,
        "critical_edge": edge_rows[0] if edge_rows else None,
        "critical_vulnerability": critical_vulns[0] if critical_vulns else None,
        "manual_selection": manual_result,
        "assumptions": [
            "Patch controls remove only modeled CVE edges matching the exact host/CVE pair.",
            "Block-flow controls remove only transitions matching the exact source selector, destination selector and port; zone selectors are resolved through the host inventory.",
            "Trust and misconfiguration controls affect only the separate supporting transitions, not CVE-only MultiGraph edges.",
            "M14 doubles the estimated time contribution of covered CVE exploit transitions and halves path likelihood once per affected path. This is an analyst modeling assumption, not measured efficacy.",
            "M14 has scope='all-hosts' in the machine-readable input, while its description says 'all servers'. The implementation follows the explicit scope field; confirm this scope interpretation with the risk owner before operational deployment.",
            "M18 is detection-only and has no quantified prevention effect; it is excluded from risk-minimizing portfolios but may be applied manually.",
            "Exact optimization exhaustively enumerates every subset of controls with a quantified path-risk effect. Controls with zero modeled effect cannot improve the objective.",
            "The objective sums ordinal path-risk scores; it is not expected monetary loss or a calibrated probability.",
            "Risk per goal after mitigation is max residual risk among surviving paths; surviving-path counts include formal and partial-data-access paths.",
            "Threat-treatment suggestions default to REDUCE because risk appetite, insurance terms and business constraints are not supplied.",
        ],
        "warnings": [],
    }
    if not threats:
        result["warnings"].append(f"Task 2 threat table not found or empty: {threats_path}; residual-threat coverage CSV not generated.")
    if not cvss_rows:
        result["warnings"].append(f"CVSS reference CSV not found or empty: {cvss_path}; CVSS-vs-path comparison omitted.")

    m14 = next((m for m in mitigations if m.get("id") == "M14"), None)
    if m14 and str(m14.get("scope", "")).casefold() == "all-hosts" and "all servers" in str(m14.get("name", "")).casefold():
        result["warnings"].append(
            "M14 scope ambiguity: network.json specifies scope='all-hosts', while the description says 'all servers'. "
            "The optimizer follows the explicit all-hosts scope; confirm the intended deployment scope before operational use."
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    write_json(output_dir / "mitigation_results.json", result)
    write_csv(output_dir / "portfolio_comparison.csv",
              ["strategy", "budget_percent", "budget_eur", "spent_eur", "unused_budget_eur",
               "aggregate_baseline_path_risk", "aggregate_residual_path_risk", "aggregate_risk_reduction_percent",
               "baseline_paths", "surviving_paths", "prevented_paths", "optimization_seconds",
               "exact_subsets_considered", "exact_feasible_subsets"], overview_rows)
    write_csv(output_dir / "before_after_by_goal.csv",
              ["strategy", "budget_percent", "budget_eur", "spent_eur", "goal_id", "baseline_target_risk",
               "residual_target_risk", "baseline_paths", "surviving_paths", "prevented_paths",
               "baseline_formal_paths", "surviving_formal_paths", "baseline_partial_paths",
               "surviving_partial_paths", "residual_risk_level"], goal_rows)
    write_csv(output_dir / "selected_mitigations.csv",
              ["strategy", "budget_percent", "budget_eur", "spent_eur", "mitigation_id", "name", "type",
               "cost_eur", "effect_kind", "affected_edge_count", "rationale"], selected_rows)
    write_csv(output_dir / "residual_path_risk.csv",
              ["strategy", "budget_percent", "budget_eur", "spent_eur", "path_id", "scenario_id", "goal_id",
               "goal_status", "path_model", "survives", "treatment", "blocking_mitigations",
               "baseline_likelihood", "residual_likelihood", "impact", "baseline_risk", "residual_risk",
               "baseline_mtao_hours", "residual_mtao_hours", "m14_applied"], residual_rows)
    write_csv(output_dir / "mitigation_coverage.csv",
              ["mitigation_id", "name", "type", "cost_eur", "effect_kind", "affected_edge_count",
               "affected_path_count", "affected_goal_ids", "rationale"], coverage_rows)
    write_csv(output_dir / "critical_edge_analysis.csv",
              ["edge_id", "edge_kind", "label", "cve", "trust_id", "misconfiguration_id", "source", "target",
               "source_host", "target_host", "paths_broken_if_removed", "affected_goals", "recommendation"], edge_rows)
    write_csv(output_dir / "critical_vulnerability_analysis.csv",
              ["target_host", "cve", "paths_broken_if_all_edges_removed", "path_ids"], critical_vulns)
    write_csv(output_dir / "task2_residual_threats.csv",
              ["strategy", "budget_percent", "threat_id", "element", "stride_category", "violated_property",
               "related_hosts", "related_cves", "related_attack_path_count", "available_matching_controls",
               "selected_matching_controls", "selected_direct_controls", "selected_indirect_controls",
               "detection_only_control_available", "coverage_status", "recommended_treatment", "treatment_rationale"], threat_rows)
    write_csv(output_dir / "cvss_priority_comparison.csv",
              ["host_id", "host_name", "cve", "cvss_version", "cvss_base_score", "severity",
               "goal_paths_affected", "matching_patch_mitigations", "nvd_url"], cvss_comparison)

    report_text = _build_report(network, graph, portfolio_rows, threat_rows, edge_rows, critical_vulns, total_cost)
    (output_dir / "step5_results.md").write_text(report_text, encoding="utf-8")
    chart_paths = _render_charts(portfolio_rows, goal_rows, edge_rows, output_dir)
    elapsed_total = time.perf_counter() - run_start
    metrics = {
        "total_execution_seconds": round(elapsed_total, 6),
        "path_count_evaluated": len(path_rows),
        "exact_subset_count_per_budget": max((p.get("exact_subsets_considered") or 0 for p in portfolio_rows), default=0),
        "optimizers": [{"strategy": p["strategy"], "budget_percent": p["budget_percent"],
                        "optimization_seconds": p["optimization_seconds"]} for p in portfolio_rows],
        "charts": chart_paths,
    }
    write_json(output_dir / "mitigation_computation_metrics.json", metrics)

    print("MITIGATE completed successfully")
    print(f"  Mitigation cost universe: €{total_cost:,}")
    print(f"  Attack paths evaluated: {len(path_rows)}")
    for p in portfolio_rows:
        print(f"  {p['budget_percent']}% {p['strategy']}: budget €{p['budget_eur']:,}; spent €{p['spent_eur']:,}; "
              f"risk reduction {p['aggregate_risk_reduction_percent']:.2f}%; "
              f"surviving paths {p['surviving_paths']}/{p['baseline_paths']}; "
              f"selected {','.join(p['selected_ids']) or 'none'}")
    if edge_rows:
        print(f"  Critical edge: {edge_rows[0]['edge_id']} ({edge_rows[0]['label']}) breaks "
              f"{edge_rows[0]['paths_broken_if_removed']} enumerated paths")
    if critical_vulns:
        print(f"  Critical vulnerability: {critical_vulns[0]['cve']} on {critical_vulns[0]['target_host']} "
              f"appears in {critical_vulns[0]['paths_broken_if_all_edges_removed']} paths")
    print(f"  Output: {output_dir}")
    print(f"  Total execution time: {elapsed_total:.3f}s")
    if result["warnings"]:
        print(f"  Warnings: {len(result['warnings'])}")
        for warning in result["warnings"]:
            print(f"    - {warning}")
    return result


def _render_charts(portfolios: list[dict[str, Any]], goal_rows: list[dict[str, Any]],
                   critical_edges: list[dict[str, Any]], output_dir: Path) -> list[str]:
    try:
        import matplotlib.pyplot as plt
    except Exception:
        return []
    generated = []
    goal_ids = sorted({r["goal_id"] for r in goal_rows})
    labels, values = [], []
    for goal_id in goal_ids:
        baseline = next((r["baseline_target_risk"] for r in goal_rows if r["goal_id"] == goal_id), 0)
        labels.append(f"{goal_id}\nBefore")
        values.append(float(baseline))
        for budget in (30, 60):
            for strategy in ("GREEDY", "EXACT"):
                row = next((r for r in goal_rows if r["goal_id"] == goal_id and r["budget_percent"] == budget and r["strategy"] == strategy), None)
                if row:
                    labels.append(f"{goal_id}\n{budget}% {strategy.title()}")
                    values.append(float(row["residual_target_risk"]))
    fig, ax = plt.subplots(figsize=(max(10, len(labels) * 0.65), 5))
    ax.bar(range(len(labels)), values)
    ax.set_xticks(range(len(labels)), labels, rotation=35, ha="right")
    ax.set_ylabel("Maximum residual path-risk score")
    ax.set_title("Risk per goal — before and after mitigation portfolios")
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout()
    path = output_dir / "risk_by_goal_before_after.png"
    fig.savefig(path, dpi=180)
    plt.close(fig)
    generated.append(path.name)

    fig, ax = plt.subplots(figsize=(8, 5))
    x_labels = [f"{p['budget_percent']}% {p['strategy']}" for p in portfolios]
    reduction = [p["aggregate_risk_reduction_percent"] for p in portfolios]
    ax.bar(x_labels, reduction)
    ax.set_ylabel("Aggregate path-risk reduction (%)")
    ax.set_title("Greedy vs exact — path-risk reduction")
    ax.grid(axis="y", alpha=0.25)
    fig.tight_layout()
    path = output_dir / "greedy_vs_exact.png"
    fig.savefig(path, dpi=180)
    plt.close(fig)
    generated.append(path.name)

    top = critical_edges[:10]
    if top:
        fig, ax = plt.subplots(figsize=(9, 5))
        ax.barh([r["edge_id"] + " " + r["label"][:28] for r in reversed(top)],
                [int(r["paths_broken_if_removed"]) for r in reversed(top)])
        ax.set_xlabel("Distinct enumerated paths containing edge")
        ax.set_title("Most path-central edges (single-edge removal analysis)")
        ax.grid(axis="x", alpha=0.25)
        fig.tight_layout()
        path = output_dir / "critical_edges.png"
        fig.savefig(path, dpi=180)
        plt.close(fig)
        generated.append(path.name)
    return generated


def apply_any_subset(network: dict[str, Any], graph: dict[str, Any], selected_ids: list[str],
                     budget_eur: int | None = None) -> dict[str, Any]:
    """Apply an arbitrary mitigation subset and recompute path/goal risk."""
    by_id = {m["id"]: m for m in network.get("mitigations", [])}
    unknown = set(selected_ids) - set(by_id)
    if unknown:
        raise ValueError("Unknown mitigation IDs: " + ", ".join(sorted(unknown)))
    cost = sum(int(by_id[mid]["cost"]) for mid in set(selected_ids))
    if budget_eur is not None and cost > budget_eur:
        raise ValueError(f"Selected controls cost €{cost:,}, above budget €{budget_eur:,}.")
    effects = mitigation_effects(network, graph)
    rows, _candidates, _bits, _idx = _build_path_effect_index(network, graph, effects)
    evaluation = evaluate_subset(rows, selected_ids, effects, network)
    return {"selected_ids": sorted(set(selected_ids)), "spent_eur": cost, **evaluation}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Apply ACME mitigations and compare greedy/exact portfolios at 30% and 60% budgets.")
    parser.add_argument("--network", type=Path, default=DEFAULT_NETWORK)
    parser.add_argument("--attack-graph", type=Path, default=DEFAULT_GRAPH)
    parser.add_argument("--threats", type=Path, default=DEFAULT_THREATS)
    parser.add_argument("--cvss-reference", type=Path, default=DEFAULT_CVSS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--budgets", type=int, nargs="+", default=[30, 60])
    parser.add_argument("--methods", nargs="+", choices=["greedy", "exact"], default=["greedy", "exact"])
    parser.add_argument("--select", type=str, default=None, help="Apply any subset, e.g. --select M01,M07,M12.")
    parser.add_argument("--budget-eur", type=int, default=None, help="Optional budget cap for --select; defaults to full mitigation cost.")
    args = parser.parse_args(argv)
    try:
        manual = [x.strip() for x in args.select.split(",") if x.strip()] if args.select else None
        if manual is not None:
            network = load_json(args.network)
            graph = load_json(args.attack_graph)
            result = apply_any_subset(network, graph, manual, args.budget_eur)
            out = args.output / "manual_selection"
            out.mkdir(parents=True, exist_ok=True)
            write_json(out / "manual_selection.json", result)
            write_csv(out / "manual_path_risk.csv",
                      ["path_id", "scenario_id", "goal_id", "goal_status", "path_model", "survives", "treatment",
                       "blocking_mitigations", "baseline_risk", "residual_risk", "baseline_mtao_hours", "residual_mtao_hours"],
                      result["path_results"])
            print(f"Manual subset: {','.join(result['selected_ids'])}; spent €{result['spent_eur']:,}; "
                  f"surviving paths {result['surviving_paths']}")
            print(f"Output: {out}")
            return 0
        if not set(args.budgets).issubset({30, 60}):
            parser.error("--budgets accepts only 30 and/or 60 to match the assignment.")
        run(args.network, args.attack_graph, args.threats, args.cvss_reference, args.output,
            tuple(args.budgets), tuple(args.methods))
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
