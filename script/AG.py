#!/usr/bin/env python3
"""Generate the ACME Retail vulnerability MultiGraph for HW3.

The primary graph follows the course definition:
  * node identity is exactly <privilege, host>;
  * directed edges represent a vulnerability (CVE) that changes the
    attacker's privilege/state on a target host;
  * edge preconditions describe the source privilege, vulnerable service,
    firewall permission and rule-specific prerequisites;
  * edge postconditions explicitly state the privilege gained.

Trust relationships and authentication misconfigurations are retained as
SUPPORTING transitions outside the primary MultiGraph. They are used only by
the extended path/risk analysis and are rendered separately, never presented
as CVE exploit edges.

No vulnerability is executed. All results are model-based and conditional on
the supplied inventory, firewall rules and analyst outcome assumptions.
"""
from __future__ import annotations

import argparse
import csv
import html
import json
import shutil
import subprocess
import sys
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_NETWORK = ROOT / "data/network.json"
DEFAULT_LOADER = ROOT / "output/loader"
DEFAULT_STRIDE = ROOT / "output/stride"
DEFAULT_MAPPER = ROOT / "output/mapper"
DEFAULT_OUTPUT = ROOT / "output/attack_graph"
DEFAULT_RULES = ROOT / "data/stride_cve_rules.json"

LIKELIHOOD = {"SUPPORTED": 4, "CONDITIONAL": 2}

# Analyst-assigned planning estimates (hours per transition). The supplied
# ACME JSON does not contain measured exploit-time observations. These values
# are explicit assumptions used only to estimate path MTAO; they are not
# empirical measurements or vendor exploit-time claims.
MTAO_HOURS_BY_TRANSITION = {
    "remote": 2.0,
    "local": 1.0,
    "trust_use": 0.5,
    "misconfiguration_access": 1.0,
}
HOST_EXEC_PRIVILEGES = {"user", "root", "domain_admin"}
PRIVILEGE_ORDER = {"none": 0, "database_user": 1, "service_identity": 1,
                   "user": 2, "root": 3, "domain_admin": 3}

# Explicit analyst mapping from a CVE's documented effect to the postcondition
# used by the privilege-state graph. This mapping is intentionally separate
# from the host account inventory: the presence of a root account never proves
# that an exploit grants root.
#
# "privilege" values are the state acquired on the target host:
#   user            = host-level non-administrative code execution
#   root            = host-level administrative/SYSTEM-equivalent access
#   domain_admin    = domain-level administration (not an OS shell assertion)
#   database_user   = database identity only; not host-level code execution
#   service_identity= application/service identity only; not an OS shell
#
# Non-privilege-disclosure vulnerabilities are documented separately and are
# not converted into privilege-escalation edges.
CVE_OUTCOMES: dict[str, dict[str, Any]] = {
    "CVE-2021-41773": {
        "category": "E", "privilege": "user", "scope": "host",
        "effect": "Conditional CGI-based code execution; the supplied rules state that CGI configuration is unknown.",
        "basis": "If the additional CGI prerequisite is met, execution is modeled under the declared www-data user context.",
        "force_conditional": True,
    },
    "CVE-2021-26855": {
        "category": "S", "privilege": "service_identity", "scope": "service",
        "effect": "Exchange server-side request forgery may authenticate as the Exchange server identity.",
        "basis": "Service identity only; this does not assert an OS shell or root privilege.",
        "force_conditional": False,
    },
    "CVE-2017-0144": {
        "category": "E", "privilege": "root", "scope": "host",
        "effect": "SMBv1 remote code execution.",
        "basis": "The graph uses root as a Windows SYSTEM/administrative-equivalent abstraction; exploit configuration and patch state remain conditional.",
        "force_conditional": True,
    },
    "CVE-2019-0708": {
        "category": "E", "privilege": "root", "scope": "host",
        "effect": "Remote Desktop Services code execution.",
        "basis": "The graph uses root as a Windows SYSTEM/administrative-equivalent abstraction; configuration-dependent protections are not supplied.",
        "force_conditional": True,
    },
    "CVE-2021-34527": {
        "category": "E", "privilege": "root", "scope": "host",
        "effect": "Print Spooler code execution/privilege escalation.",
        "basis": "The graph uses root as a Windows SYSTEM/administrative-equivalent abstraction; patch state and exploit prerequisites are not independently validated.",
        "force_conditional": True,
    },
    "CVE-2020-1472": {
        "category": "E", "privilege": "domain_admin", "scope": "host",
        "effect": "Netlogon authentication weakness may grant domain-level privileges.",
        "basis": "domain_admin is kept distinct from an OS root shell; it is considered equivalent to the G2 domain-takeover requirement only for H13.",
        "force_conditional": True,
    },
    "CVE-2017-7494": {
        "category": "E", "privilege": "user", "scope": "host",
        "effect": "Samba remote code execution associated with writable shares.",
        "basis": "The service execution identity is not specified; user is used as a conservative non-root postcondition.",
        "force_conditional": True,
    },
    "CVE-2022-26134": {
        "category": "E", "privilege": "user", "scope": "host",
        "effect": "Confluence unauthenticated remote code execution.",
        "basis": "Application-level code execution is modeled as user; no OS root privilege is inferred.",
        "force_conditional": False,
    },
    "CVE-2021-22205": {
        "category": "E", "privilege": "user", "scope": "host",
        "effect": "GitLab file-processing remote code execution.",
        "basis": "Application-level code execution is modeled as user; no OS root privilege is inferred.",
        "force_conditional": False,
    },
    "CVE-2017-5638": {
        "category": "E", "privilege": "user", "scope": "host",
        "effect": "Apache Struts remote code execution.",
        "basis": "The H17 inventory declares the tomcat account as user; the postcondition is limited to that non-root service context.",
        "force_conditional": False,
    },
    "CVE-2022-0847": {
        "category": "E", "privilege": "root", "scope": "host",
        "effect": "Dirty Pipe local privilege escalation.",
        "basis": "Local user execution on the same host is a mandatory source precondition; postcondition is root.",
        "force_conditional": True,
    },
    "CVE-2021-44228": {
        "category": "E", "privilege": "user", "scope": "host",
        "effect": "Log4j remote code execution when vulnerable lookup functionality is reachable.",
        "basis": "Application/service execution is conservatively represented as user because the effective service account is not established.",
        "force_conditional": True,
    },
    "CVE-2012-2122": {
        "category": "S", "privilege": "database_user", "scope": "database",
        "effect": "MySQL authentication bypass in affected builds.",
        "basis": "The postcondition is database_user only; it does not grant an operating-system user or shell.",
        "force_conditional": True,
    },
    "CVE-2016-5195": {
        "category": "E", "privilege": "root", "scope": "host",
        "effect": "Dirty COW local operating-system privilege escalation.",
        "basis": "Requires a host-level user foothold on the same host; a database_user state is not sufficient.",
        "force_conditional": True,
    },
    "CVE-2022-22965": {
        "category": "E", "privilege": "user", "scope": "host",
        "effect": "Spring data-binding remote code execution in affected deployment environments.",
        "basis": "Application-level code execution is conservatively modeled as user; deployment configuration is incomplete.",
        "force_conditional": True,
    },
    "CVE-2018-7600": {
        "category": "E", "privilege": "user", "scope": "host",
        "effect": "Drupal remote code execution.",
        "basis": "Application-level code execution is conservatively modeled as user; no OS root privilege is inferred.",
        "force_conditional": False,
    },
    "CVE-2021-4034": {
        "category": "E", "privilege": "root", "scope": "host",
        "effect": "Polkit local privilege escalation.",
        "basis": "Requires a host-level user execution state on the same host; network/database access alone is insufficient.",
        "force_conditional": True,
    },
    "CVE-2021-3156": {
        "category": "E", "privilege": "root", "scope": "host",
        "effect": "Sudo local privilege escalation.",
        "basis": "Requires a host-level user execution state on the same host; network reachability alone is insufficient.",
        "force_conditional": True,
    },
}

NON_PRIVILEGE_EFFECTS = {
    "CVE-2011-2523": "Backdoor/RCE is deferred because the compromised build and required secondary listener are not established by the input model.",
    "CVE-2019-11510": "VPN arbitrary-file disclosure; credential recovery/reuse is not established as a privilege transition.",
    "CVE-2018-15473": "SSH account-name enumeration; it does not provide authenticated access or a privilege transition.",
    "CVE-2021-43798": "Grafana directory traversal/file disclosure; no host privilege transition is established.",
}


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as handle:
        return json.load(handle)


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_csv(path: Path, fields: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def state_id(privilege: str, host: str) -> str:
    """The node key is exactly the <privilege, host> pair."""
    return f"<{privilege},{host}>"


def _status(value: str | None, force_conditional: bool = False) -> str:
    if force_conditional or value != "SUPPORTED":
        return "CONDITIONAL"
    return "SUPPORTED"


def _service_for_vulnerability(host: dict[str, Any], vuln: dict[str, Any]) -> dict[str, Any] | None:
    wanted = str(vuln.get("service", "")).casefold()
    return next((s for s in host.get("services", []) if str(s.get("name", "")).casefold() == wanted), None)


def _firewall_matches(fw_by_pair: dict[tuple[str, str], list[dict[str, Any]]],
                      source_host: str, target_host: str, target_port: int) -> list[dict[str, Any]]:
    return [edge for edge in fw_by_pair.get((source_host, target_host), [])
            if int(edge["port"]) == int(target_port)]


def _trust_matches(fw_by_pair: dict[tuple[str, str], list[dict[str, Any]]],
                   trust: dict[str, Any], target_services: list[dict[str, Any]]) -> list[dict[str, Any]]:
    trust_type = str(trust.get("type", "")).casefold()
    if trust_type == "ssh-key":
        candidates = [s for s in target_services
                      if str(s.get("name", "")).casefold() in {"ssh", "sshd"}
                      and int(s.get("port", 0)) == 22]
    elif "db-credentials" in trust_type:
        candidates = [s for s in target_services
                      if str(s.get("name", "")).casefold() in {"mysql", "postgres", "postgresql"}]
    elif "backup-agent" in trust_type:
        # The input does not declare the backup agent's application protocol.
        # Do not infer a database protocol from the word "backup".
        candidates = []
    elif "ci-deploy" in trust_type:
        candidates = [s for s in target_services if int(s.get("port", 0)) in {22, 443, 8080}]
    elif "runner-token" in trust_type:
        candidates = [s for s in target_services if int(s.get("port", 0)) in {22, 443}]
    elif "domain-admin" in trust_type or "cached-domain-admin" in trust_type:
        candidates = [s for s in target_services if int(s.get("port", 0)) in {389, 445, 636, 3268, 3269}]
    else:
        candidates = [s for s in target_services if int(s.get("port", 0)) > 0]

    allowed_ports = {int(s.get("port", 0)) for s in candidates if int(s.get("port", 0)) > 0}
    return [edge for edge in fw_by_pair.get((trust["from_host"], trust["to_host"]), [])
            if int(edge["port"]) in allowed_ports]


def _trust_post_privilege(trust: dict[str, Any]) -> str:
    trust_type = str(trust.get("type", "")).casefold()
    if "db-credentials" in trust_type or "backup-agent" in trust_type:
        return "database_user"
    if "ci-deploy" in trust_type or "runner-token" in trust_type:
        return "service_identity"
    if "domain-admin" in trust_type or "cached-domain-admin" in trust_type:
        return "domain_admin"
    return str(trust.get("grants", "user"))


def _trust_source_satisfied(current_privilege: str, trust: dict[str, Any]) -> bool:
    requirement = str(trust.get("requires", "user on source")).casefold()
    required_privilege = "root" if "root" in requirement or "domain_admin" in requirement else "user"
    if required_privilege == "root":
        return current_privilege in {"root", "domain_admin"}
    return current_privilege in HOST_EXEC_PRIVILEGES


def _impact_level(score: int) -> str:
    if score >= 15:
        return "Critical"
    if score >= 10:
        return "High"
    if score >= 5:
        return "Moderate"
    return "Low"


def _edge_risk_status(base_status: str, outcome: dict[str, Any], rule: dict[str, Any]) -> str:
    conditional_categories = set(rule.get("conditional_categories", []))
    force_conditional = bool(outcome.get("force_conditional")) or outcome["category"] in conditional_categories
    return _status(base_status, force_conditional)


def evaluate_local_preconditions(
    source_state: str, source_privilege: str, source_host: str, target_host: str,
    vulnerable_service: dict[str, Any] | None, rule: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate the preconditions for a same-host local privilege escalation."""
    port = int(vulnerable_service.get("port", 0)) if vulnerable_service else None
    checks = {
        "source_state_is_host_user": source_privilege == "user",
        "source_and_target_are_same_host": source_host == target_host,
        "vulnerable_component_is_inventoried": vulnerable_service is not None,
        "component_is_local_only_or_rule_allows_local_mode": bool(
            vulnerable_service is not None and (port == 0 or rule.get("mode") == "local_or_remote")
        ),
    }
    return {
        "type": "local_privilege_escalation",
        "source_state": source_state,
        "required_privilege": "user",
        "source_host": source_host,
        "target_host": target_host,
        "vulnerable_component": vulnerable_service.get("name") if vulnerable_service else None,
        "service_port": port,
        "network_access_required": False,
        "checks": checks,
        "satisfied": all(checks.values()),
        "description": "The attacker must already have host-level user execution on the same host and the vulnerable local component must be inventoried.",
    }


def evaluate_remote_preconditions(
    source_state: str, source_privilege: str, source_host: str, target_host: str,
    vulnerable_service: dict[str, Any] | None, port: int | None,
    firewall_match: dict[str, Any] | None, rule: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate the preconditions for a remote CVE exploit transition."""
    external_source = source_host == "INTERNET"
    checks = {
        "source_is_external_or_host_execution_state": external_source or source_privilege in HOST_EXEC_PRIVILEGES,
        "target_vulnerable_service_is_inventoried": vulnerable_service is not None,
        "target_service_port_is_valid": port is not None and int(port) > 0,
        "firewall_allows_exact_service_port": firewall_match is not None and port is not None
            and int(firewall_match.get("port", -1)) == int(port),
    }
    return {
        "type": "remote_vulnerability_exploit",
        "source_state": source_state,
        "required_privilege": "none (external)" if external_source else source_privilege,
        "source_host": source_host,
        "target_host": target_host,
        "target_vulnerable_service": vulnerable_service.get("name") if vulnerable_service else None,
        "target_port": port,
        "firewall_rule_id": firewall_match.get("rule_id") if firewall_match else None,
        "network_permission": "explicit allow matching the vulnerable service port",
        "vulnerability_condition": rule.get("condition", ""),
        "checks": checks,
        "satisfied": all(checks.values()),
        "description": (
            f"The source must be {source_host}; the target must expose "
            f"{vulnerable_service.get('name') if vulnerable_service else 'the vulnerable service'} "
            f"on a valid port; an explicit firewall allow must match that exact service port."
        ),
    }


def build_exploit_postcondition(
    cve: str, target_state: str, outcome: dict[str, Any]
) -> dict[str, Any]:
    """Build the explicit postcondition acquired after the modeled CVE exploit."""
    return {
        "target_state": target_state,
        "privilege_gained": str(outcome["privilege"]),
        "scope": str(outcome["scope"]),
        "effect": str(outcome["effect"]),
        "basis": str(outcome["basis"]),
        "cve": cve,
    }


def build_model(network: dict[str, Any], loader_graph: dict[str, Any], stride_rows: list[dict[str, Any]],
                stride_rules: dict[str, Any], mapping_rows: list[dict[str, Any]],
                max_hops: int = 10, max_paths_per_goal: int = 500) -> dict[str, Any]:
    """Build a vulnerability-only MultiGraph plus separate supporting transitions."""
    if max_hops < 1:
        raise ValueError("max_hops must be >= 1")
    if max_paths_per_goal < 1:
        raise ValueError("max_paths_per_goal must be >= 1")
    build_started = time.perf_counter()
    hosts = {h["id"]: h for h in network["network"]["hosts"]}
    scenarios = network.get("attacker_scenarios", [])
    goals = network.get("goals", [])
    rule_by_cve = stride_rules.get("rules", {})

    fw_by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for fw_edge in loader_graph.get("edges", []):
        if fw_edge.get("type") != "firewall_allows":
            continue
        src = str(fw_edge.get("source", ""))
        dst = str(fw_edge.get("target", ""))
        if src == "network:INTERNET":
            src_id = "INTERNET"
        elif src.startswith("host:"):
            src_id = src.split(":", 1)[1]
        else:
            continue
        if not dst.startswith("host:"):
            continue
        dst_id = dst.split(":", 1)[1]
        fw_by_pair[(src_id, dst_id)].append({
            "port": int(fw_edge["port"]), "rule_id": fw_edge.get("rule_id", ""),
        })
    for values in fw_by_pair.values():
        values.sort(key=lambda x: (x["port"], x["rule_id"]))

    threat_by_host_category: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in stride_rows:
        if row.get("host_id") and row.get("element_type") == "process":
            threat_by_host_category[(row["host_id"], row.get("category_code", ""))].append(row)

    techniques_by_cve: dict[str, str] = {}
    for row in mapping_rows:
        if row.get("Type") == "CVE":
            techniques_by_cve[row["ID"]] = row.get("ATTACK_Techniques", "")

    nodes: dict[str, dict[str, Any]] = {}
    vuln_edges: dict[str, dict[str, Any]] = {}
    supporting: dict[str, dict[str, Any]] = {}
    edge_key_to_id: dict[tuple[Any, ...], str] = {}
    support_key_to_id: dict[tuple[Any, ...], str] = {}
    counters = {"V": 0, "A": 0}

    def add_node(privilege: str, host_id: str, scenario_id: str, *, initial: bool = False) -> str:
        node_key = state_id(privilege, host_id)
        host = hosts.get(host_id)
        if node_key not in nodes:
            nodes[node_key] = {
                "id": node_key,
                "host_id": host_id,
                "host_name": host.get("name", host_id) if host else "External attacker",
                "privilege": privilege,
                "zone": host.get("zone") if host else "internet",
                "initial_for_scenarios": [],
                "reachable_in_scenarios": [],
                "goal_ids": [],
                "partial_goal_ids": [],
            }
        if scenario_id not in nodes[node_key]["reachable_in_scenarios"]:
            nodes[node_key]["reachable_in_scenarios"].append(scenario_id)
        if initial and scenario_id not in nodes[node_key]["initial_for_scenarios"]:
            nodes[node_key]["initial_for_scenarios"].append(scenario_id)
        return node_key

    def add_vulnerability_edge(source: str, target: str, *, cve: str, source_host: str,
                               target_host: str, service: str, port: int | None,
                               rule_id: str | None, status: str, mode: str,
                               preconditions: dict[str, Any], postconditions: dict[str, Any],
                               scenario_id: str) -> str:
        # Include the CVE and rule in the identity. Parallel edges between the
        # same pair of state nodes are intentionally retained (MultiGraph).
        key = (source, target, cve, rule_id, port, mode)
        if key in edge_key_to_id:
            edge_id = edge_key_to_id[key]
            if scenario_id not in vuln_edges[edge_id]["scenario_ids"]:
                vuln_edges[edge_id]["scenario_ids"].append(scenario_id)
            return edge_id
        counters["V"] += 1
        edge_id = f"V{counters['V']:04d}"
        vuln_edges[edge_id] = {
            "id": edge_id, "source": source, "target": target,
            "kind": "vulnerability_exploit", "cve": cve,
            "label": cve, "service": service, "port": port,
            "source_host": source_host, "target_host": target_host,
            "firewall_rule_id": rule_id, "mode": mode,
            "status": status, "scenario_ids": [scenario_id],
            "preconditions": preconditions, "postconditions": postconditions,
            "attack_techniques": techniques_by_cve.get(cve, ""),
            "likelihood_score": LIKELIHOOD[status],
            "estimated_time_hours": MTAO_HOURS_BY_TRANSITION[mode],
            "time_estimate_basis": "Analyst-assigned planning assumption; not an empirical measurement.",
        }
        edge_key_to_id[key] = edge_id
        return edge_id

    def add_supporting_transition(source: str, target: str, *, transition_type: str,
                                  transition_ref: str, label: str, source_host: str,
                                  target_host: str, port: int | None, rule_id: str | None,
                                  status: str, note: str, scenario_id: str,
                                  preconditions: dict[str, Any], postconditions: dict[str, Any]) -> str:
        key = (source, target, transition_type, transition_ref, port, rule_id)
        if key in support_key_to_id:
            edge_id = support_key_to_id[key]
            if scenario_id not in supporting[edge_id]["scenario_ids"]:
                supporting[edge_id]["scenario_ids"].append(scenario_id)
            return edge_id
        counters["A"] += 1
        edge_id = f"A{counters['A']:04d}"
        supporting[edge_id] = {
            "id": edge_id, "source": source, "target": target,
            "kind": transition_type, "reference": transition_ref,
            "label": label, "source_host": source_host,
            "target_host": target_host, "port": port,
            "firewall_rule_id": rule_id, "status": status,
            "scenario_ids": [scenario_id], "note": note,
            "preconditions": preconditions, "postconditions": postconditions,
            "likelihood_score": LIKELIHOOD[status],
            "estimated_time_hours": MTAO_HOURS_BY_TRANSITION.get(transition_type, 1.0),
            "time_estimate_basis": "Analyst-assigned planning assumption; not an empirical measurement.",
            "trust_id": transition_ref if transition_type == "trust_use" else None,
            "misconfiguration_id": transition_ref if transition_type == "misconfiguration_access" else None,
        }
        support_key_to_id[key] = edge_id
        return edge_id

    # Build reachable state space separately for each attacker scenario.
    scenario_starts: dict[str, str] = {}
    for scenario in scenarios:
        sid = scenario["id"]
        if scenario.get("entry_zone") == "internet":
            start_host = "INTERNET"
            start_privilege = "none"
        elif scenario.get("entry_host") in hosts:
            start_host = scenario["entry_host"]
            start_privilege = scenario.get("initial_privilege", "user")
        else:
            raise ValueError(f"Unsupported or invalid entry point for scenario {sid}: {scenario}")

        start = add_node(start_privilege, start_host, sid, initial=True)
        scenario_starts[sid] = start
        queue = deque([(start, 0)])
        expanded: set[str] = set()

        while queue:
            current_id, depth = queue.popleft()
            if current_id in expanded or depth >= max_hops:
                continue
            expanded.add(current_id)
            current = nodes[current_id]
            current_host = current["host_id"]
            current_privilege = current["privilege"]
            is_external = current_host == "INTERNET"
            can_pivot = current_privilege in HOST_EXEC_PRIVILEGES

            # 1. Vulnerability-based transitions: the ONLY edges in the
            # professor's primary MultiGraph.
            if can_pivot:
                local_host = hosts[current_host]
                for vuln in local_host.get("vulnerabilities", []):
                    cve = str(vuln.get("cve", "")).upper()
                    outcome = CVE_OUTCOMES.get(cve)
                    rule = rule_by_cve.get(cve, {})
                    if not outcome or rule.get("defer"):
                        continue
                    if rule.get("mode") not in {"local", "local_or_remote"}:
                        continue
                    service = _service_for_vulnerability(local_host, vuln)
                    service_port = int(service.get("port", 0)) if service else None
                    if service is None or (service_port != 0 and rule.get("mode") != "local_or_remote"):
                        continue
                    if current_privilege != "user":
                        continue
                    # Local exploit requires a host-level user state on the
                    # same host; database_user/service_identity never qualifies.
                    target_privilege = str(outcome["privilege"])
                    if target_privilege not in {"root", "domain_admin"}:
                        continue
                    threat_rows = threat_by_host_category.get((current_host, outcome["category"]), [])
                    base_status = next((r.get("feasibility") for r in threat_rows
                                        if r.get("feasibility") in {"SUPPORTED", "CONDITIONAL"}), "CONDITIONAL")
                    edge_status = _edge_risk_status(base_status, outcome, rule)
                    target_id = add_node(target_privilege, current_host, sid)
                    pre = evaluate_local_preconditions(
                        current_id, current_privilege, current_host, current_host, service, rule
                    )
                    if not pre["satisfied"]:
                        continue
                    post = build_exploit_postcondition(cve, target_id, outcome)
                    add_vulnerability_edge(
                        current_id, target_id, cve=cve, source_host=current_host,
                        target_host=current_host, service=str(vuln.get("service", "")),
                        port=service_port if service_port and service_port > 0 else None,
                        rule_id=None, status=edge_status, mode="local",
                        preconditions=pre, postconditions=post, scenario_id=sid,
                    )
                    if target_id not in expanded:
                        queue.append((target_id, depth + 1))

            # Remote exploitation is possible from an external actor or a
            # host-level execution state. Data-only/service-only states cannot pivot.
            if is_external or can_pivot:
                source_host = "INTERNET" if is_external else current_host
                for target_host, target in hosts.items():
                    if target_host == current_host:
                        continue
                    for vuln in target.get("vulnerabilities", []):
                        cve = str(vuln.get("cve", "")).upper()
                        outcome = CVE_OUTCOMES.get(cve)
                        rule = rule_by_cve.get(cve, {})
                        if not outcome or rule.get("defer"):
                            continue
                        if rule.get("mode") not in {"remote", "local_or_remote"}:
                            continue
                        if not (outcome["category"] in rule.get("categories", [])):
                            continue
                        service = _service_for_vulnerability(target, vuln)
                        if service is None:
                            continue
                        port = int(service.get("port", 0))
                        if port <= 0:
                            continue
                        matches = _firewall_matches(fw_by_pair, source_host, target_host, port)
                        if not matches:
                            continue
                        match = matches[0]
                        threat_rows = threat_by_host_category.get((target_host, outcome["category"]), [])
                        base_status = next((r.get("feasibility") for r in threat_rows
                                            if r.get("feasibility") in {"SUPPORTED", "CONDITIONAL"}), None)
                        if base_status is None:
                            # A direct source-to-service firewall match is known,
                            # but STRIDE may have deferred because no initial
                            # scenario controlled the source at the time of its run.
                            base_status = "CONDITIONAL"
                        edge_status = _edge_risk_status(base_status, outcome, rule)
                        target_privilege = str(outcome["privilege"])
                        target_id = add_node(target_privilege, target_host, sid)
                        pre = evaluate_remote_preconditions(
                            current_id, current_privilege, source_host, target_host,
                            service, port, match, rule
                        )
                        if not pre["satisfied"]:
                            continue
                        post = build_exploit_postcondition(cve, target_id, outcome)
                        add_vulnerability_edge(
                            current_id, target_id, cve=cve, source_host=source_host,
                            target_host=target_host, service=str(service.get("name", "")),
                            port=port, rule_id=match.get("rule_id"), status=edge_status,
                            mode="remote", preconditions=pre, postconditions=post,
                            scenario_id=sid,
                        )
                        if target_id not in expanded:
                            queue.append((target_id, depth + 1))

            # 2. Supporting transitions are retained separately; they are not
            # vulnerability edges and therefore are not members of the MultiGraph.
            if can_pivot:
                source_host = current_host
                # Explicit authentication misconfigurations.
                for target_host, target in hosts.items():
                    for misconfig in target.get("misconfigurations", []):
                        service = next((s for s in target.get("services", [])
                                        if str(s.get("name", "")).casefold() == str(misconfig.get("service", "")).casefold()), None)
                        if service is None or int(service.get("port", 0)) <= 0:
                            continue
                        matches = _firewall_matches(fw_by_pair, source_host, target_host, int(service["port"]))
                        if not matches:
                            continue
                        match = matches[0]
                        target_privilege = str(misconfig.get("grants", "user"))
                        target_id = add_node(target_privilege, target_host, sid)
                        pre = {
                            "source_state": current_id,
                            "target_service": service.get("name"),
                            "target_port": int(service["port"]),
                            "firewall_rule_id": match.get("rule_id"),
                            "description": "A usable default credential or authentication weakness is required; network reachability alone is insufficient.",
                        }
                        post = {"target_state": target_id, "privilege_gained": target_privilege,
                                "scope": "host", "basis": misconfig.get("description", "")}
                        add_supporting_transition(
                            current_id, target_id, transition_type="misconfiguration_access",
                            transition_ref=misconfig["id"], label=f"{misconfig['id']} authentication weakness",
                            source_host=source_host, target_host=target_host,
                            port=int(service["port"]), rule_id=match.get("rule_id"),
                            status="CONDITIONAL", note=misconfig.get("description", ""),
                            scenario_id=sid, preconditions=pre, postconditions=post,
                        )
                        if target_id not in expanded:
                            queue.append((target_id, depth + 1))

                # Trust/credential relationships require source privilege and
                # are not added to the primary vulnerability MultiGraph.
                for trust in network["network"].get("trust_relations", []):
                    if trust.get("from_host") != source_host:
                        continue
                    if not _trust_source_satisfied(current_privilege, trust):
                        continue
                    target_host = trust["to_host"]
                    target = hosts[target_host]
                    matched = _trust_matches(fw_by_pair, trust, target.get("services", []))
                    match = matched[0] if matched else None
                    status = "SUPPORTED" if matched else "CONDITIONAL"
                    target_privilege = _trust_post_privilege(trust)
                    target_id = add_node(target_privilege, target_host, sid)
                    trust_type = str(trust.get("type", ""))
                    if matched:
                        note = f"Trust {trust['id']} has a matching target service and explicit firewall permission ({match['rule_id']})."
                    elif trust_type.casefold() == "ssh-key":
                        note = "SSH-key trust has no corroborating SSH/SSHD listener on TCP/22 plus matching firewall allow; retained as conditional logical evidence only."
                    else:
                        note = "The trust is declared, but the required application/service protocol and matching firewall permission are not fully corroborated."
                    pre = {
                        "source_state": current_id,
                        "required_source_privilege": trust.get("requires", "user on source"),
                        "trust_type": trust_type,
                        "destination_service_confirmed": bool(matched),
                        "firewall_rule_id": match.get("rule_id") if match else None,
                        "destination_port": match.get("port") if match else None,
                        "description": "The declared credential/trust must be usable and the required source privilege must be present.",
                    }
                    post = {"target_state": target_id, "privilege_gained": target_privilege,
                            "scope": "host" if target_privilege in HOST_EXEC_PRIVILEGES else target_privilege,
                            "basis": f"Declared trust relationship {trust['id']} ({trust_type})."}
                    add_supporting_transition(
                        current_id, target_id, transition_type="trust_use",
                        transition_ref=trust["id"], label=f"Trust {trust['id']} ({trust_type})",
                        source_host=source_host, target_host=target_host,
                        port=match.get("port") if match else None,
                        rule_id=match.get("rule_id") if match else None,
                        status=status, note=note, scenario_id=sid,
                        preconditions=pre, postconditions=post,
                    )
                    if target_id not in expanded:
                        queue.append((target_id, depth + 1))

    # Attach goal labels to state nodes.
    for goal in goals:
        for node in nodes.values():
            if node["host_id"] != goal["host"]:
                continue
            if _node_satisfies_goal(node, goal):
                if goal["id"] not in node["goal_ids"]:
                    node["goal_ids"].append(goal["id"])
            elif _node_is_partial_data_access(node, goal):
                if goal["id"] not in node["partial_goal_ids"]:
                    node["partial_goal_ids"].append(goal["id"])

    all_transitions = list(vuln_edges.values()) + list(supporting.values())
    all_transitions.sort(key=lambda e: e["id"])
    outgoing_all: dict[str, list[dict[str, Any]]] = defaultdict(list)
    outgoing_vuln: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in all_transitions:
        outgoing_all[edge["source"]].append(edge)
        if edge["kind"] == "vulnerability_exploit":
            outgoing_vuln[edge["source"]].append(edge)
    for table in (outgoing_all, outgoing_vuln):
        for items in table.values():
            items.sort(key=lambda e: e["id"])

    graph_construction_seconds = time.perf_counter() - build_started
    path_enumeration_started = time.perf_counter()
    attack_paths: list[dict[str, Any]] = []
    multigraph_paths: list[dict[str, Any]] = []
    path_counter = 0
    truncated_scenario_goals: list[dict[str, str]] = []

    for scenario in scenarios:
        sid = scenario["id"]
        start = scenario_starts[sid]
        for goal in goals:
            target_nodes = []
            partial_nodes = []
            for node_id, node in nodes.items():
                if node["host_id"] != goal["host"] or sid not in node["reachable_in_scenarios"]:
                    continue
                if _node_satisfies_goal(node, goal):
                    target_nodes.append((node_id, "FORMAL_GOAL"))
                elif _node_is_partial_data_access(node, goal):
                    partial_nodes.append((node_id, "PARTIAL_DATA_ACCESS"))
            found_for_scenario_goal = 0
            truncated = False
            for target_node, goal_status in target_nodes + partial_nodes:
                stack = [(start, [], {start})]
                while stack:
                    if found_for_scenario_goal >= max_paths_per_goal:
                        truncated = True
                        break
                    current, path_edges, seen = stack.pop()
                    if current == target_node:
                        if not path_edges:
                            continue
                        path_counter += 1
                        path_model = "MULTIGRAPH" if all(e["kind"] == "vulnerability_exploit" for e in path_edges) else "EXTENDED_WITH_SUPPORTING_TRANSITIONS"
                        confidence = "SUPPORTED" if all(e["status"] == "SUPPORTED" for e in path_edges) else "CONDITIONAL"
                        likelihood = min(e["likelihood_score"] for e in path_edges)
                        impact = int(hosts[goal["host"]].get("criticality", 1))
                        risk = likelihood * impact
                        mtao_hours = round(sum(float(e.get("estimated_time_hours", 1.0)) for e in path_edges), 3)
                        row = {
                            "id": f"AP-{sid}-{goal['id']}-{path_counter:04d}",
                            "scenario_id": sid, "scenario_name": scenario.get("name", sid),
                            "goal_id": goal["id"], "goal_description": goal.get("description", ""),
                            "goal_host": goal["host"], "required_privilege": goal.get("privilege"),
                            "goal_status": goal_status, "path_model": path_model,
                            "final_state": target_node,
                            "steps": [e["id"] for e in path_edges],
                            "step_labels": [e["label"] for e in path_edges],
                            "transition_types": [e["kind"] for e in path_edges],
                            "likelihood": likelihood, "likelihood_score": likelihood,
                            "likelihood_scale": "ordinal 1-4; 4=SUPPORTED, 2=CONDITIONAL",
                            "impact": impact, "impact_score": impact,
                            "impact_scale": "host criticality 1-5 from network.json",
                            "risk": risk, "risk_score": risk, "risk_level": _impact_level(risk),
                            "mtao": mtao_hours, "mtao_hours": mtao_hours,
                            "mtao_method": "sum of analyst-assigned estimated transition times; assumptions documented in risk_model.mtao_assumptions",
                            "confidence": confidence,
                            "preconditions": [e.get("note") or e.get("preconditions", {}).get("description", "") for e in path_edges],
                        }
                        attack_paths.append(row)
                        if path_model == "MULTIGRAPH":
                            multigraph_paths.append(row)
                        found_for_scenario_goal += 1
                        continue
                    if len(path_edges) >= max_hops:
                        continue
                    for edge in reversed(outgoing_all.get(current, [])):
                        nxt = edge["target"]
                        if nxt not in seen:
                            stack.append((nxt, path_edges + [edge], seen | {nxt}))
                if truncated:
                    break
            if truncated:
                truncated_scenario_goals.append({"scenario_id": sid, "goal_id": goal["id"]})

    path_enumeration_seconds = time.perf_counter() - path_enumeration_started

    # Rank paths first by descending ordinal risk, then by shorter MTAO, then
    # by stronger evidence. Rankings are deterministic for reproducibility.
    def path_rank_key(p: dict[str, Any]) -> tuple[Any, ...]:
        confidence_rank = 0 if p["confidence"] == "SUPPORTED" else 1
        return (-p["risk_score"], p["mtao_hours"], confidence_rank, p["goal_id"], p["scenario_id"], p["id"])

    ranked_all = sorted(attack_paths, key=path_rank_key)
    for rank, path in enumerate(ranked_all, 1):
        path["risk_rank_global"] = rank
    for goal_id in {p["goal_id"] for p in attack_paths}:
        ranked_goal = sorted((p for p in attack_paths if p["goal_id"] == goal_id), key=path_rank_key)
        for rank, path in enumerate(ranked_goal, 1):
            path["risk_rank_within_goal"] = rank

    attack_paths.sort(key=lambda p: (p["goal_id"], p["scenario_id"], p["goal_status"], -p["risk_score"], p["mtao_hours"], p["id"]))
    multigraph_paths.sort(key=lambda p: (p["goal_id"], p["scenario_id"], p["goal_status"], -p["risk_score"], p["mtao_hours"], p["id"]))
    top_three_paths = ranked_all[:3]
    ranked_multigraph = sorted(multigraph_paths, key=path_rank_key)
    top_three_multigraph_paths = ranked_multigraph[:3]

    goal_summary = []
    for goal in goals:
        related = [p for p in attack_paths if p["goal_id"] == goal["id"]]
        pure = [p for p in related if p["path_model"] == "MULTIGRAPH"]
        extended = [p for p in related if p["path_model"] != "MULTIGRAPH"]
        goal_summary.append({
            "goal_id": goal["id"], "goal_description": goal.get("description", ""),
            "paths_total": len(related),
            "formal_paths": sum(p["goal_status"] == "FORMAL_GOAL" for p in related),
            "partial_data_paths": sum(p["goal_status"] == "PARTIAL_DATA_ACCESS" for p in related),
            "multigraph_paths": len(pure), "extended_paths": len(extended),
            "formal_multigraph_paths": sum(p["goal_status"] == "FORMAL_GOAL" for p in pure),
            "formal_extended_paths": sum(p["goal_status"] == "FORMAL_GOAL" for p in extended),
            "max_risk_score": max((p["risk_score"] for p in related), default=0),
            "target_risk": max((p["risk_score"] for p in related), default=0),
            "highest_risk_level": max(related, key=lambda p: p["risk_score"])["risk_level"] if related else "No path found",
            "mtao_hours_of_highest_risk_path": min((p["mtao_hours"] for p in related if p["risk_score"] == max((q["risk_score"] for q in related), default=0)), default=None),
            "enumeration_complete": not any(x["goal_id"] == goal["id"] for x in truncated_scenario_goals),
        })

    non_privilege_effects = []
    for host in hosts.values():
        for vuln in host.get("vulnerabilities", []):
            cve = str(vuln.get("cve", "")).upper()
            if cve not in CVE_OUTCOMES:
                non_privilege_effects.append({
                    "host_id": host["id"], "cve": cve, "service": vuln.get("service"),
                    "effect": rule_by_cve.get(cve, {}).get("effect", "Effect not classified in the privilege-state graph."),
                    "reason_not_a_multigraph_edge": NON_PRIVILEGE_EFFECTS.get(cve, "No explicit postcondition privilege is defined; the CVE is not converted into a privilege transition."),
                    "source": rule_by_cve.get(cve, {}).get("source", ""),
                })

    warnings = []
    # Important inventory inconsistencies are explicitly exposed, not silently repaired.
    for flow in network["network"].get("data_flows", []):
        if flow.get("id") in {"F5", "F6", "F7"}:
            warnings.append(f"{flow['id']}: declared SSH flow targets a database host without an inventoried SSH/SSHD listener; the flow is not a confirmed CVE exploit edge.")
    for trust in network["network"].get("trust_relations", []):
        dst = hosts[trust["to_host"]]
        if not _trust_matches(fw_by_pair, trust, dst.get("services", [])):
            warnings.append(f"{trust['id']}: {trust['type']} trust is declared but its destination service/port and firewall evidence are not fully corroborated; retained as a conditional supporting transition when reachable.")
    if truncated_scenario_goals:
        warnings.append("Path enumeration was truncated for one or more scenario/goal pairs; increase --max-paths-per-goal or --max-hops to enumerate more paths. See path_enumeration.truncated_scenario_goals.")

    return {
        "schema_version": "2.0",
        "model": "Directed state-transition MultiGraph",
        "model_definition": "Nodes are <privilege,host> pairs. Primary directed edges represent CVE vulnerability exploits. Each edge explicitly records source preconditions and target postconditions. Parallel edges between the same node pair are retained when CVEs/rules differ.",
        "nodes": sorted(nodes.values(), key=lambda n: (n["host_id"], n["privilege"])),
        "edges": sorted(vuln_edges.values(), key=lambda e: e["id"]),
        "supporting_transitions": sorted(supporting.values(), key=lambda e: e["id"]),
        "scenario_starts": scenario_starts,
        "scenarios": scenarios,
        "goals": goals,
        "attack_paths": attack_paths,
        "multigraph_paths": multigraph_paths,
        "top_three_paths": top_three_paths,
        "top_three_multigraph_paths": top_three_multigraph_paths,
        "path_enumeration": {
            "max_hops": max_hops,
            "max_paths_per_scenario_goal": max_paths_per_goal,
            "complete": not bool(truncated_scenario_goals),
            "truncated_scenario_goals": truncated_scenario_goals,
            "path_enumeration_seconds": round(path_enumeration_seconds, 6),
        },
        "computation_metrics": {
            "graph_construction_seconds": round(graph_construction_seconds, 6),
            "path_enumeration_seconds": round(path_enumeration_seconds, 6),
            "build_model_seconds": round(time.perf_counter() - build_started, 6),
            "total_execution_seconds": None,
        },
        "goal_summary": goal_summary,
        "non_privilege_effects": non_privilege_effects,
        "risk_model": {
            "likelihood_scale": LIKELIHOOD,
            "impact_source": "host criticality from network.json",
            "formula": "path risk = minimum transition likelihood score along path × target host criticality",
            "likelihood_interpretation": "Ordinal evidence score: SUPPORTED=4, CONDITIONAL=2. It is not a calibrated probability.",
            "impact_interpretation": "Target host criticality from network.json on a 1-5 scale.",
            "risk_bands": {"Low": "1-4", "Moderate": "5-9", "High": "10-14", "Critical": "15-20"},
            "target_risk_rule": "For each attacker goal, target risk is the maximum risk_score among all enumerated paths to that goal.",
            "path_ranking": "Descending risk score, then ascending MTAO, then SUPPORTED before CONDITIONAL, then stable IDs.",
            "interpretation": "Ordinal prioritization score; not a probability, CVSS score or expected financial loss.",
            "mtao_assumptions": {
                "definition": "MTAO is estimated as the sum of mean transition-time assumptions along a path.",
                "hours_by_transition": MTAO_HOURS_BY_TRANSITION,
                "basis": "Analyst-assigned planning assumptions because network.json and supplied inventories contain no measured attack-time observations.",
                "sensitivity_note": "MTAO values are scenario estimates. They should be replaced with empirically justified values if such measurements become available.",
            },
        },
        "legend": {
            "node_identity": "<privilege,host>",
            "node_privileges": {
                "none": "External starting state; host is the synthetic INTERNET endpoint.",
                "user": "Host-level non-administrative code execution/access.",
                "root": "Host-level administrative privilege; includes Windows SYSTEM-equivalent abstractions where explicitly stated.",
                "domain_admin": "Domain-level administrative control; distinct from an OS root shell.",
                "database_user": "Database identity only; not host-level shell execution.",
                "service_identity": "Application/service identity only; not host-level shell execution.",
            },
            "edges": {
                "green_solid": "SUPPORTED: listed CVE, vulnerable service and matching firewall port are supported by supplied model evidence; this is not proof of live exploitability.",
                "orange_dashed": "CONDITIONAL: at least one configuration, patch-state, exploit prerequisite or evidence detail remains unverified.",
                "arrow": "Source node is the exploit precondition; target node is the exploit postcondition.",
                "parallel_edges": "Different CVEs/rules between the same source and destination node pairs are retained as separate edges.",
            },
            "node_styles": {
                "blue": "Initial state for an attacker scenario.",
                "light_blue": "User/non-administrative state.",
                "light_red": "Root/administrative state.",
                "light_purple": "Domain administrator state.",
                "light_green": "Database identity state.",
                "light_yellow": "Service identity state.",
                "red_double_border": "State satisfying a formal security goal.",
                "orange_double_border": "Partial data-access state; the formal privilege requirement is not met.",
            },
            "supporting_transitions": "Trust and misconfiguration transitions are not primary MultiGraph edges. They are stored separately and used only in extended risk-path analysis.",
            "top_three_path_highlights": {
                "red": "Highest-ranked pure MultiGraph path (rank 1).",
                "blue": "Second-ranked pure MultiGraph path (rank 2).",
                "purple": "Third-ranked pure MultiGraph path (rank 3).",
                "line_style": "Solid remains SUPPORTED; dashed remains CONDITIONAL.",
            },
        },
        "assumptions": [
            "Primary MultiGraph nodes are exactly <privilege,host>; scenario identifiers are metadata and are not part of node identity.",
            "Primary MultiGraph edges represent CVE vulnerability transitions only. Trust and authentication-misconfiguration steps are exported separately as supporting_transitions.",
            "Remote vulnerability edges require a declared vulnerable service and a direct firewall allow for the exact target service port.",
            "Local privilege-escalation edges require a host-level user state on the same host. database_user and service_identity states cannot be used as OS execution footholds.",
            "The postcondition privilege is assigned through the explicit CVE_OUTCOMES analyst mapping in attack_graph.py, never inferred merely from the presence of a root account on the target.",
            "root is an administrative-level abstraction. domain_admin is separately represented and is accepted as the G2 domain-control goal state on H13; it does not assert an OS root shell.",
            "CVE-2012-2122 yields database_user only. CVE-2021-26855 yields service_identity only. Neither implies an OS shell.",
            "Extended risk paths may include separate trust/misconfiguration transitions. Their path_model is EXTENDED_WITH_SUPPORTING_TRANSITIONS and they are not presented as pure MultiGraph exploit paths.",
            "SUPPORTED/CONDITIONAL are evidence classifications from the supplied model, not claims that a live exploit was executed or that an unpatched system was independently verified.",
            "Ordinal risk = minimum transition likelihood score (SUPPORTED=4, CONDITIONAL=2) multiplied by goal-host criticality (1-5). Scores are prioritization aids, not probabilities or CVSS values.",
            "MTAO is the sum of analyst-assigned transition-time planning assumptions: remote exploit=2.0 h, local exploit=1.0 h, trust use=0.5 h, misconfiguration access=1.0 h. No empirical attack-time observations were supplied.",
            "Paths are ranked by descending ordinal risk, ascending MTAO and then evidence confidence. Per-goal target risk is the maximum path risk.",
            "The STRIDE rules and citations are imported from data/stride_cve_rules.json. CVE privilege outcomes are analyst mappings documented in each edge postcondition.",
            "Preconditions are evaluated by evaluate_remote_preconditions() and evaluate_local_preconditions(); the acquired state is produced by build_exploit_postcondition().",
        ],
        "warnings": sorted(set(warnings)),
        "inputs": {
            "network": str(DEFAULT_NETWORK),
            "loader_graph": "output/loader/graph_model.json",
            "stride_rules": "data/stride_cve_rules.json",
            "mapping": "output/mapper/mapping_table.csv",
        },
    }


def _node_satisfies_goal(node: dict[str, Any], goal: dict[str, Any]) -> bool:
    if node["host_id"] != goal["host"]:
        return False
    required = str(goal.get("privilege", "user")).casefold()
    privilege = str(node.get("privilege", "")).casefold()
    if required == "root":
        if privilege == "root":
            return True
        # Netlogon domain compromise is an administrative goal-equivalent on H13 only.
        return goal["host"] == "H13" and privilege == "domain_admin" and goal.get("id") == "G2"
    if required == "user" and goal.get("property") == "confidentiality":
        return privilege in {"user", "database_user", "service_identity"}
    return privilege == required


def _node_is_partial_data_access(node: dict[str, Any], goal: dict[str, Any]) -> bool:
    return (node["host_id"] == goal["host"]
            and goal.get("property") == "confidentiality"
            and goal.get("privilege") == "root"
            and node.get("privilege") in {"database_user", "service_identity"})


def _dot_quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def _node_style(
    node: dict[str, Any],
    goal_nodes: set[str],
    partial_goal_nodes: set[str] | None = None,
) -> tuple[str, str, str, float, int]:
    """Return Graphviz node styling for privilege and goal state.

    Formal goal states use a red double border. Partial data-access states use
    an orange double border so they cannot be mistaken for formal goal success.
    """
    partial_goal_nodes = partial_goal_nodes or set()
    privilege = node.get("privilege", "user")
    if privilege == "none":
        fill, shape = "#DCEBFA", "ellipse"
    elif privilege == "user":
        fill, shape = "#E8F1FF", "box"
    elif privilege == "root":
        fill, shape = "#FCE4E4", "doubleoctagon"
    elif privilege == "domain_admin":
        fill, shape = "#EDE3FF", "hexagon"
    elif privilege == "database_user":
        fill, shape = "#E2F3E8", "parallelogram"
    elif privilege == "service_identity":
        fill, shape = "#FFF2CC", "component"
    else:
        fill, shape = "#F1F5F9", "box"

    if node["id"] in goal_nodes:
        color, penwidth, peripheries = "#B91C1C", 3.0, 2
    elif node["id"] in partial_goal_nodes:
        color, penwidth, peripheries = "#D97706", 2.6, 2
    elif node.get("initial_for_scenarios"):
        color, penwidth, peripheries = "#2F5D8A", 2.5, 1
    else:
        color, penwidth, peripheries = "#64748B", 1.3, 1
    return fill, shape, color, penwidth, peripheries


def _render_graph_dot(model: dict[str, Any], output_dir: Path, *, scenario_id: str | None = None) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    suffix = f"_{scenario_id}" if scenario_id else ""
    dot_path = output_dir / f"attack_graph{suffix}.dot"
    title = "ACME Retail — Vulnerability MultiGraph"
    if scenario_id:
        scenario = next((s for s in model["scenarios"] if s["id"] == scenario_id), {"name": scenario_id})
        title += f" — {scenario_id}: {scenario.get('name', scenario_id)}"

    scenario_edges = [e for e in model["edges"] if scenario_id is None or scenario_id in e.get("scenario_ids", [])]
    scenario_nodes = [n for n in model["nodes"] if scenario_id is None or scenario_id in n.get("reachable_in_scenarios", [])]
    used_nodes = {e["source"] for e in scenario_edges} | {e["target"] for e in scenario_edges}
    used_nodes |= {n["id"] for n in scenario_nodes if scenario_id in n.get("initial_for_scenarios", [])} if scenario_id else {
        n["id"] for n in scenario_nodes if n.get("initial_for_scenarios")
    }
    node_lookup = {n["id"]: n for n in scenario_nodes if n["id"] in used_nodes}
    goal_nodes = {n["id"] for n in node_lookup.values() if n.get("goal_ids")}
    partial_goal_nodes = {n["id"] for n in node_lookup.values() if n.get("partial_goal_ids")}
    top_path_colors = {1: "#DC2626", 2: "#2563EB", 3: "#7C3AED"}
    highlighted_edge_rank: dict[str, int] = {}
    for rank, path in enumerate(model.get("top_three_multigraph_paths", []), 1):
        for edge_id in path.get("steps", []):
            highlighted_edge_rank.setdefault(edge_id, rank)

    lines = [
        "digraph VulnerabilityMultiGraph {",
        "  graph [rankdir=LR, splines=true, overlap=false, nodesep=0.42, ranksep=0.85, pad=0.3, bgcolor=white,",
        f"         label={_dot_quote(title)}, labelloc=t, fontsize=22, fontname=Helvetica];",
        '  node [fontname="Helvetica", fontsize=11, style="filled,rounded", margin="0.16,0.10"];',
        '  edge [fontname="Helvetica", fontsize=9, arrowsize=0.75];',
    ]
    for node_id in sorted(node_lookup):
        node = node_lookup[node_id]
        fill, shape, color, penwidth, peripheries = _node_style(node, goal_nodes, partial_goal_nodes)
        label = f"{node_id}"
        if node.get("goal_ids"):
            label += "\\nGOAL: " + ", ".join(node["goal_ids"])
        if node.get("initial_for_scenarios"):
            labels = ",".join(node["initial_for_scenarios"])
            label += f"\\nSTART: {labels}"
        attrs = [f"label={_dot_quote(label)}", f"shape={shape}", f"fillcolor={_dot_quote(fill)}",
                 f"color={_dot_quote(color)}", f"penwidth={penwidth}", f"peripheries={peripheries}"]
        lines.append(f"  {_dot_quote(node_id)} [{', '.join(attrs)}];")

    for edge in scenario_edges:
        status_color = "#16834A" if edge["status"] == "SUPPORTED" else "#D97706"
        style = "solid" if edge["status"] == "SUPPORTED" else "dashed"
        rank = highlighted_edge_rank.get(edge["id"])
        color = top_path_colors.get(rank, status_color)
        penwidth = 4.2 if rank else 1.8
        port_label = f"TCP/{edge['port']}" if edge.get("port") else "LOCAL"
        path_label = f"TOP {rank} — " if rank else ""
        label = f"{path_label}{edge['cve']}\\n{edge.get('service', '')} {port_label}"
        tooltip = edge["preconditions"]["description"]
        if rank:
            tooltip = f"Rank {rank} pure MultiGraph path. {tooltip}"
        lines.append(
            f"  {_dot_quote(edge['source'])} -> {_dot_quote(edge['target'])} "
            f"[label={_dot_quote(label)}, color={_dot_quote(color)}, style={style}, penwidth={penwidth}, "
            f"tooltip={_dot_quote(tooltip)}];"
        )

    lines.extend(_legend_cluster_lines())
    lines.append("}")
    dot_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dot_path


def _legend_cluster_lines() -> list[str]:
    """A detailed, self-contained legend embedded inside each graph PNG."""
    return [
        '  subgraph cluster_legend {',
        '    label="LEGEND — HOW TO READ THIS MULTIGRAPH";',
        '    labelloc="t"; fontsize=13; fontname="Helvetica-Bold";',
        '    color="#94A3B8"; style="rounded,dashed"; penwidth=1.2;',
        '    legend [shape=plaintext, margin=0, label=<',
        '      <TABLE BORDER="0" CELLBORDER="1" CELLSPACING="0" CELLPADDING="6" COLOR="#CBD5E1">',
        '        <TR><TD COLSPAN="2" BGCOLOR="#F1F5F9"><B>NODES — STATE &lt;PRIVILEGE, HOST&gt;</B></TD></TR>',
        '        <TR><TD BGCOLOR="#DCEBFA">&lt;none, INTERNET&gt;</TD><TD ALIGN="LEFT">External attacker starting state</TD></TR>',
        '        <TR><TD BGCOLOR="#E8F1FF">&lt;user, Hxx&gt;</TD><TD ALIGN="LEFT">Host-level non-administrative execution</TD></TR>',
        '        <TR><TD BGCOLOR="#FCE4E4">&lt;root, Hxx&gt;</TD><TD ALIGN="LEFT">Host administrator / SYSTEM-equivalent</TD></TR>',
        '        <TR><TD BGCOLOR="#EDE3FF">&lt;domain_admin, Hxx&gt;</TD><TD ALIGN="LEFT">Domain administrator; not an OS root-shell claim</TD></TR>',
        '        <TR><TD BGCOLOR="#E2F3E8">&lt;database_user, Hxx&gt;</TD><TD ALIGN="LEFT">Database access only; no host shell</TD></TR>',
        '        <TR><TD BGCOLOR="#FFF2CC">&lt;service_identity, Hxx&gt;</TD><TD ALIGN="LEFT">Application/service identity only</TD></TR>',
        '        <TR><TD COLSPAN="2" BGCOLOR="#F1F5F9"><B>EDGES — VULNERABILITY EXPLOITS (CVE)</B></TD></TR>',
        '        <TR><TD><FONT COLOR="#16834A"><B>━━━━━━▶</B></FONT></TD><TD ALIGN="LEFT">SUPPORTED — modeled prerequisites have evidence</TD></TR>',
        '        <TR><TD><FONT COLOR="#D97706"><B>┄ ┄ ┄ ▶</B></FONT></TD><TD ALIGN="LEFT">CONDITIONAL — a patch/configuration/exploit condition is unverified</TD></TR>',
        '        <TR><TD COLSPAN="2" ALIGN="LEFT">Source = exploit preconditions; destination = acquired privilege/postcondition.</TD></TR>',
        '        <TR><TD COLSPAN="2" ALIGN="LEFT">Different CVEs between the same pair of nodes are separate parallel edges.</TD></TR>',
        '        <TR><TD><FONT COLOR="#DC2626"><B>Thick red edge</B></FONT></TD><TD ALIGN="LEFT">Top-ranked pure MultiGraph path (rank 1).</TD></TR>',
        '        <TR><TD><FONT COLOR="#2563EB"><B>Thick blue edge</B></FONT></TD><TD ALIGN="LEFT">Second-ranked pure MultiGraph path (rank 2).</TD></TR>',
        '        <TR><TD><FONT COLOR="#7C3AED"><B>Thick purple edge</B></FONT></TD><TD ALIGN="LEFT">Third-ranked pure MultiGraph path (rank 3).</TD></TR>',
        '        <TR><TD COLSPAN="2" ALIGN="LEFT">For highlighted edges, solid/dashed style still indicates SUPPORTED/CONDITIONAL evidence.</TD></TR>',
        '        <TR><TD><FONT COLOR="#B91C1C"><B>Double red border</B></FONT></TD><TD ALIGN="LEFT">Formal security-goal state.</TD></TR>',
        '        <TR><TD><FONT COLOR="#D97706"><B>Double orange border</B></FONT></TD><TD ALIGN="LEFT">Partial data-access state; formal privilege requirement is not met.</TD></TR>',
        '        <TR><TD COLSPAN="2" ALIGN="LEFT"><B>Note:</B> trust and misconfiguration transitions are excluded from this CVE-only graph and exported separately.</TD></TR>',
        '      </TABLE>',
        '    >];',
        '  }',
    ]


def render_supporting_dot(model: dict[str, Any], output_dir: Path) -> Path:
    dot_path = output_dir / "supporting_transitions.dot"
    lines = [
        "digraph SupportingTransitions {",
        '  graph [rankdir=LR, splines=true, nodesep=0.45, ranksep=0.8, pad=0.3, bgcolor=white, label="ACME Retail — Supporting Trust & Misconfiguration Transitions (NOT MultiGraph CVE edges)", labelloc=t, fontsize=20, fontname=Helvetica];',
        '  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=10, fillcolor="#F8FAFC"];',
        '  edge [fontname="Helvetica", fontsize=9, style=dotted, color="#64748B"];',
    ]
    relevant_nodes = {e["source"] for e in model["supporting_transitions"]} | {e["target"] for e in model["supporting_transitions"]}
    for node in model["nodes"]:
        if node["id"] not in relevant_nodes:
            continue
        label = node["id"]
        if node.get("goal_ids"):
            label += "\\nGOAL: " + ",".join(node["goal_ids"])
        lines.append(f"  {_dot_quote(node['id'])} [label={_dot_quote(label)}];")
    for edge in model["supporting_transitions"]:
        color = "#16834A" if edge["status"] == "SUPPORTED" else "#D97706"
        lines.append(f"  {_dot_quote(edge['source'])} -> {_dot_quote(edge['target'])} [label={_dot_quote(edge['label'])}, color={_dot_quote(color)}, style=dotted, penwidth=2];")
    lines.extend(_supporting_legend_cluster_lines())
    lines.append("}")
    dot_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dot_path


def _supporting_legend_cluster_lines() -> list[str]:
    """Legend for the auxiliary graph; these are not CVE MultiGraph edges."""
    return [
        '  subgraph cluster_support_legend {',
        '    label="LEGEND — SUPPORTING TRANSITIONS (OUTSIDE THE MULTIGRAPH)";',
        '    labelloc="t"; fontsize=13; fontname="Helvetica-Bold";',
        '    color="#94A3B8"; style="rounded,dashed"; penwidth=1.2;',
        '    support_legend [shape=plaintext, margin=0, label=<',
        '      <TABLE BORDER="0" CELLBORDER="1" CELLSPACING="0" CELLPADDING="7" COLOR="#CBD5E1">',
        '        <TR><TD COLSPAN="2" BGCOLOR="#F1F5F9"><B>SUPPORTING RELATIONSHIPS — NOT VULNERABILITY EXPLOITS</B></TD></TR>',
        '        <TR><TD ALIGN="LEFT">Trust T1–T9</TD><TD ALIGN="LEFT">Declared credential, key or privilege relationship.</TD></TR>',
        '        <TR><TD ALIGN="LEFT">Misconfiguration MC*</TD><TD ALIGN="LEFT">Declared authentication/default-credential weakness.</TD></TR>',
        '        <TR><TD><FONT COLOR="#16834A"><B>······▶</B></FONT></TD><TD ALIGN="LEFT">SUPPORTED: service/port and firewall evidence match.</TD></TR>',
        '        <TR><TD><FONT COLOR="#D97706"><B>······▶</B></FONT></TD><TD ALIGN="LEFT">CONDITIONAL: declared relationship lacks complete technical corroboration.</TD></TR>',
        '        <TR><TD COLSPAN="2" ALIGN="LEFT">These links are kept outside the  CVE MultiGraph and are included only in extended risk-path analysis.</TD></TR>',
        '      </TABLE>',
        '    >];',
        '  }',
    ]


def render_legend_png(output_dir: Path) -> Path | None:
    """Render a standalone full legend, also embedded in the main graph PNG."""
    output_dir.mkdir(parents=True, exist_ok=True)
    dot_path = output_dir / "attack_graph_legend.dot"
    png_path = output_dir / "attack_graph_legend.png"
    lines = [
        "digraph Legend {", '  graph [rankdir=TB, bgcolor=white, pad=0.25, label="ATTACK GRAPH LEGEND", labelloc=t, fontsize=22, fontname="Helvetica-Bold"];',
        '  node [shape=plaintext, fontname="Helvetica"];',
        '  legend [label=<',
        '    <TABLE BORDER="0" CELLBORDER="1" CELLSPACING="0" CELLPADDING="10" COLOR="#94A3B8">',
        '      <TR><TD COLSPAN="2" BGCOLOR="#E2E8F0"><B>1. NODE IDENTITY — &lt;PRIVILEGE, HOST&gt;</B></TD></TR>',
        '      <TR><TD BGCOLOR="#DCEBFA">&lt;none, INTERNET&gt;</TD><TD ALIGN="LEFT">Initial state of an external attacker.</TD></TR>',
        '      <TR><TD BGCOLOR="#E8F1FF">&lt;user, Hxx&gt;</TD><TD ALIGN="LEFT">Non-administrative execution on a host.</TD></TR>',
        '      <TR><TD BGCOLOR="#FCE4E4">&lt;root, Hxx&gt;</TD><TD ALIGN="LEFT">Host administrator / Windows SYSTEM-equivalent where stated.</TD></TR>',
        '      <TR><TD BGCOLOR="#EDE3FF">&lt;domain_admin, Hxx&gt;</TD><TD ALIGN="LEFT">Domain-level administration; not an OS root-shell assertion.</TD></TR>',
        '      <TR><TD BGCOLOR="#E2F3E8">&lt;database_user, Hxx&gt;</TD><TD ALIGN="LEFT">Database-only identity; cannot perform host-level local exploits.</TD></TR>',
        '      <TR><TD BGCOLOR="#FFF2CC">&lt;service_identity, Hxx&gt;</TD><TD ALIGN="LEFT">Application/service identity; not an OS shell.</TD></TR>',
        '      <TR><TD COLSPAN="2" BGCOLOR="#E2E8F0"><B>NODE OUTLINES</B></TD></TR>',
        '      <TR><TD><FONT COLOR="#2F5D8A"><B>Blue border</B></FONT></TD><TD ALIGN="LEFT">Initial state for an attacker scenario.</TD></TR>',
        '      <TR><TD><FONT COLOR="#B91C1C"><B>Double red border</B></FONT></TD><TD ALIGN="LEFT">State satisfying the formal security goal.</TD></TR>',
        '      <TR><TD><FONT COLOR="#D97706"><B>Double orange border</B></FONT></TD><TD ALIGN="LEFT">Partial data-access state; formal goal privilege is not met.</TD></TR>',
        '      <TR><TD COLSPAN="2" BGCOLOR="#E2E8F0"><B>2. VULNERABILITY EDGES — SOURCE PRECONDITION → TARGET POSTCONDITION</B></TD></TR>',
        '      <TR><TD><FONT COLOR="#16834A"><B>━━━━━━▶</B></FONT></TD><TD ALIGN="LEFT">SUPPORTED: vulnerable service, matching port and modeled preconditions have supporting evidence.</TD></TR>',
        '      <TR><TD><FONT COLOR="#D97706"><B>┄ ┄ ┄ ▶</B></FONT></TD><TD ALIGN="LEFT">CONDITIONAL: a material configuration, patch or exploit prerequisite is not verified.</TD></TR>',
        '      <TR><TD COLSPAN="2" ALIGN="LEFT">Edge label = CVE identifier and affected service/port. Each distinct CVE/rule is a separate edge, even when endpoints are identical.</TD></TR>',
        '      <TR><TD><FONT COLOR="#DC2626"><B>Thick red</B></FONT></TD><TD ALIGN="LEFT">Top-ranked pure MultiGraph path.</TD></TR>',
        '      <TR><TD><FONT COLOR="#2563EB"><B>Thick blue</B></FONT></TD><TD ALIGN="LEFT">Second-ranked pure MultiGraph path.</TD></TR>',
        '      <TR><TD><FONT COLOR="#7C3AED"><B>Thick purple</B></FONT></TD><TD ALIGN="LEFT">Third-ranked pure MultiGraph path.</TD></TR>',
        '      <TR><TD COLSPAN="2" ALIGN="LEFT">Solid/dashed style continues to show SUPPORTED/CONDITIONAL on highlighted edges.</TD></TR>',
        '      <TR><TD COLSPAN="2" BGCOLOR="#E2E8F0"><B>3. SCOPE &amp; MODEL BOUNDARY</B></TD></TR>',
        '      <TR><TD COLSPAN="2" ALIGN="LEFT">The primary MultiGraph contains CVE vulnerability transitions only. Trust relationships and authentication misconfigurations are listed in supporting_transitions.csv/JSON and are used only in extended risk-path analysis.</TD></TR>',
        '      <TR><TD COLSPAN="2" ALIGN="LEFT">SUPPORTED does not mean a live exploit was executed. Status reflects the supplied network, inventory, STRIDE rule and firewall evidence.</TD></TR>',
        '      <TR><TD COLSPAN="2" ALIGN="LEFT">Risk = minimum path likelihood score (SUPPORTED=4, CONDITIONAL=2) × target-host criticality (1–5); target risk is the maximum path risk.</TD></TR>',
        '      <TR><TD COLSPAN="2" ALIGN="LEFT">MTAO = sum of estimated transition times: remote exploit 2.0 h; local exploit 1.0 h; trust use 0.5 h; misconfiguration access 1.0 h. These are analyst assumptions, not measured times.</TD></TR>',
        '      <TR><TD COLSPAN="2" ALIGN="LEFT">Paths are ranked by descending risk, then ascending MTAO, then evidence confidence. Computation metrics report model construction, path-enumeration and total execution time.</TD></TR>',
        '    </TABLE>',
        '  >];',
        "}",
    ]
    dot_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    dot_bin = shutil.which("dot")
    if not dot_bin:
        return None
    subprocess.run([dot_bin, "-Tpng", str(dot_path), "-o", str(png_path)], check=True)
    return png_path


def render_top_three_risk_paths_dot(model: dict[str, Any], output_dir: Path) -> Path:
    """Render the three highest-risk paths, including clearly marked support edges."""
    output_dir.mkdir(parents=True, exist_ok=True)
    dot_path = output_dir / "top_three_risk_paths.dot"
    all_edges = {e["id"]: e for e in model["edges"]}
    all_edges.update({e["id"]: e for e in model["supporting_transitions"]})
    colors = {1: "#DC2626", 2: "#2563EB", 3: "#7C3AED"}
    selected: dict[str, int] = {}
    path_info: list[str] = []
    for rank, path in enumerate(model.get("top_three_paths", []), 1):
        path_info.append(
            f"Rank {rank}: {path['id']} | {path['goal_id']} | risk {path['risk_score']} | MTAO {path['mtao_hours']:.2f} h | {path['path_model']}"
        )
        for edge_id in path.get("steps", []):
            selected.setdefault(edge_id, rank)
    relevant_edges = [all_edges[eid] for eid in selected if eid in all_edges]
    node_ids = {e["source"] for e in relevant_edges} | {e["target"] for e in relevant_edges}
    node_lookup = {n["id"]: n for n in model["nodes"] if n["id"] in node_ids}
    goal_nodes = {n["id"] for n in node_lookup.values() if n.get("goal_ids")}
    partial_nodes = {n["id"] for n in node_lookup.values() if n.get("partial_goal_ids")}
    lines = [
        "digraph TopThreeRiskPaths {",
        '  graph [rankdir=LR, splines=true, overlap=false, nodesep=0.55, ranksep=0.9, pad=0.35, bgcolor=white, label="ACME Retail — Top Three Ranked Risk Paths (CVE + Supporting Evidence)", labelloc=t, fontsize=20, fontname="Helvetica"];',
        '  node [fontname="Helvetica", fontsize=11, style="filled,rounded", margin="0.16,0.10"];',
        '  edge [fontname="Helvetica", fontsize=9, arrowsize=0.8];',
    ]
    for node_id in sorted(node_lookup):
        n = node_lookup[node_id]
        fill, shape, border, penwidth, peripheries = _node_style(n, goal_nodes, partial_nodes)
        lines.append(
            f"  {_dot_quote(node_id)} [label={_dot_quote(node_id)}, shape={shape}, style=filled, fillcolor={_dot_quote(fill)}, color={_dot_quote(border)}, penwidth={penwidth}, peripheries={peripheries}];"
        )
    for edge in relevant_edges:
        rank = selected[edge["id"]]
        color = colors[rank]
        status = edge.get("status", "CONDITIONAL")
        style = "solid" if status == "SUPPORTED" else "dashed"
        if edge.get("kind") == "vulnerability_exploit":
            label = f"TOP {rank}: {edge.get('cve')} / {edge.get('service')}:{edge.get('port') or 'local'}"
            tooltip = edge.get("preconditions", {}).get("description", "CVE exploit transition")
        else:
            label = f"TOP {rank}: SUPPORT — {edge.get('label', edge.get('reference', edge['id']))}"
            tooltip = "Supporting trust/misconfiguration transition; not a primary CVE MultiGraph edge. " + str(edge.get("note", ""))
        lines.append(
            f"  {_dot_quote(edge['source'])} -> {_dot_quote(edge['target'])} "
            f"[label={_dot_quote(label)}, color={_dot_quote(color)}, style={style}, penwidth=4.2, tooltip={_dot_quote(tooltip)}];"
        )
    lines.extend([
        '  subgraph cluster_top3_legend {',
        '    label="TOP-PATH LEGEND"; labelloc=t; style="rounded,dashed"; color="#94A3B8";',
        '    top3legend [shape=plaintext, label=<',
        '      <TABLE BORDER="0" CELLBORDER="1" CELLSPACING="0" CELLPADDING="7">',
        '        <TR><TD><FONT COLOR="#DC2626"><B>Thick red</B></FONT></TD><TD ALIGN="LEFT">Highest-ranked risk path</TD></TR>',
        '        <TR><TD><FONT COLOR="#2563EB"><B>Thick blue</B></FONT></TD><TD ALIGN="LEFT">Second-ranked risk path</TD></TR>',
        '        <TR><TD><FONT COLOR="#7C3AED"><B>Thick purple</B></FONT></TD><TD ALIGN="LEFT">Third-ranked risk path</TD></TR>',
        '        <TR><TD>Solid / dashed</TD><TD ALIGN="LEFT">SUPPORTED / CONDITIONAL evidence</TD></TR>',
        '        <TR><TD>SUPPORT</TD><TD ALIGN="LEFT">Trust or misconfiguration edge; outside primary CVE MultiGraph</TD></TR>',
        '      </TABLE>',
        '    >];',
        '  }',
    ])
    if path_info:
        info_rows = [
            '  top_path_details [shape=note, style=filled, fillcolor="#F8FAFC", label=<',
            '    <TABLE BORDER="0" CELLBORDER="1" CELLSPACING="0" CELLPADDING="6">',
            '      <TR><TD BGCOLOR="#E2E8F0"><B>TOP THREE PATH DETAILS</B></TD></TR>',
        ]
        for item in path_info:
            info_rows.append(f'      <TR><TD ALIGN="LEFT">{html.escape(item)}</TD></TR>')
        info_rows.extend(['    </TABLE>', '  >];'])
        lines.extend(info_rows)
    lines.append("}")
    dot_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dot_path


def render_all_graphs(model: dict[str, Any], output_dir: Path) -> dict[str, Path | None]:
    outputs: dict[str, Path | None] = {}
    dot_bin = shutil.which("dot")
    main_dot = _render_graph_dot(model, output_dir)
    outputs["dot"] = main_dot
    if dot_bin:
        main_png = output_dir / "attack_graph.png"
        subprocess.run([dot_bin, "-Tpng", str(main_dot), "-o", str(main_png)], check=True)
        outputs["png"] = main_png
    else:
        outputs["png"] = None

    for scenario in model["scenarios"]:
        sid = scenario["id"]
        dot_path = _render_graph_dot(model, output_dir, scenario_id=sid)
        outputs[f"{sid}_dot"] = dot_path
        if dot_bin:
            png_path = output_dir / f"attack_graph_{sid}.png"
            subprocess.run([dot_bin, "-Tpng", str(dot_path), "-o", str(png_path)], check=True)
            outputs[f"{sid}_png"] = png_path
        else:
            outputs[f"{sid}_png"] = None

    support_dot = render_supporting_dot(model, output_dir)
    outputs["supporting_dot"] = support_dot
    if dot_bin:
        support_png = output_dir / "supporting_transitions.png"
        subprocess.run([dot_bin, "-Tpng", str(support_dot), "-o", str(support_png)], check=True)
        outputs["supporting_png"] = support_png
    else:
        outputs["supporting_png"] = None
    outputs["legend_png"] = render_legend_png(output_dir)
    top3_dot = render_top_three_risk_paths_dot(model, output_dir)
    outputs["top_three_risk_paths_dot"] = top3_dot
    if dot_bin:
        top3_png = output_dir / "top_three_risk_paths.png"
        subprocess.run([dot_bin, "-Tpng", str(top3_dot), "-o", str(top3_png)], check=True)
        outputs["top_three_risk_paths_png"] = top3_png
    else:
        outputs["top_three_risk_paths_png"] = None
    return outputs


def _csv_path_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        **row,
        "steps": " -> ".join(row["steps"]),
        "step_labels": " -> ".join(row["step_labels"]),
        "transition_types": " -> ".join(row["transition_types"]),
        "preconditions": " | ".join(str(x) for x in row["preconditions"] if x),
    }


def run(network_path: Path = DEFAULT_NETWORK, loader_dir: Path = DEFAULT_LOADER,
        stride_dir: Path = DEFAULT_STRIDE, mapper_dir: Path = DEFAULT_MAPPER,
        output_dir: Path = DEFAULT_OUTPUT, max_hops: int = 10,
        max_paths_per_goal: int = 500) -> dict[str, Any]:
    run_started = time.perf_counter()
    required = [network_path, loader_dir / "graph_model.json", stride_dir / "threat_table.csv",
                DEFAULT_RULES, mapper_dir / "mapping_table.csv"]
    missing = [str(p) for p in required if not p.exists()]
    if missing:
        raise FileNotFoundError("Missing required input(s): " + ", ".join(missing))

    network = load_json(network_path)
    loader_graph = load_json(loader_dir / "graph_model.json")
    # Recompute STRIDE evidence from the checked source inputs; do not rely on
    # extra, synthetic fields in the exported STRIDE CSV.
    sys.path.insert(0, str(ROOT / "script"))
    import stride  # type: ignore
    data, checked_graph, _audit, rules, _fingerprints = stride.checked_inputs(network_path, loader_dir, DEFAULT_RULES)
    if checked_graph != loader_graph:
        raise ValueError("LOADER graph_model.json is stale relative to the validated input. Run loader.py first.")
    threat_model = stride.ThreatModel(data, loader_graph, _audit, rules["rules"])
    threat_rows = threat_model.enumerate()
    with (mapper_dir / "mapping_table.csv").open("r", newline="", encoding="utf-8-sig") as handle:
        mapping_rows = list(csv.DictReader(handle))

    model = build_model(network, loader_graph, threat_rows, rules, mapping_rows,
                        max_hops=max_hops, max_paths_per_goal=max_paths_per_goal)
    output_dir.mkdir(parents=True, exist_ok=True)
    write_json(output_dir / "attack_graph.json", model)

    path_fields = ["id", "scenario_id", "scenario_name", "goal_id", "goal_description", "goal_host",
                   "required_privilege", "goal_status", "path_model", "final_state", "steps",
                   "step_labels", "transition_types", "likelihood", "likelihood_score",
                   "impact", "impact_score", "risk", "risk_score", "risk_level",
                   "mtao", "mtao_hours", "risk_rank_global", "risk_rank_within_goal",
                   "confidence", "preconditions"]
    write_csv(output_dir / "attack_paths.csv", path_fields, [_csv_path_row(p) for p in model["attack_paths"]])
    write_csv(output_dir / "multigraph_paths.csv", path_fields, [_csv_path_row(p) for p in model["multigraph_paths"]])

    top_fields = list(path_fields)
    write_csv(output_dir / "top_three_risk_paths.csv", top_fields,
              [_csv_path_row(p) for p in model["top_three_paths"]])
    write_csv(output_dir / "top_three_multigraph_paths.csv", top_fields,
              [_csv_path_row(p) for p in model["top_three_multigraph_paths"]])

    summary_fields = ["goal_id", "goal_description", "paths_total", "formal_paths", "partial_data_paths",
                      "multigraph_paths", "extended_paths", "formal_multigraph_paths", "formal_extended_paths",
                      "max_risk_score", "target_risk", "highest_risk_level",
                      "mtao_hours_of_highest_risk_path", "enumeration_complete"]
    write_csv(output_dir / "risk_summary.csv", summary_fields, model["goal_summary"])

    support_fields = ["id", "source", "target", "kind", "reference", "label", "source_host", "target_host",
                      "port", "firewall_rule_id", "status", "scenario_ids", "note"]
    support_rows = [{**e, "scenario_ids": ";".join(e["scenario_ids"])} for e in model["supporting_transitions"]]
    write_csv(output_dir / "supporting_transitions.csv", support_fields, support_rows)

    nonpriv_fields = ["host_id", "cve", "service", "effect", "reason_not_a_multigraph_edge", "source"]
    write_csv(output_dir / "non_privilege_effects.csv", nonpriv_fields, model["non_privilege_effects"])

    legend_md = output_dir / "attack_graph_legend.md"
    legend_md.write_text(_legend_markdown(model), encoding="utf-8")
    render_outputs = render_all_graphs(model, output_dir)

    model["computation_metrics"]["total_execution_seconds"] = round(time.perf_counter() - run_started, 6)
    model["computation_metrics"]["includes_graphviz_rendering"] = True
    model["computation_metrics"]["measured_with"] = "time.perf_counter()"
    write_json(output_dir / "attack_graph.json", model)
    write_json(output_dir / "computation_metrics.json", model["computation_metrics"] | {
        "path_enumeration_complete": model["path_enumeration"]["complete"],
        "truncated_scenario_goals": model["path_enumeration"]["truncated_scenario_goals"],
        "path_counts": {
            "all_risk_paths": len(model["attack_paths"]),
            "pure_multigraph_paths": len(model["multigraph_paths"]),
        },
    })
    write_csv(output_dir / "computation_metrics.csv",
              ["graph_construction_seconds", "path_enumeration_seconds", "build_model_seconds",
               "total_execution_seconds", "includes_graphviz_rendering", "path_enumeration_complete",
               "all_risk_paths", "pure_multigraph_paths", "top_three_risk_paths"],
              [{**model["computation_metrics"], "path_enumeration_complete": model["path_enumeration"]["complete"],
                "all_risk_paths": len(model["attack_paths"]),
                "pure_multigraph_paths": len(model["multigraph_paths"]),
                "top_three_risk_paths": len(model["top_three_paths"])}])

    print("ATTACK GRAPH —  MULTIGRAPH MODEL completed successfully")
    print(f"  Model nodes (<privilege,host>): {len(model['nodes'])}")
    print(f"  CVE MultiGraph edges:           {len(model['edges'])}")
    print(f"  Supporting transitions:         {len(model['supporting_transitions'])}")
    print(f"  Total risk paths:               {len(model['attack_paths'])}")
    print(f"  Pure MultiGraph paths:          {len(model['multigraph_paths'])}")
    print(f"  Top-three pure MultiGraph paths: {len(model['top_three_multigraph_paths'])}")
    print(f"  Path enumeration time:           {model['computation_metrics']['path_enumeration_seconds']:.6f} s")
    print(f"  Total execution time:            {model['computation_metrics']['total_execution_seconds']:.6f} s")
    print(f"  Path enumeration complete:       {model['path_enumeration']['complete']}")
    print(f"  Extended (supporting) paths:    {len(model['attack_paths']) - len(model['multigraph_paths'])}")
    for row in model["goal_summary"]:
        print(f"  {row['goal_id']}: {row['formal_paths']} formal / {row['partial_data_paths']} partial; "
              f"MultiGraph={row['multigraph_paths']}, extended={row['extended_paths']}, "
              f"max risk={row['max_risk_score']}")
    print(f"  JSON: {output_dir / 'attack_graph.json'}")
    print(f"  Paths CSV: {output_dir / 'attack_paths.csv'}")
    print(f"  Pure graph paths CSV: {output_dir / 'multigraph_paths.csv'}")
    print(f"  Supporting transitions CSV: {output_dir / 'supporting_transitions.csv'}")
    print(f"  Top 3 risk paths CSV:       {output_dir / 'top_three_risk_paths.csv'}")
    print(f"  Top 3 MultiGraph paths CSV: {output_dir / 'top_three_multigraph_paths.csv'}")
    print(f"  Computation metrics:        {output_dir / 'computation_metrics.json'}")
    print(f"  Legend: {legend_md}")
    for key in ("png", "S1_png", "S2_png", "supporting_png", "legend_png", "top_three_risk_paths_png"):
        value = render_outputs.get(key)
        if value:
            print(f"  {key}: {value}")
    if not shutil.which("dot"):
        print("  WARNING: Graphviz 'dot' not found; DOT files were generated but PNG rendering was skipped.")
    if model["warnings"]:
        print(f"  Warnings: {len(model['warnings'])}")
        for warning in model["warnings"]:
            print(f"    - {warning}")
    return model


def _legend_markdown(model: dict[str, Any]) -> str:
    return """# Attack Graph Legend — ACME Retail\n\n""" + "\n".join([
        "## Graph type",
        "Directed state-transition **MultiGraph**. Each node is identified by the exact pair `<privilege, host>`. The primary graph contains CVE vulnerability-exploit edges only.",
        "",
        "## Nodes",
        "| State privilege | Meaning |",
        "|---|---|",
        "| `none` | External attacker starting state (`INTERNET`). |",
        "| `user` | Host-level non-administrative execution. |",
        "| `root` | Host-level administrative privilege; Windows SYSTEM-equivalent only where explicitly stated. |",
        "| `domain_admin` | Domain-level administrator; distinct from an OS root shell. |",
        "| `database_user` | Database-only identity; it cannot satisfy a local OS execution prerequisite. |",
        "| `service_identity` | Application/service identity; it does not imply host shell access. |",
        "",
        "Initial scenario nodes have a blue border. States matching a security goal have a double red border.",
        "",
        "## Edges",
        "| Appearance | Meaning |",
        "|---|---|",
        "| Green solid arrow | `SUPPORTED`: listed vulnerability, service/port, firewall permission and modeled preconditions have supporting evidence. Not proof of live exploitability. |",
        "| Orange dashed arrow | `CONDITIONAL`: at least one configuration, patch-state or exploit prerequisite is not independently verified. |",
        "| Arrow direction | Source node = precondition; destination node = postcondition. |",
        "| Multiple arrows | Different CVEs/rules between identical node pairs remain separate MultiGraph edges. |",
        "",
        "## Supporting transitions (separate from the MultiGraph)",
        "Trust relationships and authentication misconfigurations are listed in `supporting_transitions.csv` and `attack_graph.json`. They are not drawn as CVE edges in the primary graph; they are included only in extended risk-path analysis.",
        "",
        "## Top-three path highlighting",
        "The primary graph highlights the three highest-ranked pure MultiGraph paths: red = rank 1, blue = rank 2, purple = rank 3. Solid/dashed edge style continues to indicate SUPPORTED/CONDITIONAL. See `top_three_multigraph_paths.csv` for the path ranking. `top_three_risk_paths.csv` separately ranks the top three paths across the extended risk analysis.",
        "",
        "## Risk, MTAO and ranking",
        "`Risk = minimum transition likelihood score along path × target-host criticality`; SUPPORTED=4 and CONDITIONAL=2. Impact is host criticality 1–5. This is an ordinal prioritization score, not probability, CVSS or expected financial loss.",
        "MTAO is estimated as the sum of per-transition time assumptions: remote exploit 2.0 h, local exploit 1.0 h, trust use 0.5 h and misconfiguration access 1.0 h. These are analyst planning assumptions because no measured attack-time observations are supplied; they are not empirical measurements.",
        "Paths are ranked by descending risk, then ascending MTAO, then evidence confidence (SUPPORTED before CONDITIONAL), then stable identifiers. Target risk is the maximum path risk for each goal.",
        "The script records graph-construction time, path-enumeration time and total end-to-end execution time, including Graphviz rendering.",
        "",
        "## CVE-to-privilege assumptions",
        "The CVE postcondition mapping is explicit in `script/attack_graph.py` (`CVE_OUTCOMES`) and repeated in every edge's `postconditions.basis`. Privilege is not inferred from the mere presence of a root account on the target.",
    ]) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the course-defined vulnerability MultiGraph for ACME Retail.")
    parser.add_argument("--network", type=Path, default=DEFAULT_NETWORK)
    parser.add_argument("--loader-output", type=Path, default=DEFAULT_LOADER)
    parser.add_argument("--stride-output", type=Path, default=DEFAULT_STRIDE)
    parser.add_argument("--mapper-output", type=Path, default=DEFAULT_MAPPER)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--max-hops", type=int, default=10)
    parser.add_argument("--max-paths-per-goal", type=int, default=500)
    args = parser.parse_args(argv)
    try:
        run(args.network, args.loader_output, args.stride_output, args.mapper_output,
            args.output, args.max_hops, args.max_paths_per_goal)
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
