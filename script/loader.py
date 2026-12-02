#!/usr/bin/env python3
"""HW3 LOADER — system-model construction for the ACME Retail network.

Responsibilities
-----------------
1. Parse and validate the machine-readable network configuration.
2. Build a typed graph containing zones, hosts, processes, services,
   local-only components, data stores, vulnerabilities, external entities,
   firewall permissions, trust relationships and declared data flows.
3. Generate an automated Level-1 DFD (DOT, PNG and SVG when Graphviz is
   available). The Level-0 DFD is intentionally NOT generated: the assignment
   requires it to be drawn by hand.
4. Generate reachability matrices and audit declared data flows against the
   firewall rules and destination-service inventory.
5. Call visualization.py to generate supplementary PNG heatmaps and graphs
   from the CSV artifacts. CSV files remain the machine-readable source of truth.

Matplotlib is required for supplementary PNG visualizations (install with
`python -m pip install -r requirements.txt`). Level-1 DFD PNG/SVG rendering
requires the Graphviz command-line tools (`fdp`, `neato` or `dot`) on PATH.

Examples (run from the project directory):
    python script/loader.py --input data/network.json --output output/loader

Examples (run from the script directory):
    python loader.py --input ../data/network.json --output ../output/loader

Optional:
    python loader.py --input ../data/network.json --output ../output/loader --no-render
    python loader.py --input ../data/network.json --output ../output/loader --no-visualizations
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

SCRIPT_VERSION = "2.1.0"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
SUPPORTED_MITIGATION_TYPES = {
    "patch", "block_flow", "remove_trust", "scale_time", "fix_misconfig", "detect_only"
}

# Protocol-to-service aliases are used only to audit a declared flow against
# the destination host's inventory. They do not create or assume a service.
PROTOCOL_SERVICE_ALIASES: dict[str, set[str]] = {
    "HTTP": {"http"},
    "HTTPS": {"https"},
    "MYSQL": {"mysql"},
    "POSTGRESQL": {"postgres", "postgresql"},
    "SSH": {"ssh"},
    "SFTP": {"sftp", "ssh"},
    "FTP": {"ftp"},
    "SMTP": {"smtp"},
    "DNS": {"dns"},
    "LDAP": {"ldap"},
    "SMB": {"smb", "netlogon"},
    "RDP": {"rdp"},
}

# Conventional destination ports are fallback values for firewall auditing
# only. If the destination service is not in the host inventory, the flow is
# explicitly marked as having an undeclared destination service.
PROTOCOL_DEFAULT_PORTS: dict[str, int] = {
    "HTTP": 80,
    "HTTPS": 443,
    "MYSQL": 3306,
    "POSTGRESQL": 5432,
    "SSH": 22,
    "SFTP": 22,
    "FTP": 21,
    "SMTP": 25,
    "DNS": 53,
    "LDAP": 389,
    "SMB": 445,
    "RDP": 3389,
}

ZONE_COLORS: dict[str, str] = {
    "internet": "#FCE8E6",
    "dmz": "#FFF2CC",
    "corp-lan": "#E2F0D9",
    "server-lan": "#DDEBF7",
    "db-zone": "#E4DFEC",
    "dev-lan": "#FCE4D6",
    "mgmt": "#EDEDED",
}


def is_int(value: Any) -> bool:
    """Return True for integers, excluding bool (a subclass of int)."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_csv(path: Path, headers: list[str], rows: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=headers, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def unique_by_id(items: Any, path: str, errors: list[str], warnings: list[str]) -> dict[str, dict[str, Any]]:
    """Safely index a list of objects by their non-empty `id` field."""
    result: dict[str, dict[str, Any]] = {}
    if not isinstance(items, list):
        return result
    for index, item in enumerate(items):
        item_path = f"{path}[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{item_path}: must be an object")
            continue
        item_id = item.get("id")
        if not isinstance(item_id, str) or not item_id.strip():
            errors.append(f"{item_path}.id: must be a non-empty string")
            continue
        if item_id in result:
            errors.append(f"{item_path}.id: duplicate id '{item_id}'")
            continue
        result[item_id] = item
    return result


def validate_config(data: Any) -> tuple[list[str], list[str]]:
    """Validate JSON structure and cross-references; return (errors, warnings)."""
    errors: list[str] = []
    warnings: list[str] = []

    def err(path: str, message: str) -> None:
        errors.append(f"{path}: {message}")

    def warn(path: str, message: str) -> None:
        warnings.append(f"{path}: {message}")

    if not isinstance(data, dict):
        return ["$: JSON root must be an object"], warnings

    required_root_keys = ("metadata", "network", "attacker_scenarios", "goals", "mitigations")
    for key in required_root_keys:
        if key not in data:
            err("$", f"missing required key '{key}'")

    metadata = data.get("metadata")
    network = data.get("network")
    if not isinstance(metadata, dict):
        err("metadata", "must be an object")
        metadata = {}
    if not isinstance(network, dict):
        err("network", "must be an object")
        network = {}

    network_fields = ("zones", "hosts", "firewall_rules", "trust_relations", "data_flows")
    for field in network_fields:
        if not isinstance(network.get(field), list):
            err(f"network.{field}", "must be an array")

    zones_raw = network.get("zones") if isinstance(network.get("zones"), list) else []
    hosts_raw = network.get("hosts") if isinstance(network.get("hosts"), list) else []
    fw_raw = network.get("firewall_rules") if isinstance(network.get("firewall_rules"), list) else []
    trusts_raw = network.get("trust_relations") if isinstance(network.get("trust_relations"), list) else []
    flows_raw = network.get("data_flows") if isinstance(network.get("data_flows"), list) else []

    for field in ("attacker_scenarios", "goals", "mitigations"):
        if not isinstance(data.get(field), list):
            err(field, "must be an array")

    scenarios_raw = data.get("attacker_scenarios") if isinstance(data.get("attacker_scenarios"), list) else []
    goals_raw = data.get("goals") if isinstance(data.get("goals"), list) else []
    mitigations_raw = data.get("mitigations") if isinstance(data.get("mitigations"), list) else []

    # Zones
    zone_by_id: dict[str, dict[str, Any]] = {}
    for i, zone in enumerate(zones_raw):
        p = f"network.zones[{i}]"
        if not isinstance(zone, dict):
            err(p, "must be an object")
            continue
        zid = zone.get("id")
        if not isinstance(zid, str) or not zid.strip():
            err(f"{p}.id", "must be a non-empty string")
            continue
        if zid in zone_by_id:
            err(f"{p}.id", f"duplicate zone id '{zid}'")
            continue
        zone_by_id[zid] = zone
        if not isinstance(zone.get("trusted"), bool):
            err(f"{p}.trusted", "must be a boolean")

    zone_ids = set(zone_by_id)

    # Hosts, service inventory, vulnerabilities, accounts, assets and misconfigurations
    host_by_id: dict[str, dict[str, Any]] = {}
    services_by_host: dict[str, dict[str, dict[str, Any]]] = defaultdict(dict)
    cves_by_host: dict[str, set[str]] = defaultdict(set)
    misconfig_ids: set[str] = set()

    for i, host in enumerate(hosts_raw):
        p = f"network.hosts[{i}]"
        if not isinstance(host, dict):
            err(p, "must be an object")
            continue
        hid = host.get("id")
        if not isinstance(hid, str) or not hid.strip():
            err(f"{p}.id", "must be a non-empty string")
            hid_key = f"__invalid_host_{i}"
        else:
            hid_key = hid
            if hid in host_by_id:
                err(f"{p}.id", f"duplicate host id '{hid}'")
            else:
                host_by_id[hid] = host

        for field in ("name", "zone", "os", "role"):
            if not isinstance(host.get(field), str) or not host[field].strip():
                err(f"{p}.{field}", "must be a non-empty string")
        host_zone = host.get("zone")
        if isinstance(host_zone, str) and host_zone not in zone_ids:
            err(f"{p}.zone", f"unknown zone '{host_zone}'")

        criticality = host.get("criticality")
        if not is_int(criticality) or not 1 <= criticality <= 5:
            err(f"{p}.criticality", "must be an integer between 1 and 5")

        for list_field in ("services", "vulnerabilities", "accounts", "data_assets"):
            if not isinstance(host.get(list_field), list):
                err(f"{p}.{list_field}", "must be an array")

        # Services: unique names per host; port 0 is a local-only component.
        services = host.get("services") if isinstance(host.get("services"), list) else []
        for j, service in enumerate(services):
            sp = f"{p}.services[{j}]"
            if not isinstance(service, dict):
                err(sp, "must be an object")
                continue
            for field in ("name", "product", "version"):
                if not isinstance(service.get(field), str) or not service[field].strip():
                    err(f"{sp}.{field}", "must be a non-empty string")
            port = service.get("port")
            if not is_int(port) or not 0 <= port <= 65535:
                err(f"{sp}.port", "must be an integer between 0 and 65535; 0 denotes a local-only component")
            service_name = service.get("name")
            if isinstance(service_name, str) and service_name.strip():
                key = service_name.casefold()
                if key in services_by_host[hid_key]:
                    err(f"{sp}.name", f"duplicate service name '{service_name}' on host {hid}")
                else:
                    services_by_host[hid_key][key] = service

        # Vulnerabilities
        vulnerabilities = host.get("vulnerabilities") if isinstance(host.get("vulnerabilities"), list) else []
        for j, vuln in enumerate(vulnerabilities):
            vp = f"{p}.vulnerabilities[{j}]"
            if not isinstance(vuln, dict):
                err(vp, "must be an object")
                continue
            cve = vuln.get("cve")
            service_name = vuln.get("service")
            if not isinstance(cve, str) or not CVE_RE.fullmatch(cve):
                err(f"{vp}.cve", "must use the format CVE-YYYY-NNNN (or a longer numeric suffix)")
            else:
                cves_by_host[hid_key].add(cve.upper())
            if not isinstance(service_name, str) or not service_name.strip():
                err(f"{vp}.service", "must be a non-empty string")
            elif service_name.casefold() not in services_by_host[hid_key]:
                err(f"{vp}.service", f"service '{service_name}' is not declared for host {hid}")

        # Accounts
        accounts = host.get("accounts") if isinstance(host.get("accounts"), list) else []
        for j, account in enumerate(accounts):
            ap = f"{p}.accounts[{j}]"
            if not isinstance(account, dict):
                err(ap, "must be an object")
                continue
            for field in ("user", "privilege"):
                if not isinstance(account.get(field), str) or not account[field].strip():
                    err(f"{ap}.{field}", "must be a non-empty string")

        # Data assets
        assets = host.get("data_assets") if isinstance(host.get("data_assets"), list) else []
        seen_assets: set[str] = set()
        for j, asset in enumerate(assets):
            if not isinstance(asset, str) or not asset.strip():
                err(f"{p}.data_assets[{j}]", "must be a non-empty string")
            elif asset.casefold() in seen_assets:
                err(f"{p}.data_assets[{j}]", f"duplicate data asset '{asset}' on host {hid}")
            else:
                seen_assets.add(asset.casefold())

        # Misconfigurations
        misconfigs = host.get("misconfigurations", [])
        if not isinstance(misconfigs, list):
            err(f"{p}.misconfigurations", "must be an array when present")
            misconfigs = []
        for j, misconfig in enumerate(misconfigs):
            mp = f"{p}.misconfigurations[{j}]"
            if not isinstance(misconfig, dict):
                err(mp, "must be an object")
                continue
            mid = misconfig.get("id")
            if not isinstance(mid, str) or not mid.strip():
                err(f"{mp}.id", "must be a non-empty string")
            elif mid in misconfig_ids:
                err(f"{mp}.id", f"duplicate misconfiguration id '{mid}'")
            else:
                misconfig_ids.add(mid)
            if not isinstance(misconfig.get("description"), str) or not misconfig["description"].strip():
                err(f"{mp}.description", "must be a non-empty string")
            svc = misconfig.get("service")
            if not isinstance(svc, str) or svc.casefold() not in services_by_host[hid_key]:
                err(f"{mp}.service", f"must refer to a service declared on {hid}")
            if not isinstance(misconfig.get("grants"), str) or not misconfig["grants"].strip():
                err(f"{mp}.grants", "must be a non-empty string")

    # Metadata sanity checks
    declared_host_count = metadata.get("hosts")
    if declared_host_count is not None:
        if not is_int(declared_host_count) or declared_host_count < 0:
            err("metadata.hosts", "must be a non-negative integer when present")
        elif declared_host_count != len(host_by_id):
            warn("metadata.hosts", f"declares {declared_host_count} hosts but {len(host_by_id)} host objects were found")

    # Firewall rules
    def validate_selector(zone_value: Any, selector: Any, path: str) -> None:
        if not isinstance(zone_value, str) or zone_value not in zone_ids:
            err(f"{path}.zone", f"unknown zone '{zone_value}'")
            return
        if selector == "*":
            return
        if not isinstance(selector, str) or selector not in host_by_id:
            err(f"{path}.host", f"must be '*' or a known host ID; got {selector!r}")
            return
        if host_by_id[selector].get("zone") != zone_value:
            err(f"{path}.host", f"host {selector} belongs to zone '{host_by_id[selector].get('zone')}', not '{zone_value}'")

    for i, rule in enumerate(fw_raw):
        p = f"network.firewall_rules[{i}]"
        if not isinstance(rule, dict):
            err(p, "must be an object")
            continue
        validate_selector(rule.get("src_zone"), rule.get("src_host"), f"{p}.src")
        validate_selector(rule.get("dst_zone"), rule.get("dst_host"), f"{p}.dst")
        action = rule.get("action")
        if not isinstance(action, str) or action.casefold() not in {"allow", "deny"}:
            err(f"{p}.action", "must be 'allow' or 'deny'")
        ports = rule.get("ports")
        if not isinstance(ports, list) or not ports:
            err(f"{p}.ports", "must be a non-empty array")
        else:
            for j, port in enumerate(ports):
                if not is_int(port) or not 1 <= port <= 65535:
                    err(f"{p}.ports[{j}]", "must be an integer between 1 and 65535")

    # Trust relations
    trust_ids: set[str] = set()
    for i, trust in enumerate(trusts_raw):
        p = f"network.trust_relations[{i}]"
        if not isinstance(trust, dict):
            err(p, "must be an object")
            continue
        tid = trust.get("id")
        if not isinstance(tid, str) or not tid.strip():
            err(f"{p}.id", "must be a non-empty string")
        elif tid in trust_ids:
            err(f"{p}.id", f"duplicate trust relation id '{tid}'")
        else:
            trust_ids.add(tid)
        for field in ("from_host", "to_host"):
            value = trust.get(field)
            if not isinstance(value, str) or value not in host_by_id:
                err(f"{p}.{field}", f"unknown host '{value}'")
        for field in ("type", "grants"):
            if not isinstance(trust.get(field), str) or not trust[field].strip():
                err(f"{p}.{field}", "must be a non-empty string")
        if "requires" in trust and not isinstance(trust["requires"], str):
            err(f"{p}.requires", "must be a string when present")

    # Declared data flows
    flow_ids: set[str] = set()
    external_ids: set[str] = set()
    for i, flow in enumerate(flows_raw):
        p = f"network.data_flows[{i}]"
        if not isinstance(flow, dict):
            err(p, "must be an object")
            continue
        fid = flow.get("id")
        if not isinstance(fid, str) or not fid.strip():
            err(f"{p}.id", "must be a non-empty string")
        elif fid in flow_ids:
            err(f"{p}.id", f"duplicate data-flow id '{fid}'")
        else:
            flow_ids.add(fid)
        for field in ("src", "dst"):
            endpoint = flow.get(field)
            if not isinstance(endpoint, str) or not endpoint.strip():
                err(f"{p}.{field}", "must be a non-empty endpoint identifier")
            elif endpoint not in host_by_id:
                if endpoint.startswith("ext-"):
                    external_ids.add(endpoint)
                else:
                    err(f"{p}.{field}", f"unknown host '{endpoint}'; external endpoints must use the 'ext-' prefix")
        for field in ("protocol", "data"):
            if not isinstance(flow.get(field), str) or not flow[field].strip():
                err(f"{p}.{field}", "must be a non-empty string")
            elif field == "protocol" and flow[field].upper().strip() not in PROTOCOL_SERVICE_ALIASES:
                warn(f"{p}.protocol", f"protocol '{flow[field]}' has no built-in service/port mapping; firewall audit may be inconclusive")

    # Attacker scenarios
    scenario_ids: set[str] = set()
    for i, scenario in enumerate(scenarios_raw):
        p = f"attacker_scenarios[{i}]"
        if not isinstance(scenario, dict):
            err(p, "must be an object")
            continue
        sid = scenario.get("id")
        if not isinstance(sid, str) or not sid.strip():
            err(f"{p}.id", "must be a non-empty string")
        elif sid in scenario_ids:
            err(f"{p}.id", f"duplicate scenario id '{sid}'")
        else:
            scenario_ids.add(sid)
        if not isinstance(scenario.get("name"), str) or not scenario["name"].strip():
            err(f"{p}.name", "must be a non-empty string")
        if "entry_zone" in scenario and (not isinstance(scenario["entry_zone"], str) or scenario["entry_zone"] not in zone_ids):
            err(f"{p}.entry_zone", f"unknown zone '{scenario['entry_zone']}'")
        if "entry_host" in scenario and (not isinstance(scenario["entry_host"], str) or scenario["entry_host"] not in host_by_id):
            err(f"{p}.entry_host", f"unknown host '{scenario['entry_host']}'")
        if "entry_zone" not in scenario and "entry_host" not in scenario:
            err(p, "must define entry_zone or entry_host")
        if not isinstance(scenario.get("initial_privilege"), str) or not scenario["initial_privilege"].strip():
            err(f"{p}.initial_privilege", "must be a non-empty string")

    # Attacker goals
    goal_ids: set[str] = set()
    for i, goal in enumerate(goals_raw):
        p = f"goals[{i}]"
        if not isinstance(goal, dict):
            err(p, "must be an object")
            continue
        gid = goal.get("id")
        if not isinstance(gid, str) or not gid.strip():
            err(f"{p}.id", "must be a non-empty string")
        elif gid in goal_ids:
            err(f"{p}.id", f"duplicate goal id '{gid}'")
        else:
            goal_ids.add(gid)
        if not isinstance(goal.get("host"), str) or goal.get("host") not in host_by_id:
            err(f"{p}.host", f"unknown host '{goal.get('host')}'")
        for field in ("privilege", "property", "description"):
            if not isinstance(goal.get(field), str) or not goal[field].strip():
                err(f"{p}.{field}", "must be a non-empty string")

    # Mitigations
    mitigation_ids: set[str] = set()
    for i, mitigation in enumerate(mitigations_raw):
        p = f"mitigations[{i}]"
        if not isinstance(mitigation, dict):
            err(p, "must be an object")
            continue
        mid = mitigation.get("id")
        if not isinstance(mid, str) or not mid.strip():
            err(f"{p}.id", "must be a non-empty string")
        elif mid in mitigation_ids:
            err(f"{p}.id", f"duplicate mitigation id '{mid}'")
        else:
            mitigation_ids.add(mid)
        if not isinstance(mitigation.get("name"), str) or not mitigation["name"].strip():
            err(f"{p}.name", "must be a non-empty string")
        cost = mitigation.get("cost")
        if not is_int(cost) or cost < 0:
            err(f"{p}.cost", "must be a non-negative integer")
        mtype = mitigation.get("type")
        if not isinstance(mtype, str) or mtype not in SUPPORTED_MITIGATION_TYPES:
            err(f"{p}.type", f"unsupported type '{mtype}'; expected one of {sorted(SUPPORTED_MITIGATION_TYPES)}")
            continue

        if mtype == "patch":
            targets = mitigation.get("targets")
            if not isinstance(targets, list) or not targets:
                err(f"{p}.targets", "must be a non-empty array of [host_id, cve] pairs")
            else:
                for j, target in enumerate(targets):
                    tp = f"{p}.targets[{j}]"
                    if not isinstance(target, list) or len(target) != 2:
                        err(tp, "must be a two-item array [host_id, cve]")
                        continue
                    hid, cve = target
                    if not isinstance(hid, str) or hid not in host_by_id:
                        err(f"{tp}[0]", f"unknown host '{hid}'")
                    elif not isinstance(cve, str) or cve.upper() not in cves_by_host[hid]:
                        err(f"{tp}[1]", f"CVE '{cve}' is not declared on host {hid}")
        elif mtype == "fix_misconfig":
            targets = mitigation.get("targets")
            if not isinstance(targets, list) or not targets:
                err(f"{p}.targets", "must be a non-empty array of misconfiguration IDs")
            else:
                for j, target in enumerate(targets):
                    if not isinstance(target, str) or target not in misconfig_ids:
                        err(f"{p}.targets[{j}]", f"unknown misconfiguration id '{target}'")
        elif mtype == "remove_trust":
            targets = mitigation.get("trusts")
            if not isinstance(targets, list) or not targets:
                err(f"{p}.trusts", "must be a non-empty array of trust relation IDs")
            else:
                for j, target in enumerate(targets):
                    if not isinstance(target, str) or target not in trust_ids:
                        err(f"{p}.trusts[{j}]", f"unknown trust relation id '{target}'")
        elif mtype == "block_flow":
            targets = mitigation.get("flows")
            if not isinstance(targets, list) or not targets:
                err(f"{p}.flows", "must be a non-empty array of [source, destination, port] triples")
            else:
                for j, target in enumerate(targets):
                    tp = f"{p}.flows[{j}]"
                    if not isinstance(target, list) or len(target) != 3:
                        err(tp, "must be a three-item array [source, destination, port]")
                        continue
                    src, dst, port = target
                    valid_src = isinstance(src, str) and (src in host_by_id or src in zone_ids)
                    valid_dst = isinstance(dst, str) and (dst in host_by_id or dst in zone_ids)
                    if not valid_src:
                        err(f"{tp}[0]", f"unknown host or zone '{src}'")
                    if not valid_dst:
                        err(f"{tp}[1]", f"unknown host or zone '{dst}'")
                    if not is_int(port) or not 1 <= port <= 65535:
                        err(f"{tp}[2]", "must be an integer between 1 and 65535")
        elif mtype == "scale_time":
            factor = mitigation.get("factor")
            if not is_number(factor) or factor <= 0:
                err(f"{p}.factor", "must be a positive number")
        elif mtype == "detect_only":
            pass

    # Total mitigation-cost consistency
    actual_cost = sum(m.get("cost", 0) for m in mitigations_raw if isinstance(m, dict) and is_int(m.get("cost")))
    declared_cost = data.get("total_mitigation_cost")
    if declared_cost is not None:
        if not is_int(declared_cost) or declared_cost < 0:
            err("total_mitigation_cost", "must be a non-negative integer")
        elif declared_cost != actual_cost:
            warn("total_mitigation_cost", f"declares EUR {declared_cost:,}, while mitigation costs sum to EUR {actual_cost:,}")

    # Explicit, documented assumptions about firewall semantics.
    if fw_raw and all(isinstance(rule, dict) and rule.get("action") == "allow" for rule in fw_raw):
        warn("network.firewall_rules", "the input contains only explicit allow rules; unmatched source/destination/port tuples are treated as denied (implicit deny assumption)")
    if "internet" in zone_ids:
        warn("network.firewall_rules", "wildcard selectors in the internet zone are represented by a synthetic INTERNET network endpoint")
    if external_ids:
        warn("network.data_flows", f"external entities inferred from ext-* endpoints: {', '.join(sorted(external_ids))}")

    return errors, warnings


def expand_firewall_rules(data: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Expand wildcard selectors into concrete directed host/network edges.

    A wildcard in a regular zone expands to all hosts in that zone. A wildcard
    in the `internet` zone becomes the synthetic endpoint `INTERNET`.
    Explicit deny rules override explicit allow rules for an identical
    source/destination/port tuple. This precedence is documented because the
    input format does not define first-match/last-match firewall semantics.
    """
    network = data["network"]
    hosts = network["hosts"]
    hosts_by_zone: dict[str, list[str]] = defaultdict(list)
    host_by_id = {host["id"]: host for host in hosts}
    for host in hosts:
        hosts_by_zone[host["zone"]].append(host["id"])

    def expand(zone: str, selector: str) -> list[str]:
        if zone == "internet":
            return ["INTERNET"] if selector == "*" else [selector]
        if selector == "*":
            return sorted(hosts_by_zone.get(zone, []))
        return [selector]

    expanded_rows: list[dict[str, Any]] = []
    allows: dict[tuple[str, str, int], dict[str, Any]] = {}
    denies: set[tuple[str, str, int]] = set()

    for index, rule in enumerate(network["firewall_rules"], start=1):
        rule_id = f"FW{index:02d}"
        sources = expand(rule["src_zone"], rule["src_host"])
        destinations = expand(rule["dst_zone"], rule["dst_host"])
        for src in sources:
            for dst in destinations:
                for port in rule["ports"]:
                    key = (src, dst, port)
                    row = {
                        "rule_id": rule_id,
                        "src_zone": rule["src_zone"],
                        "src": src,
                        "dst_zone": rule["dst_zone"],
                        "dst": dst,
                        "port": port,
                        "action": rule["action"].lower(),
                    }
                    expanded_rows.append(row)
                    if rule["action"].lower() == "deny":
                        denies.add(key)
                    else:
                        allows[key] = row

    for key in denies:
        allows.pop(key, None)

    allowed_edges = sorted(allows.values(), key=lambda row: (row["src"], row["dst"], row["port"]))
    matrix_nodes = ["INTERNET"] + sorted(host_by_id)
    return expanded_rows, allowed_edges, matrix_nodes


def map_flow_endpoint_to_network_node(endpoint: str, host_ids: set[str]) -> str:
    """Map all declared external entities to INTERNET for firewall matrices."""
    return endpoint if endpoint in host_ids else "INTERNET"


def destination_service_ports(dst_host: str, protocol: str,
                              host_by_id: dict[str, dict[str, Any]]) -> tuple[list[int], list[str]]:
    """Return (ports, matching service names) for a destination protocol.

    Services with port 0 are local-only and are never treated as network
    destination services.
    """
    if dst_host not in host_by_id:
        return [], []
    normalized_protocol = protocol.upper().strip()
    aliases = PROTOCOL_SERVICE_ALIASES.get(normalized_protocol, {normalized_protocol.casefold()})
    matching_services: list[str] = []
    ports: set[int] = set()
    for service in host_by_id[dst_host].get("services", []):
        service_name = str(service.get("name", "")).casefold()
        service_port = service.get("port")
        if service_name in aliases and is_int(service_port) and service_port > 0:
            matching_services.append(service["name"])
            ports.add(service_port)
    return sorted(ports), sorted(matching_services)


def audit_data_flows(data: dict[str, Any], allowed_edges: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Audit each declared data flow against firewall permissions and service inventory."""
    host_by_id = {host["id"]: host for host in data["network"]["hosts"]}
    host_ids = set(host_by_id)
    allowed_ports_by_pair: dict[tuple[str, str], set[int]] = defaultdict(set)
    rules_by_tuple: dict[tuple[str, str, int], set[str]] = defaultdict(set)
    for edge in allowed_edges:
        pair = (edge["src"], edge["dst"])
        allowed_ports_by_pair[pair].add(edge["port"])
        rules_by_tuple[(edge["src"], edge["dst"], edge["port"])].add(edge["rule_id"])

    rows: list[dict[str, Any]] = []
    for flow in data["network"]["data_flows"]:
        src_network = map_flow_endpoint_to_network_node(flow["src"], host_ids)
        dst_network = map_flow_endpoint_to_network_node(flow["dst"], host_ids)
        expected_ports, matching_services = destination_service_ports(flow["dst"], flow["protocol"], host_by_id)
        service_declared = bool(matching_services)
        if not expected_ports:
            fallback_port = PROTOCOL_DEFAULT_PORTS.get(flow["protocol"].upper().strip())
            if fallback_port is not None:
                expected_ports = [fallback_port]
        firewall_ports = sorted(allowed_ports_by_pair.get((src_network, dst_network), set()))
        matching_allowed_ports = sorted(set(expected_ports).intersection(firewall_ports))
        matching_rules = sorted({
            rule_id
            for port in matching_allowed_ports
            for rule_id in rules_by_tuple.get((src_network, dst_network, port), set())
        })

        if not expected_ports:
            status = "UNKNOWN_PROTOCOL_OR_PORT"
        elif not matching_allowed_ports:
            status = "NOT_EXPLICITLY_ALLOWED"
        elif service_declared:
            status = "ALLOWED"
        else:
            status = "ALLOWED_SERVICE_UNDECLARED"

        rows.append({
            "flow_id": flow["id"],
            "source": flow["src"],
            "destination": flow["dst"],
            "protocol": flow["protocol"],
            "data": flow["data"],
            "matrix_source": src_network,
            "matrix_destination": dst_network,
            "expected_destination_ports": ";".join(map(str, expected_ports)),
            "matching_destination_services": ";".join(matching_services),
            "service_inventory_status": "DECLARED" if service_declared else "NOT_DECLARED_OR_NOT_MATCHED",
            "firewall_allowed_ports_for_pair": ";".join(map(str, firewall_ports)),
            "matching_allowed_ports": ";".join(map(str, matching_allowed_ports)),
            "matching_firewall_rules": ";".join(matching_rules),
            "status": status,
        })
    return rows


def create_reachability_outputs(data: dict[str, Any], output_dir: Path,
                                expanded_rows: list[dict[str, Any]],
                                allowed_edges: list[dict[str, Any]],
                                matrix_nodes: list[str],
                                flow_audit: list[dict[str, Any]]) -> dict[str, Any]:
    """Write firewall, declared-flow and combined-context reachability views."""
    allowed_pairs = {(edge["src"], edge["dst"]) for edge in allowed_edges}
    host_ids = {host["id"] for host in data["network"]["hosts"]}
    flow_pairs: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for row in flow_audit:
        flow_pairs[(row["matrix_source"], row["matrix_destination"])].append(row)

    # Matrix A: direct network reachability from explicit firewall allows.
    firewall_rows: list[dict[str, Any]] = []
    for src in matrix_nodes:
        row: dict[str, Any] = {"source": src}
        for dst in matrix_nodes:
            row[dst] = 1 if (src, dst) in allowed_pairs else 0
        firewall_rows.append(row)
    write_csv(output_dir / "reachability_matrix.csv", ["source", *matrix_nodes], firewall_rows)

    # Matrix B: declared business data-flow links, regardless of firewall state.
    declared_pairs = set(flow_pairs)
    declared_rows: list[dict[str, Any]] = []
    for src in matrix_nodes:
        row = {"source": src}
        for dst in matrix_nodes:
            row[dst] = 1 if (src, dst) in declared_pairs else 0
        declared_rows.append(row)
    write_csv(output_dir / "declared_data_flow_matrix.csv", ["source", *matrix_nodes], declared_rows)

    # Matrix C: contextual status, explicitly distinguishing firewall permission
    # from declared data flows and from protocol/port mismatches.
    context_rows: list[dict[str, Any]] = []
    for src in matrix_nodes:
        row: dict[str, Any] = {"source": src}
        for dst in matrix_nodes:
            pair_flows = flow_pairs.get((src, dst), [])
            pair_firewall = (src, dst) in allowed_pairs
            if not pair_flows and not pair_firewall:
                status = "NO_LINK_OR_ALLOW"
            elif not pair_flows and pair_firewall:
                status = "FIREWALL_ONLY"
            elif pair_flows and any(flow["status"] in {"ALLOWED", "ALLOWED_SERVICE_UNDECLARED"} for flow in pair_flows):
                status = "DECLARED_FLOW_FIREWALL_ALLOWED"
            elif pair_firewall:
                status = "DECLARED_FLOW_BUT_REQUIRED_PORT_NOT_ALLOWED"
            else:
                status = "DECLARED_FLOW_WITHOUT_FIREWALL_ALLOW"
            row[dst] = status
        context_rows.append(row)
    write_csv(output_dir / "reachability_context_matrix.csv", ["source", *matrix_nodes], context_rows)

    # Transitive closure over explicitly firewall-permitted direct edges.
    adjacency: dict[str, set[str]] = defaultdict(set)
    for src, dst in allowed_pairs:
        adjacency[src].add(dst)
    transitive_rows: list[dict[str, Any]] = []
    transitive_pair_count = 0
    for src in matrix_nodes:
        seen: set[str] = set()
        stack = list(adjacency.get(src, set()))
        while stack:
            current = stack.pop()
            if current == src or current in seen:
                continue
            seen.add(current)
            stack.extend(adjacency.get(current, set()) - seen)
        row = {"source": src}
        for dst in matrix_nodes:
            value = 1 if dst in seen else 0
            row[dst] = value
            transitive_pair_count += value
        transitive_rows.append(row)
    write_csv(output_dir / "reachability_transitive_matrix.csv", ["source", *matrix_nodes], transitive_rows)

    # Detailed firewall permissions by host pair, port and source rule.
    ports_by_pair: dict[tuple[str, str], set[int]] = defaultdict(set)
    rules_by_pair: dict[tuple[str, str], set[str]] = defaultdict(set)
    for edge in allowed_edges:
        pair = (edge["src"], edge["dst"])
        ports_by_pair[pair].add(edge["port"])
        rules_by_pair[pair].add(edge["rule_id"])
    details_rows = []
    for src, dst in sorted(ports_by_pair):
        details_rows.append({
            "source": src,
            "destination": dst,
            "allowed_ports": ";".join(map(str, sorted(ports_by_pair[(src, dst)]))),
            "firewall_rules": ";".join(sorted(rules_by_pair[(src, dst)])),
        })
    write_csv(output_dir / "reachability_details.csv",
              ["source", "destination", "allowed_ports", "firewall_rules"], details_rows)

    # Preserve the expanded input rules, including deny rows, for auditability.
    write_csv(output_dir / "expanded_firewall_rules.csv",
              ["rule_id", "src_zone", "src", "dst_zone", "dst", "port", "action"], expanded_rows)

    # Data-flow audit
    write_csv(output_dir / "data_flow_audit.csv", [
        "flow_id", "source", "destination", "protocol", "data", "matrix_source",
        "matrix_destination", "expected_destination_ports", "matching_destination_services",
        "service_inventory_status", "firewall_allowed_ports_for_pair", "matching_allowed_ports",
        "matching_firewall_rules", "status",
    ], flow_audit)

    # Useful inventories for later tasks and manual review.
    host_rows = []
    service_rows = []
    datastore_rows = []
    account_rows = []
    vulnerability_rows = []
    misconfiguration_rows = []
    for host in data["network"]["hosts"]:
        host_rows.append({
            "host_id": host["id"], "host_name": host["name"], "zone": host["zone"],
            "os": host["os"], "role": host["role"], "criticality": host["criticality"],
        })
        for service in host.get("services", []):
            port = service["port"]
            service_rows.append({
                "host_id": host["id"], "host_name": host["name"], "zone": host["zone"],
                "service": service["name"], "product": service["product"],
                "version": service["version"],
                "port": "LOCAL_ONLY" if port == 0 else port,
                "component_type": "local_component" if port == 0 else "network_service",
            })
        for asset in host.get("data_assets", []):
            datastore_rows.append({
                "host_id": host["id"], "host_name": host["name"], "zone": host["zone"],
                "data_store": asset,
            })
        for account in host.get("accounts", []):
            account_rows.append({
                "host_id": host["id"], "host_name": host["name"], "zone": host["zone"],
                "username": account["user"], "privilege": account["privilege"],
            })
        for vulnerability in host.get("vulnerabilities", []):
            vulnerability_rows.append({
                "host_id": host["id"], "host_name": host["name"], "zone": host["zone"],
                "cve": vulnerability["cve"].upper(), "affected_service": vulnerability["service"],
            })
        for misconfiguration in host.get("misconfigurations", []):
            misconfiguration_rows.append({
                "host_id": host["id"], "host_name": host["name"], "zone": host["zone"],
                "misconfiguration_id": misconfiguration["id"],
                "description": misconfiguration["description"],
                "service": misconfiguration["service"], "grants": misconfiguration["grants"],
            })
    write_csv(output_dir / "host_inventory.csv",
              ["host_id", "host_name", "zone", "os", "role", "criticality"], host_rows)
    write_csv(output_dir / "service_inventory.csv",
              ["host_id", "host_name", "zone", "service", "product", "version", "port", "component_type"], service_rows)
    write_csv(output_dir / "data_store_inventory.csv",
              ["host_id", "host_name", "zone", "data_store"], datastore_rows)
    write_csv(output_dir / "account_inventory.csv",
              ["host_id", "host_name", "zone", "username", "privilege"], account_rows)
    write_csv(output_dir / "vulnerability_inventory.csv",
              ["host_id", "host_name", "zone", "cve", "affected_service"], vulnerability_rows)
    write_csv(output_dir / "misconfiguration_inventory.csv",
              ["host_id", "host_name", "zone", "misconfiguration_id", "description", "service", "grants"], misconfiguration_rows)

    return {
        "matrix_nodes": len(matrix_nodes),
        "matrix_dimensions": [len(matrix_nodes), len(matrix_nodes)],
        "firewall_reachable_directed_pairs": len(allowed_pairs),
        "declared_data_flow_pairs": len(declared_pairs),
        "data_flows": len(flow_audit),
        "data_flows_firewall_allowed": sum(row["status"] in {"ALLOWED", "ALLOWED_SERVICE_UNDECLARED"} for row in flow_audit),
        "data_flows_allowed_with_declared_destination_service": sum(row["status"] == "ALLOWED" for row in flow_audit),
        "data_flows_allowed_but_destination_service_undeclared": sum(row["status"] == "ALLOWED_SERVICE_UNDECLARED" for row in flow_audit),
        "data_flows_not_explicitly_allowed": sum(row["status"] == "NOT_EXPLICITLY_ALLOWED" for row in flow_audit),
        "data_flows_unknown_protocol_or_port": sum(row["status"] == "UNKNOWN_PROTOCOL_OR_PORT" for row in flow_audit),
        "transitive_reachability_pairs": transitive_pair_count,
        "effective_firewall_port_edges": len(allowed_edges),
    }


def build_graph_model(data: dict[str, Any], allowed_edges: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a typed directed graph as JSON-serializable nodes and edges.

    DFD abstraction: one logical process is represented per host, named from
    the host's declared role. Network services and local-only components are
    modeled as separate inventory nodes connected to that process/host.
    """
    network = data["network"]
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    host_by_id = {host["id"]: host for host in network["hosts"]}
    host_ids = set(host_by_id)

    # Zones
    for zone in network["zones"]:
        nodes.append({
            "id": f"zone:{zone['id']}", "type": "zone", "label": zone["id"],
            "trusted": zone["trusted"],
        })

    if any(zone["id"] == "internet" for zone in network["zones"]):
        nodes.append({
            "id": "network:INTERNET", "type": "network_endpoint", "label": "INTERNET",
            "zone": "internet", "synthetic": True,
            "description": "Aggregate endpoint used to represent wildcard Internet firewall selectors.",
        })

    # External entities inferred from data-flow endpoints.
    external_ids = sorted({
        endpoint
        for flow in network["data_flows"]
        for endpoint in (flow["src"], flow["dst"])
        if endpoint not in host_ids
    })
    for external_id in external_ids:
        display = external_id.removeprefix("ext-").replace("-", " ").title()
        nodes.append({
            "id": f"external:{external_id}", "type": "external_entity", "label": display,
            "source_id": external_id, "zone": "internet",
        })
        edges.append({
            "source": f"external:{external_id}", "target": "network:INTERNET",
            "type": "connected_to_external_network",
        })

    # Hosts, one role-level DFD process per host, service inventory and data stores.
    unique_cves: set[str] = set()
    for host in network["hosts"]:
        hid = host["id"]
        nodes.append({
            "id": f"host:{hid}", "type": "host", "label": host["name"],
            "zone": host["zone"], "os": host["os"], "role": host["role"],
            "criticality": host["criticality"],
        })
        edges.append({"source": f"zone:{host['zone']}", "target": f"host:{hid}", "type": "contains_host"})

        process_id = f"process:{hid}"
        nodes.append({
            "id": process_id, "type": "process", "label": host["role"],
            "host_id": hid, "host_name": host["name"], "zone": host["zone"],
            "abstraction": "host_role_process",
            "description": "Logical process represented by the host role for the Level-1 DFD.",
        })
        edges.append({"source": f"host:{hid}", "target": process_id, "type": "hosts_process"})

        for service in host.get("services", []):
            port = service["port"]
            is_local = port == 0
            node_type = "local_component" if is_local else "service"
            service_id = f"{node_type}:{hid}:{service['name']}"
            nodes.append({
                "id": service_id, "type": node_type, "label": service["name"],
                "host_id": hid, "product": service["product"], "version": service["version"],
                "port": None if is_local else port,
                "port_semantics": "local_only" if is_local else "network_listener",
            })
            edges.append({
                "source": process_id, "target": service_id,
                "type": "uses_local_component" if is_local else "exposes_network_service",
            })

        for asset in host.get("data_assets", []):
            datastore_id = f"datastore:{hid}:{asset}"
            nodes.append({
                "id": datastore_id, "type": "data_store", "label": asset,
                "host_id": hid, "zone": host["zone"],
            })
            edges.append({"source": process_id, "target": datastore_id, "type": "stores_data"})

        for account_index, account in enumerate(host.get("accounts", []), start=1):
            account_id = f"account:{hid}:{account_index}"
            nodes.append({
                "id": account_id, "type": "account", "label": account["user"],
                "host_id": hid, "privilege": account["privilege"],
            })
            edges.append({"source": f"host:{hid}", "target": account_id, "type": "has_account"})

        for misconfiguration in host.get("misconfigurations", []):
            misconfig_id = misconfiguration["id"]
            node_id = f"misconfiguration:{misconfig_id}"
            nodes.append({
                "id": node_id, "type": "misconfiguration", "label": misconfig_id,
                "host_id": hid, "description": misconfiguration["description"],
                "service": misconfiguration["service"], "grants": misconfiguration["grants"],
            })
            edges.append({"source": f"host:{hid}", "target": node_id, "type": "has_misconfiguration"})

        for vulnerability in host.get("vulnerabilities", []):
            cve = vulnerability["cve"].upper()
            unique_cves.add(cve)
            edges.append({
                "source": f"host:{hid}", "target": f"vulnerability:{cve}",
                "type": "has_vulnerability", "affected_service": vulnerability["service"],
            })

    for cve in sorted(unique_cves):
        nodes.append({"id": f"vulnerability:{cve}", "type": "vulnerability", "label": cve})

    # Effective, explicitly allowed firewall edges (separate from data flows).
    for edge in allowed_edges:
        src_id = "network:INTERNET" if edge["src"] == "INTERNET" else f"host:{edge['src']}"
        dst_id = "network:INTERNET" if edge["dst"] == "INTERNET" else f"host:{edge['dst']}"
        edges.append({
            "source": src_id, "target": dst_id, "type": "firewall_allows",
            "port": edge["port"], "rule_id": edge["rule_id"],
        })

    # Credential/privilege trust edges are kept distinct from network/data-flow edges.
    for trust in network["trust_relations"]:
        edges.append({
            "source": f"host:{trust['from_host']}", "target": f"host:{trust['to_host']}",
            "type": "trust_relation", "trust_id": trust["id"], "trust_type": trust["type"],
            "grants": trust["grants"], "requires": trust.get("requires"),
        })

    # Declared business data flows connect external entities or host processes.
    for flow in network["data_flows"]:
        src_id = f"process:{flow['src']}" if flow["src"] in host_ids else f"external:{flow['src']}"
        dst_id = f"process:{flow['dst']}" if flow["dst"] in host_ids else f"external:{flow['dst']}"
        edges.append({
            "source": src_id, "target": dst_id, "type": "data_flow",
            "flow_id": flow["id"], "protocol": flow["protocol"], "data": flow["data"],
        })

    node_ids = {node["id"] for node in nodes}
    dangling = sorted({
        endpoint
        for edge in edges
        for endpoint in (edge["source"], edge["target"])
        if endpoint not in node_ids
    })
    if dangling:
        raise ValueError(f"Internal graph construction error: edge endpoints without nodes: {dangling}")

    return {
        "schema_version": "2.0",
        "script_version": SCRIPT_VERSION,
        "description": (
            "Typed directed system graph. Firewall permissions, declared business data flows, "
            "trust relationships and host/service inventory are represented as different edge/node types."
        ),
        "dfd_process_abstraction": (
            "One logical process per host, named using the host role. Network services and local-only "
            "components remain separate inventory nodes."
        ),
        "nodes": nodes,
        "edges": edges,
    }


def dot_quote(value: Any) -> str:
    """Return a safely quoted Graphviz DOT string literal."""
    return json.dumps(str(value), ensure_ascii=False)


def process_label(host: dict[str, Any]) -> str:
    """Prepare a readable DFD process label without displaying port 0."""
    network_services = [
        f"{service['name'].upper()} {service['port']}"
        for service in host.get("services", [])
        if service.get("port", 0) > 0
    ]
    local_components = [
        service["name"]
        for service in host.get("services", [])
        if service.get("port", 0) == 0
    ]
    lines = [f"{host['id']} · {host['name']}", host["role"]]
    lines.append("Services: " + (", ".join(network_services) if network_services else "none declared"))
    if local_components:
        lines.append("Local-only components: " + ", ".join(local_components))
    return "\n".join(lines)


def build_level1_dot(data: dict[str, Any]) -> str:
    """Generate Level-1 DFD DOT source.

    Notation:
      - Ellipse: logical process (host role abstraction).
      - Cylinder: data store declared in host.data_assets.
      - Box: external entity declared by an ext-* flow endpoint.
      - Dashed rounded cluster: zone trust boundary.
      - Solid directed edge: declared business data flow F1...Fn.
      - Dotted, non-directed edge: data-store ownership/hosting association.

    Firewall rules are not drawn as business data flows. They are available in
    graph_model.json and the reachability CSV outputs.
    """
    network = data["network"]
    host_by_id = {host["id"]: host for host in network["hosts"]}
    external_ids = sorted({
        endpoint
        for flow in network["data_flows"]
        for endpoint in (flow["src"], flow["dst"])
        if endpoint not in host_by_id
    })

    lines = [
        "digraph Level1_DFD {",
        '  graph [rankdir=LR, splines=polyline, nodesep=0.38, ranksep=0.75, pad=0.30, bgcolor="white", fontname="Helvetica", fontsize=14, labelloc="t", label="ACME Retail Ltd — Level-1 Data Flow Diagram\\nProcesses are modeled at host-role level; see legend for edge semantics."];',
        '  node [fontname="Helvetica", fontsize=9, margin="0.13,0.09"];',
        '  edge [fontname="Helvetica", fontsize=8, arrowsize=0.75];',
    ]

    # Zone trust boundaries.
    for zone in network["zones"]:
        zone_id = zone["id"]
        trusted_label = "trusted" if zone["trusted"] else "untrusted"
        zone_color = ZONE_COLORS.get(zone_id, "#999999")
        lines.extend([
            f"  subgraph {dot_quote('cluster_zone_' + zone_id)} {{",
            f"    label={dot_quote('TRUST BOUNDARY: ' + zone_id + ' (' + trusted_label + ')')};",
            f"    color={dot_quote(zone_color)}; style=\"dashed,rounded\"; penwidth=2;",
            '    fontname="Helvetica-Bold"; fontsize=11; labelloc="t"; margin=18;',
        ])

        # External entities are placed in the Internet trust-boundary cluster.
        if zone_id == "internet":
            for external_id in external_ids:
                display_name = external_id.removeprefix("ext-").replace("-", " ").title()
                lines.append(
                    f"    {dot_quote('ext_' + external_id)} "
                    f"[shape=box, style=\"rounded,filled\", fillcolor=\"#FFFDFC\", color=\"#A61C00\", "
                    f"penwidth=1.5, label={dot_quote(display_name + chr(10) + '(' + external_id + ')')}, "
                    f"tooltip={dot_quote('External entity: ' + external_id)}];"
                )

        # One logical process per host, labeled with role and network interfaces.
        for host in sorted((h for h in network["hosts"] if h["zone"] == zone_id), key=lambda item: item["id"]):
            hid = host["id"]
            lines.append(
                f"    {dot_quote('p_' + hid)} "
                f"[shape=ellipse, style=\"filled\", fillcolor=\"#FFFFFF\", color=\"#3F536B\", "
                f"penwidth=1.35, label={dot_quote(process_label(host))}, "
                f"tooltip={dot_quote('DFD process hosted on ' + hid + ': ' + host['role'])}];"
            )
            for index, asset in enumerate(host.get("data_assets", []), start=1):
                datastore_node = f"ds_{hid}_{index}"
                lines.append(
                    f"    {dot_quote(datastore_node)} "
                    f"[shape=cylinder, style=\"filled\", fillcolor=\"#F7FAFC\", color=\"#667085\", "
                    f"label={dot_quote(asset)}, tooltip={dot_quote('Data store hosted on ' + hid)}];"
                )
                # Non-directional dotted edge: association, not a data transfer.
                lines.append(
                    f"    {dot_quote('p_' + hid)} -> {dot_quote(datastore_node)} "
                    "[style=dotted, arrowhead=none, color=\"#98A2B3\", penwidth=1.0];"
                )
        lines.append("  }")

    # Declared business data flows (not inferred from firewall rules).
    for flow in network["data_flows"]:
        source_node = f"p_{flow['src']}" if flow["src"] in host_by_id else f"ext_{flow['src']}"
        destination_node = f"p_{flow['dst']}" if flow["dst"] in host_by_id else f"ext_{flow['dst']}"
        edge_label = f"{flow['id']} · {flow['protocol']}\n{flow['data']}"
        lines.append(
            f"  {dot_quote(source_node)} -> {dot_quote(destination_node)} "
            f"[color=\"#344054\", penwidth=1.45, label={dot_quote(edge_label)}, "
            "fontcolor=\"#344054\", fontsize=8];"
        )

    # Trust relationships are preserved as typed edges in graph_model.json.
    # They are not drawn as business data flows in the DFD, because credential
    # inheritance is a separate relation and drawing it here would overload
    # the data-flow view.

    # Legend: explicitly distinguishes each relationship type.
    legend_label = (
        "Legend\n"
        "Ellipse: process (host role)\n"
        "Cylinder: data store\n"
        "Box: external entity\n"
        "Dashed cluster: trust boundary\n"
        "Solid arrow: declared data flow\n"
        "Dotted line: data-store association\n"
        "Trust relations: separate typed edges in graph_model.json"
    )
    lines.append(
        f"  {dot_quote('dfd_legend')} [shape=note, style=filled, fillcolor=\"#FFFFF0\", "
        f"color=\"#A0A0A0\", fontsize=8, label={dot_quote(legend_label)}];"
    )
    lines.append("}")
    return "\n".join(lines) + "\n"


def export_level1_dfd(data: dict[str, Any], output_dir: Path, no_render: bool = False) -> dict[str, Any]:
    """Write DOT source and render PNG/SVG using a Graphviz layout executable."""
    dfd_dir = output_dir / "dfd"
    dfd_dir.mkdir(parents=True, exist_ok=True)
    dot_path = dfd_dir / "level1_dfd.dot"
    dot_path.write_text(build_level1_dot(data), encoding="utf-8")
    result: dict[str, Any] = {
        "dot": str(dot_path), "png": None, "svg": None,
        "rendered": False, "engine": None,
    }
    if no_render:
        result["warning"] = "Rendering skipped by --no-render; DOT source was generated."
        return result

    # `fdp` is preferred for this clustered multi-zone network: its force-
    # directed layout keeps zone clusters compact. Fall back to neato and dot.
    engine_name = next((name for name in ("fdp", "neato", "dot") if shutil.which(name)), None)
    if not engine_name:
        result["warning"] = (
            "Graphviz executables 'fdp', 'neato' and 'dot' were not found on PATH. "
            "The Python graphviz package alone is not enough; install the Graphviz command-line tools "
            "or run with --no-render. DOT source is available."
        )
        return result
    graphviz_executable = shutil.which(engine_name)
    assert graphviz_executable is not None

    for output_format in ("png", "svg"):
        target = dfd_dir / f"level1_dfd.{output_format}"
        command = [graphviz_executable, f"-T{output_format}"]
        if output_format == "png":
            command.extend(["-Gdpi=160"])
        command.extend([str(dot_path), "-o", str(target)])
        try:
            completed = subprocess.run(command, capture_output=True, text=True, check=False)
        except OSError as exc:
            result["warning"] = f"Unable to start Graphviz executable '{graphviz_executable}': {exc}"
            return result
        if completed.returncode != 0:
            result["warning"] = (
                f"Graphviz failed to generate {output_format} (exit code {completed.returncode}): "
                f"{completed.stderr.strip()}"
            )
            return result
        if not target.is_file() or target.stat().st_size == 0:
            result["warning"] = f"Graphviz reported success but generated an empty {output_format} file."
            return result
        result[output_format] = str(target)

    result["rendered"] = True
    result["engine"] = engine_name
    result["graphviz_version"] = get_graphviz_version(graphviz_executable)
    return result


def get_graphviz_version(dot_executable: str) -> str | None:
    try:
        result = subprocess.run([dot_executable, "-V"], capture_output=True, text=True, check=False)
        return (result.stderr or result.stdout).strip() or None
    except OSError:
        return None


def build_validation_report(errors: list[str], warnings: list[str], input_path: Path) -> dict[str, Any]:
    return {
        "valid": not errors,
        "input_file": str(input_path),
        "script_version": SCRIPT_VERSION,
        "errors": errors,
        "warnings": warnings,
        "errors_count": len(errors),
        "warnings_count": len(warnings),
    }


def run_loader(input_path: Path, output_dir: Path, no_render: bool = False, no_visualizations: bool = False) -> tuple[int, dict[str, Any] | None]:
    """Run the loader pipeline. Return (exit_code, summary)."""
    output_dir.mkdir(parents=True, exist_ok=True)

    if not input_path.is_file():
        message = f"Input file not found: {input_path}"
        write_json(output_dir / "validation_report.json", build_validation_report([message], [], input_path))
        print(f"ERROR: {message}", file=sys.stderr)
        return 2, None

    try:
        with input_path.open("r", encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except json.JSONDecodeError as exc:
        message = f"Invalid JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})"
        write_json(output_dir / "validation_report.json", build_validation_report([message], [], input_path))
        print(f"ERROR: {message}", file=sys.stderr)
        return 2, None
    except OSError as exc:
        message = f"Unable to read input file: {exc}"
        write_json(output_dir / "validation_report.json", build_validation_report([message], [], input_path))
        print(f"ERROR: {message}", file=sys.stderr)
        return 2, None

    errors, warnings = validate_config(data)
    if errors:
        report = build_validation_report(errors, warnings, input_path)
        write_json(output_dir / "validation_report.json", report)
        print(f"VALIDATION FAILED: {len(errors)} error(s).", file=sys.stderr)
        for error in errors:
            print(f"  ERROR: {error}", file=sys.stderr)
        for warning in warnings:
            print(f"  WARNING: {warning}", file=sys.stderr)
        print(f"Validation report: {output_dir / 'validation_report.json'}", file=sys.stderr)
        return 2, None

    expanded_rows, allowed_edges, matrix_nodes = expand_firewall_rules(data)
    flow_audit = audit_data_flows(data, allowed_edges)

    # Add data-driven warnings after cross-checking the flow table.
    undeclared_service_flows = [row["flow_id"] for row in flow_audit if row["status"] == "ALLOWED_SERVICE_UNDECLARED"]
    blocked_declared_flows = [row["flow_id"] for row in flow_audit if row["status"] == "NOT_EXPLICITLY_ALLOWED"]
    unknown_protocol_flows = [row["flow_id"] for row in flow_audit if row["status"] == "UNKNOWN_PROTOCOL_OR_PORT"]
    if undeclared_service_flows:
        warnings.append(
            "network.data_flows: firewall permits the expected protocol port for "
            + ", ".join(undeclared_service_flows)
            + ", but the destination service is not declared/matched in the host inventory; verify the inventory."
        )
    if blocked_declared_flows:
        warnings.append(
            "network.data_flows: declared flows are not explicitly allowed by a matching firewall rule: "
            + ", ".join(blocked_declared_flows)
        )
    if unknown_protocol_flows:
        warnings.append("network.data_flows: destination port could not be inferred for flows: " + ", ".join(unknown_protocol_flows))

    graph_model = build_graph_model(data, allowed_edges)
    write_json(output_dir / "graph_model.json", graph_model)

    reachability_summary = create_reachability_outputs(
        data, output_dir, expanded_rows, allowed_edges, matrix_nodes, flow_audit
    )
    dfd_summary = export_level1_dfd(data, output_dir, no_render=no_render)
    if dfd_summary.get("warning") and not no_render:
        warnings.append("level1_dfd: " + dfd_summary["warning"])

    # Generate presentation PNGs from the CSV artifacts just written above.
    # The visualization module never recalculates firewall reachability; the
    # CSV matrices remain the analytical source of truth.
    visualization_summary: dict[str, Any] = {
        "generated": False,
        "generated_png_count": 0,
        "files": [],
        "warnings": [],
        "skipped": no_visualizations,
    }
    if not no_visualizations:
        try:
            from visualization import generate_visualizations
            visualization_summary = generate_visualizations(data, output_dir)
        except ImportError as exc:
            missing_module = getattr(exc, "name", None)
            if missing_module == "matplotlib":
                message = (
                    "Visualizations were skipped because Matplotlib is not installed in the active Python "
                    "environment. Install it with 'python -m pip install -r requirements.txt'."
                )
            elif missing_module == "visualization":
                message = (
                    "Visualizations were skipped because visualization.py was not found beside loader.py. "
                    "Keep both Python files in the same script directory."
                )
            else:
                message = f"Visualizations were skipped because an import failed: {exc}"
            visualization_summary["warnings"].append(message)
            warnings.append(message)
        except Exception as exc:
            message = f"Visualization generation failed: {type(exc).__name__}: {exc}"
            visualization_summary["warnings"].append(message)
            warnings.append(message)
        for chart_warning in visualization_summary.get("warnings", []):
            if chart_warning not in warnings:
                warnings.append("visualization: " + chart_warning)

    network = data["network"]
    unique_cves = {
        vulnerability["cve"].upper()
        for host in network["hosts"]
        for vulnerability in host.get("vulnerabilities", [])
    }
    host_cve_associations = sum(len(host.get("vulnerabilities", [])) for host in network["hosts"])
    local_component_count = sum(
        1 for host in network["hosts"]
        for service in host.get("services", [])
        if service.get("port") == 0
    )
    data_store_count = sum(len(host.get("data_assets", [])) for host in network["hosts"])
    total_mitigation_cost = sum(mitigation["cost"] for mitigation in data["mitigations"])

    summary = {
        "script_version": SCRIPT_VERSION,
        "input_file": str(input_path),
        "output_directory": str(output_dir),
        "valid": True,
        "counts": {
            "zones": len(network["zones"]),
            "hosts": len(network["hosts"]),
            "network_services": sum(1 for host in network["hosts"] for service in host.get("services", []) if service.get("port", 0) > 0),
            "local_only_components": local_component_count,
            "data_stores": data_store_count,
            "unique_cves": len(unique_cves),
            "host_cve_associations": host_cve_associations,
            "accounts": sum(len(host.get("accounts", [])) for host in network["hosts"]),
            "misconfigurations": sum(len(host.get("misconfigurations", [])) for host in network["hosts"]),
            "firewall_rules": len(network["firewall_rules"]),
            "expanded_firewall_rule_entries": len(expanded_rows),
            "trust_relations": len(network["trust_relations"]),
            "declared_data_flows": len(network["data_flows"]),
            "external_entities": len({
                endpoint for flow in network["data_flows"] for endpoint in (flow["src"], flow["dst"])
                if endpoint not in {host["id"] for host in network["hosts"]}
            }),
            "attacker_scenarios": len(data["attacker_scenarios"]),
            "attacker_goals": len(data["goals"]),
            "mitigations": len(data["mitigations"]),
            "mitigation_cost_eur": total_mitigation_cost,
            "graph_nodes": len(graph_model["nodes"]),
            "graph_edges": len(graph_model["edges"]),
        },
        "reachability": reachability_summary,
        "dfd": dfd_summary,
        "visualizations": visualization_summary,
        "assumptions": [
            "The Level-0 DFD is intentionally not generated by this script; it must be drawn manually as requested by the assignment.",
            "The Level-1 DFD uses one logical process per host, named from the host role. The host ID/name and network-service inventory are shown in the process label.",
            "Services with port 0 are local-only components. They are not represented as network listeners and are never shown as port 0 in the DFD.",
            "Data stores are derived exclusively from each host's data_assets field. Dotted, non-directional DFD edges indicate hosting/ownership association, not data transfer.",
            "Solid DFD arrows represent only the declared network.data_flows entries. Firewall allow rules are modeled separately and are not converted into business data flows.",
            "Purple dashed DFD arrows represent the declared network.trust_relations. They are kept visually distinct from business data flows.",
            "A firewall wildcard host selector expands to all hosts in the specified zone. A wildcard in the internet zone is represented by the synthetic INTERNET endpoint.",
            "Unmatched firewall tuples are treated as denied (implicit-deny assumption). Explicit deny rules override allow rules for the same source/destination/port tuple because rule ordering semantics are not specified in the input format.",
            "reachability_matrix.csv describes direct firewall connectivity; declared_data_flow_matrix.csv describes declared links; reachability_context_matrix.csv combines the two without conflating them.",
            "reachability_transitive_matrix.csv is the transitive closure over firewall-permitted host pairs. It is a topological approximation and does not model host compromise, service-specific forwarding, routing, or stateful return traffic.",
            "External data-flow endpoints use the ext-* prefix. They are distinct DFD external entities but are aggregated to INTERNET for firewall reachability matrices.",
            "For data-flow auditing, protocol-to-port mappings are used only as a transparent fallback when the destination service is not declared. Such cases are flagged, not silently treated as verified services.",
            "Attacker goals in the JSON are preserved as attacker goals; the business security goals and their justification remain an explicit analyst/report responsibility.",
            "PNG visualizations are generated from the exported CSV matrices and inventories; CSV artifacts remain the machine-readable source of truth.",
            "Zone firewall connectivity counts unique directed endpoint pairs with at least one allowed port, not rule-port rows.",
            "The declared data-flow graph visualizes only network.data_flows and must not be interpreted as a firewall reachability graph.",
        ],
        "warnings": warnings,
        "warnings_count": len(warnings),
        "validation_report": str(output_dir / "validation_report.json"),
    }

    write_json(output_dir / "loader_summary.json", summary)
    write_json(output_dir / "validation_report.json", build_validation_report([], warnings, input_path))

    print("\nLOADER completed successfully")
    print(f"Input:  {input_path}")
    print(f"Output: {output_dir}")
    print("\nKey elements:")
    for key, value in summary["counts"].items():
        print(f"  {key}: {value}")
    print("\nData-flow audit:")
    for key, value in reachability_summary.items():
        if key.startswith("data_flows_"):
            print(f"  {key}: {value}")
    if dfd_summary.get("rendered"):
        print(f"\nLevel-1 DFD PNG: {dfd_summary['png']}")
        print(f"Level-1 DFD SVG: {dfd_summary['svg']}")
        if dfd_summary.get("graphviz_version"):
            print(f"Graphviz: {dfd_summary['graphviz_version']}")
    else:
        print(f"\nLevel-1 DFD DOT: {dfd_summary['dot']}")
        if dfd_summary.get("warning"):
            print(f"WARNING: {dfd_summary['warning']}")
    if visualization_summary.get("generated_png_count"):
        print(f"\nVisualizations: {visualization_summary['generated_png_count']} PNG file(s)")
        print(f"Visualization directory: {output_dir / 'visualizations'}")
        for image_path in visualization_summary.get("files", []):
            print(f"  - {Path(image_path).name}")
    elif no_visualizations:
        print("\nVisualizations skipped by --no-visualizations.")
    elif visualization_summary.get("warnings"):
        print("\nVisualizations were not fully generated; see warnings above.")

    if warnings:
        print(f"\nCompleted with {len(warnings)} warning(s). See validation_report.json.")
        for warning in warnings:
            print(f"  WARNING: {warning}")
    else:
        print("\nNo validation warnings.")
    return 0, summary


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "HW3 LOADER: validate network.json, build a typed system graph, generate reachability "
            "outputs and render the automated Level-1 DFD. The Level-0 DFD is a separate manual deliverable."
        )
    )
    parser.add_argument("-i", "--input", default="network.json", help="Input JSON file (default: network.json)")
    parser.add_argument("-o", "--output", default="output/loader", help="Output directory (default: output/loader)")
    parser.add_argument(
        "--no-render", "--no-png", dest="no_render", action="store_true",
        help="Generate DOT source but skip Level-1 DFD PNG/SVG rendering (compatibility alias: --no-png)",
    )
    parser.add_argument(
        "--no-visualizations", action="store_true",
        help="Skip the additional Matplotlib PNG visualizations (CSV outputs are still generated)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    input_path = Path(args.input).expanduser().resolve()
    output_dir = Path(args.output).expanduser().resolve()
    exit_code, _summary = run_loader(
        input_path, output_dir, no_render=args.no_render, no_visualizations=args.no_visualizations
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
