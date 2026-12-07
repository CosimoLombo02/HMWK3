#!/usr/bin/env python3
"""Task 2: evidence-aware STRIDE-per-element threat elicitation.

Uses the unchanged Task 1 LOADER model, not a second invented network.
No network requests or exploit execution; reachability is model evidence only.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import loader

VERSION = "1.0.0"
CATEGORIES = {
    "S": ("Spoofing", "Authentication"),
    "T": ("Tampering", "Integrity"),
    "R": ("Repudiation", "Non-repudiation"),
    "I": ("Information Disclosure", "Confidentiality"),
    "D": ("Denial of Service", "Availability"),
    "E": ("Elevation of Privilege", "Authorization"),
}
APPLICABILITY = {"process": "STRIDE", "data_store": "TRID", "external_entity": "SR", "data_flow": "TID"}
SUPPORTED, CONDITIONAL, DEFERRED, EXCLUDED = "SUPPORTED", "CONDITIONAL", "DEFERRED", "EXCLUDED"
ACTIVE = {SUPPORTED, CONDITIONAL}
AUTH_SERVICES = {"ssh", "smb", "rdp", "ldap", "netlogon", "mysql", "postgres", "postgresql", "ftp"}
AUDIT_ASSETS = {"audit-logs"}
ATTRIBUTION_FLOWS = {"orders", "order-requests", "invoices", "partner-files", "vpn-session"}
CLEAR_PROTOCOLS = {"HTTP", "FTP"}
DB_PROTOCOLS = {"MYSQL", "POSTGRESQL"}
FIELDS = ["id", "element", "element_type", "element_label", "stride_category", "violated_property", "description",
          "trust_boundary_crossed", "zone", "host_id", "criticality", "feasibility", "rationale", "preconditions",
          "direct_scenarios", "evidence", "source_urls", "related_goals", "category_code"]
ROOT = Path(__file__).resolve().parents[1]


def load_json(path: Path) -> Any:
    def no_duplicate_keys(pairs):
        result = {}
        for k, v in pairs:
            if k in result:
                raise ValueError(f"Duplicate JSON key: {k}")
            result[k] = v
        return result
    with path.open(encoding="utf-8-sig") as handle:
        return json.load(handle, object_pairs_hook=no_duplicate_keys)


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_csv(path: Path, fields: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        out = csv.DictWriter(handle, fieldnames=fields)
        out.writeheader()
        out.writerows(rows)


def join(items) -> str:
    return "; ".join(dict.fromkeys(str(i) for i in items if i))


def boundary(src: str, dst: str) -> str:
    return f"{src} -> {dst}" if src != dst else "None (same zone)"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ThreatModel:
    def __init__(self, data, graph, flow_audit, rules):
        self.data = data
        self.network = data["network"]
        self.hosts = {h["id"]: h for h in self.network["hosts"]}
        self.zones = {z["id"]: z for z in self.network["zones"]}
        self.nodes = {n["id"]: n for n in graph["nodes"]}
        self.edges = graph["edges"]
        if len(self.nodes) != len(graph["nodes"]):
            raise ValueError("Duplicate graph node IDs")
        if any(e["source"] not in self.nodes or e["target"] not in self.nodes for e in self.edges):
            raise ValueError("Dangling graph edge")
        self.flows = {f["id"]: f for f in self.network["data_flows"]}
        self.audit = {f["flow_id"]: f for f in flow_audit}
        if set(self.flows) != set(self.audit) or len(self.audit) != len(flow_audit):
            raise ValueError("Data-flow audit does not match the declared flow IDs")
        self.rules = rules
        self.entry = defaultdict(set)
        self.local = defaultdict(set)
        for s in data["attacker_scenarios"]:
            if "entry_host" in s:
                self.entry[s["entry_host"]].add(s["id"])
                if s["initial_privilege"] in {"user", "root", "admin"}:
                    self.local[s["entry_host"]].add(s["id"])
            elif s.get("entry_zone") == "internet":
                self.entry["INTERNET"].add(s["id"])
            else:
                raise ValueError(f"Entry-zone semantics not implemented for {s['id']}; specify an entry host")
        self.incoming = defaultdict(list)
        # Only distinct endpoints and destination ports backed by a network service.
        for e in self.edges:
            if e["type"] != "firewall_allows":
                continue
            src, dst = e["source"].split(":", 1)[1], e["target"].split(":", 1)[1]
            if src == dst or dst not in self.hosts:
                continue
            if not any(s["port"] == e["port"] and s["port"] > 0 for s in self.hosts[dst]["services"]):
                continue
            self.incoming[dst].append((src, e["port"], e["rule_id"]))
        for h in self.hosts:
            self.incoming[h].sort()
        self.trusts = self.network["trust_relations"]
        self.rows = []
        self.coverage = []

    def zone_of(self, endpoint):
        return self.hosts[endpoint]["zone"] if endpoint in self.hosts else "internet"

    def exposure(self, hid, port=None):
        return [r for r in self.incoming[hid] if port is None or r[1] == port]

    def direct(self, exposure):
        return sorted({s for src, _, _ in exposure for s in self.entry[src]})

    def describe_access(self, hid, exposure=None):
        exposure = self.exposure(hid) if exposure is None else exposure
        scenarios = self.direct(exposure)
        if self.local[hid]:
            return f"Initial local user access is modeled for {join(sorted(self.local[hid]))}."
        if scenarios:
            return f"A declared destination service is directly reachable from {join(scenarios)}; service access is not authorization."
        if exposure:
            return "A declared service has permitted incoming traffic from other hosts, but no initial scenario directly controls those source hosts."
        return "No distinct source with an allowed port matching a declared destination service, and no initial local foothold."

    def access_evidence(self, exposure):
        return [f"{rule}: {src} -> port {port}" for src, port, rule in exposure]

    def access_boundaries(self, hid, exposure, local=False):
        direct_edges = [r for r in exposure if self.entry[r[0]]]
        if local and self.local[hid]:
            return "None (initial local foothold)"
        chosen = direct_edges or exposure
        crossings = sorted({boundary(self.zone_of(src), self.zone_of(hid)) for src, _, _ in chosen})
        return join(crossings) or "Not established"

    def can_consider(self, hid):
        return bool(self.local[hid] or self.exposure(hid))

    def goals(self, hid, cat):
        # Exact property match only; E is a possible enabling threat, not goal attainment.
        result = []
        for g in self.data["goals"]:
            if g["host"] == hid:
                if g["property"].lower() == CATEGORIES[cat][1].lower():
                    result.append(g["id"] + " (property match; privilege not established)")
                elif cat == "E":
                    result.append(g["id"] + " (potential enabler)")
        if cat in "ETI":
            for f in self.flows.values():
                if f["src"] != hid or self.audit[f["id"]]["status"] != "ALLOWED":
                    continue
                for g in self.data["goals"]:
                    if g["host"] == f["dst"]:
                        result.append(f"{g['id']} (indirect relevance via {f['id']}; attainment not established)")
        return join(result)

    def emit(self, element, kind, label, cat, status, desc, rationale, prerequisites, *, hid="", zone="", crossed="Not established", direct=(), evidence=(), urls=()):
        key = {"process": "P", "data_store": "DS", "external_entity": "EE", "data_flow": "F"}[kind]
        suffix = element.split(":", 1)[1] if ":" in element else element
        if kind == "data_store":
            suffix = suffix.replace(":", "-")
        row = dict(zip(FIELDS, [
            f"TH-{key}-{suffix}-{cat}", element, kind, label, CATEGORIES[cat][0], CATEGORIES[cat][1], desc,
            crossed, zone, hid, self.hosts[hid]["criticality"] if hid else "", status, rationale, prerequisites,
            join(sorted(set(direct))), join(evidence), join(urls), self.goals(hid, cat) if hid else "", cat
        ]))
        self.rows.append(row)

    def cve_candidate(self, h, cat):
        hid = h["id"]
        cases = []
        for vuln in h["vulnerabilities"]:
            cve = vuln["cve"].upper()
            rule = self.rules.get(cve)
            if not rule or cat not in rule["categories"]:
                continue
            service = next(s for s in h["services"] if s["name"].casefold() == vuln["service"].casefold())
            port = service["port"]
            matches = self.exposure(hid, port) if port > 0 else []
            mode = rule["mode"]
            local = bool(self.local[hid]) and mode in {"local", "local_or_remote"}
            direct = self.direct(matches) if mode != "local" else []
            if local:
                direct = sorted(set(direct) | self.local[hid])
            if rule.get("defer"):
                status = DEFERRED
                reason = "A material vulnerability-specific prerequisite is not established by the model."
            elif mode == "local" or port == 0:
                # A database login is not an OS execution foothold. A conditional
                # local attack is retained only when an access service can plausibly
                # provide local execution (still requiring a valid identity).
                login_ports = {s["port"] for s in h["services"] if s["name"].casefold() in {"ssh", "rdp"} and s["port"] > 0}
                login_access = [r for r in self.exposure(hid) if r[1] in login_ports]
                status = SUPPORTED if local else (CONDITIONAL if login_access else DEFERRED)
                reason = "An initial local foothold is modeled." if local else (
                    "Local execution is not established. A reachable OS login service supplies a possible, not authenticated, access route." if login_access else
                    "No initial OS foothold or reachable OS login service is established; database or other network access alone is insufficient."
                )
                if login_access and not local:
                    matches = login_access
                    # The initial scenario may reach a login service, but the CVE
                    # itself cannot be triggered remotely through that service.
                    direct = []
            elif local or direct:
                status = CONDITIONAL if cat in rule.get("conditional_categories", []) else SUPPORTED
                reason = "An initial scenario has modeled service access or local access; configuration-specific prerequisites still require confirmation."
            elif matches:
                status = CONDITIONAL
                reason = "The affected service has a matching allowed destination port, but the attacker needs control of an eligible source first."
            else:
                status = DEFERRED
                reason = "No permitted incoming connection to this affected service, and no modeled local initial access."
            ev = [f"{cve} / {service['name']} / {service['product']} {service['version']}", *self.access_evidence(matches)]
            cases.append({"status": status, "desc": rule["effect"], "reason": reason, "pre": rule["condition"],
                          "direct": direct, "evidence": ev, "urls": [rule["source"]], "crossed": self.access_boundaries(hid, matches, local)})
        if not cases:
            return None
        order = {SUPPORTED: 0, CONDITIONAL: 1, DEFERRED: 2, EXCLUDED: 3}
        # Keep one record per element/category and preserve all matching mechanisms.
        cases.sort(key=lambda c: order[c["status"]])
        primary = cases[0].copy()
        if len(cases) > 1:
            primary["reason"] += " Additional mechanisms (not necessarily equally feasible): " + join(f"{c['desc']} [{c['status']}]" for c in cases[1:])
            primary["evidence"] = [v for c in cases for v in c["evidence"]]
            primary["urls"] = [v for c in cases for v in c["urls"]]
            primary["pre"] = join(c["pre"] for c in cases)
        return primary

    def process(self, n, cat):
        hid = n["host_id"]
        h = self.hosts[hid]
        label = f"{hid} - {h['name']} ({h['role']})"
        exposures = self.exposure(hid)
        direct = sorted(set(self.direct(exposures)) | self.local[hid])
        crossed = self.access_boundaries(hid, exposures, bool(self.local[hid]))
        assets = join(h["data_assets"])
        evid = [f"host:{hid}", *self.access_evidence(exposures)]
        can = self.can_consider(hid)
        cve = self.cve_candidate(h, cat)
        if cve:
            self.emit(n["id"], "process", label, cat, cve["status"], cve["desc"], cve["reason"], cve["pre"], hid=hid, zone=h["zone"], crossed=cve["crossed"], direct=cve["direct"], evidence=cve["evidence"], urls=cve["urls"])
            return
        rel_flows = [f for f in self.flows.values() if hid in (f["src"], f["dst"])]
        relevant = [f for f in rel_flows if f["data"] in ATTRIBUTION_FLOWS]
        incoming_trust = [t for t in self.trusts if t["to_host"] == hid]
        misconfig = h.get("misconfigurations", [])
        if cat == "S" and misconfig:
            # Both scenario misconfigurations explicitly affect authentication.
            mc = [m for m in misconfig if "credentials" in m["description"].lower() or "password" in m["description"].lower()]
            if mc:
                m = mc[0]
                service = next(s for s in h["services"] if s["name"] == m["service"])
                x = self.exposure(hid, service["port"])
                ds = self.direct(x)
                status = (SUPPORTED if ds else CONDITIONAL) if x else DEFERRED
                self.emit(n["id"], "process", label, cat, status, f"Unauthorized use of an account on {h['name']} through the documented authentication misconfiguration.",
                          f"{m['id']}: {m['description']}. " + self.describe_access(hid, x),
                          f"Requires usable credentials or a successful authentication attempt; granted privilege in the model is {m['grants']}, not necessarily root.", hid=hid, zone=h["zone"], crossed=self.access_boundaries(hid, x), direct=ds, evidence=[m["id"], *self.access_evidence(x)])
                return
        if cat == "S":
            auth_exposures = [r for r in exposures if any(s["port"] == r[1] and s["name"].casefold() in AUTH_SERVICES for s in h["services"])]
            if not (auth_exposures or incoming_trust or any(f["data"] in {"vpn-session", "partner-files"} for f in rel_flows)):
                status, desc, pre = EXCLUDED, "Identity impersonation at the process interface.", "No concrete authentication interface, trust mechanism or identity-related business flow established for this candidate."
            else:
                status, desc, pre = (CONDITIONAL if can else DEFERRED), f"Impersonate an authorized identity at {h['name']}.", "Requires usable credentials/token, an applicable authentication interface and any required source privilege; account existence does not establish weak authentication."
                if incoming_trust:
                    evid += [f"{t['id']}: {t['type']} grants {t['grants']} ({t.get('requires', 'source access not fully specified')})" for t in incoming_trust]
            reason = self.describe_access(hid) + " Authentication controls and credential possession remain unverified."
        elif cat == "T":
            status = CONDITIONAL if can else DEFERRED
            desc = f"Unauthorized modification of data or runtime configuration handled by {h['name']} ({h['role']})."
            pre = "Requires unauthorized write authority, a compromised process, or misuse of an authorized interface; a reachable service alone does not establish write access."
            reason = self.describe_access(hid) + (f" Declared assets: {assets}." if assets else " The role identifies a processing function, but no local data asset is declared.")
        elif cat == "R":
            if relevant or AUDIT_ASSETS.intersection(h["data_assets"]):
                status = CONDITIONAL if can else DEFERRED
                desc = f"Dispute or conceal actions performed through {h['name']} affecting {join(f['data'] for f in relevant) or assets}."
                pre = "Requires an action whose attribution matters and insufficient trustworthy audit evidence or unauthorized control of audit records."
                reason = "The documented business action or audit asset creates an accountability requirement. The existence or absence of effective attribution controls is not supplied."
                evid += [f["id"] for f in relevant]
            else:
                status, desc, pre = EXCLUDED, f"Repudiate actions at {h['name']}.", "No specific accountability-sensitive action or audit asset is identified in the supplied flow/asset model."
                reason = "Generic absence of logging is not assumed from missing documentation."
        elif cat == "I":
            if assets or rel_flows:
                status = CONDITIONAL if can else DEFERRED
                desc = f"Unauthorized disclosure of information handled by {h['name']}: {assets or join(f['data'] for f in rel_flows)}."
                pre = "Requires access beyond the actor's authorization to process memory, files, service responses, or application data."
                reason = self.describe_access(hid) + " Asset presence does not establish that an exposed service can read every asset."
            else:
                status, desc, pre = EXCLUDED, f"Information disclosure at {h['name']}.", "No specific disclosed data item or confidentiality vulnerability is documented for this process."
                reason = "No data-flow or local asset evidence; do not infer a specific disclosure from the role alone."
        elif cat == "D":
            if self.local[hid] or self.direct(exposures):
                status = SUPPORTED
            elif exposures:
                status = CONDITIONAL
            else:
                status = DEFERRED
            desc = f"Degrade or interrupt {h['name']}'s {h['role'].lower()} service/function."
            pre = "Requires sufficient load, resource consumption or local interference relative to available capacity and protections. Capacity and rate limits are unknown."
            reason = self.describe_access(hid) + " Service/function availability is relevant; no measured outage or resource threshold is claimed."
        else:  # E without a specific E mechanism
            privileged = [t for t in incoming_trust if t["grants"] in {"root", "admin"}]
            if privileged:
                evid += [f"{t['id']}: {t['type']}; requires {t.get('requires', 'unspecified source access')}" for t in privileged]
                eligible = [r for r in exposures if r[0] in {t["from_host"] for t in privileged}]
                status = CONDITIONAL if eligible else DEFERRED
                desc, pre = f"Acquire unauthorized privileged authority on {h['name']} through an existing privileged trust.", "Requires the trust's declared source privilege and usable credentials, plus compatible access."
                reason = ("A privileged trust and at least one source-to-destination allowed service are declared; the credential and protocol prerequisites are not established." if eligible else
                          "A privileged trust exists, but no permitted destination service from its source is established by the model.")
            else:
                status, desc, pre = EXCLUDED, f"Elevation of privilege on {h['name']}.", "No category-specific CVE or privileged incoming trust supports an elevation claim."
                reason = "The presence of an administrator account or an open port is not evidence of an elevation mechanism."
        self.emit(n["id"], "process", label, cat, status, desc, reason, pre, hid=hid, zone=h["zone"], crossed=crossed,
                  direct=direct if status != EXCLUDED else (), evidence=evid)

    def datastore(self, n, cat):
        hid = n["host_id"]
        h = self.hosts[hid]
        asset = n["label"]
        x = self.exposure(hid)
        direct = sorted(set(self.direct(x)) | self.local[hid])
        can = self.can_consider(hid)
        evid = [n["id"], f"host:{hid}", f"stores_data association (not a declared flow)", *self.access_evidence(x)]
        status = CONDITIONAL if can else DEFERRED
        if cat == "T":
            desc = f"Unauthorized alteration of stored {asset} on {h['name']}."
            pre = "Requires write access to this specific store through an authorized identity, compromised host process or local execution."
        elif cat == "I":
            desc = f"Unauthorized reading or extraction of stored {asset} on {h['name']}."
            pre = "Requires read access to this specific store beyond authorized permissions; network reachability alone is insufficient."
        elif cat == "D":
            desc = f"Make stored {asset} on {h['name']} unavailable or unusable."
            pre = "Requires ability to remove, lock, corrupt or exhaust the resources used by the store; redundancy and recovery controls are not supplied."
        else:
            desc = f"Conceal or dispute actions by compromising the evidentiary value of {asset} on {h['name']}."
            pre = "Requires control of relevant records or inadequate independent attribution/integrity controls."
            if asset not in AUDIT_ASSETS:
                status = EXCLUDED
                pre = "No explicit audit/evidentiary function is established for this store."
        reason = self.describe_access(hid) + " The data asset is explicitly listed; the association provides hosting information only, not access rights."
        if status == EXCLUDED:
            reason = "No evidence that this asset acts as an audit trail; no unsupported non-repudiation claim is retained."
        self.emit(n["id"], "data_store", f"{asset} ({hid})", cat, status, desc, reason, pre, hid=hid, zone=h["zone"], crossed="None (store and owner in same zone; prerequisite access may cross a boundary)", direct=direct if status != EXCLUDED else (), evidence=evid)

    def external(self, n, cat):
        entity = n["source_id"]
        fs = [f for f in self.flows.values() if entity in (f["src"], f["dst"])]
        allowed = [f for f in fs if self.audit[f["id"]]["status"] == "ALLOWED"]
        crossed = join(boundary(self.zone_of(f["src"]), self.zone_of(f["dst"])) for f in fs)
        ev = [f"{f['id']}: {f['protocol']} / {f['data']}" for f in fs]
        direct = sorted(self.entry["INTERNET"]) if allowed else []
        if cat == "S":
            identity = any(f["data"] in {"vpn-session", "partner-files"} for f in allowed)
            status = CONDITIONAL if identity else DEFERRED
            desc = f"Impersonate the external {n['label'].lower()} in a documented business interaction."
            pre = "Requires valid identity material or an authentication weakness. Customer identity and authentication requirements are not specified."
            vpn_hosts = [self.hosts[f["dst"]] for f in allowed if f["data"] == "vpn-session" and f["dst"] in self.hosts]
            vulnerable_vpn = [h for h in vpn_hosts if any(v["cve"] == "CVE-2019-11510" for v in h["vulnerabilities"]) and "vpn-credentials" in h["data_assets"]]
            if vulnerable_vpn:
                ev += [f"{h['id']}: CVE-2019-11510 / vpn-credentials" for h in vulnerable_vpn]
                pre = "Requires access to usable VPN credential material and successful authentication; additional factors or session controls are unknown."
            elif entity == "ext-partner":
                pre = "Requires a usable partner identity; FTP is declared, but credential exchange and any protection beyond it are not specified."
            reason = "The Internet-facing interaction is documented; a valid impersonated identity is not established."
        else:
            status = CONDITIONAL if allowed and any(f["data"] in ATTRIBUTION_FLOWS for f in allowed) else DEFERRED
            desc = f"External {n['label'].lower()} disputes the documented {join(f['data'] for f in fs)} interaction."
            pre = "Requires a dispute or malicious action and insufficient independently verifiable attribution/receipt evidence."
            reason = "The documented interaction has accountability implications; existing logging and receipt controls are unspecified."
        self.emit(n["id"], "external_entity", n["label"], cat, status, desc, reason, pre, zone="internet", crossed=crossed, direct=direct, evidence=ev)

    def flow(self, f, cat):
        fid, src, dst = f["id"], f["src"], f["dst"]
        audit = self.audit[fid]
        protocol = f["protocol"].upper()
        zone = boundary(self.zone_of(src), self.zone_of(dst))
        hid = dst if dst in self.hosts else ""
        source = src if src in self.hosts else "INTERNET"
        direct = sorted(self.entry[source])
        ev = [f"{fid}: {src} -> {dst}; {f['protocol']}; {f['data']}", audit["matching_firewall_rules"], f"flow audit: {audit['status']}"]
        desc = {"T": f"Modify {f['data']} during transfer over {fid}.", "I": f"Observe or disclose {f['data']} during transfer over {fid}.", "D": f"Disrupt delivery of {f['data']} over {fid}."}[cat]
        if audit["status"] != "ALLOWED":
            status, reason = DEFERRED, "The required service/port compatibility is not established by the data-flow audit."
            pre = "First verify that this declared business flow is operational, including the missing or unmatched destination service."
            direct = []
        elif cat == "D":
            status = SUPPORTED if direct else CONDITIONAL
            reason = "The destination service and firewall authorization are documented. " + ("An initial scenario originates at the source network and can reach the exposed service; legitimate source identity is not assumed." if direct else "No initial scenario directly controls the source of this flow.")
            pre = "Requires sufficient interference, endpoint compromise, or resource exhaustion; no measured availability failure is assumed."
        elif protocol in CLEAR_PROTOCOLS:
            status = CONDITIONAL
            reason = f"{protocol} provides no intrinsic payload confidentiality/integrity; the model does not establish an attacker on the path or exclude additional protective tunnels."
            pre = "Requires ability to observe or modify traffic on this path and absence of effective additional protection."
        elif protocol in DB_PROTOCOLS:
            status = CONDITIONAL
            reason = "The database connection is documented, but transport encryption and integrity settings are not supplied."
            pre = "Requires an on-path attacker and ineffective transport protection, or an endpoint already under unauthorized control."
        else:
            status = DEFERRED
            reason = f"{protocol} is declared and may protect traffic; no specific channel weakness or on-path position is established. Endpoint vulnerability is assessed separately."
            pre = "Evidence of an applicable transport weakness or compromised endpoint is required before retaining this channel-level threat."
        self.emit(fid, "data_flow", f"{fid}: {src} -> {dst} ({f['data']})", cat, status, desc, reason, pre, hid=hid, zone=f"{self.zone_of(src)} -> {self.zone_of(dst)}", crossed=zone, direct=direct, evidence=ev)

    def enumerate(self):
        self.rows.clear()
        self.coverage.clear()
        for kind in ("external_entity", "process", "data_store"):
            for n in sorted((n for n in self.nodes.values() if n["type"] == kind), key=lambda n: n["id"]):
                fn = {"external_entity": self.external, "process": self.process, "data_store": self.datastore}[kind]
                for cat in APPLICABILITY[kind]:
                    fn(n, cat)
        for f in sorted(self.flows.values(), key=lambda f: (int(f["id"][1:]) if f["id"].startswith("F") and f["id"][1:].isdigit() else 0, f["id"])):
            for cat in APPLICABILITY["data_flow"]:
                self.flow(f, cat)
        ids = [r["id"] for r in self.rows]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate threat IDs")
        for kind in APPLICABILITY:
            elements = sorted({r["element"] for r in self.rows if r["element_type"] == kind})
            for element in elements:
                rows = [r for r in self.rows if r["element"] == element and r["element_type"] == kind]
                if set(r["category_code"] for r in rows) != set(APPLICABILITY[kind]):
                    raise ValueError(f"Incomplete STRIDE coverage for {element}")
                counts = Counter(r["feasibility"] for r in rows)
                self.coverage.append({"element": element, "element_type": kind, "candidates": len(rows), **{s.lower(): counts[s] for s in (SUPPORTED, CONDITIONAL, DEFERRED, EXCLUDED)}})
        return self.rows

    def boundaries(self):
        result = []
        for zid, z in sorted(self.zones.items()):
            outgoing = [f["id"] for f in self.flows.values() if self.zone_of(f["src"]) == zid != self.zone_of(f["dst"])]
            incoming = [f["id"] for f in self.flows.values() if self.zone_of(f["dst"]) == zid != self.zone_of(f["src"])]
            exposed = [h for h in sorted(self.hosts) if self.zone_of(h) == zid and any(self.zone_of(r[0]) != zid for r in self.exposure(h))]
            result.append({"zone": zid, "trusted": z["trusted"], "incoming_declared_flows": join(incoming), "outgoing_declared_flows": join(outgoing), "hosts_with_cross_zone_service_access": join(exposed), "review": "Zone separation is a modeling trust boundary even if both zones are trusted. No standalone STRIDE category is assigned to a boundary; crossings contextualize threats."})
        return result


def checked_inputs(network_path, loader_output, rule_path):
    data = load_json(network_path)
    errors, warnings = loader.validate_config(data)
    if errors:
        raise ValueError("LOADER validation failed: " + join(errors))
    graph = load_json(loader_output / "graph_model.json")
    audit = load_csv(loader_output / "data_flow_audit.csv")
    _, allowed, _ = loader.expand_firewall_rules(data)
    expected_graph = loader.build_graph_model(data, allowed)
    expected_audit = loader.audit_data_flows(data, allowed)
    if graph != expected_graph:
        raise ValueError("Task 1 graph is stale or differs from the supplied network/loader. Re-run LOADER.")
    if audit != expected_audit:
        raise ValueError("Task 1 data-flow audit is stale or differs from the supplied network/loader. Re-run LOADER.")
    rules = load_json(rule_path)
    known = {v["cve"].upper() for h in data["network"]["hosts"] for v in h["vulnerabilities"]}
    missing = known - set(rules["rules"])
    if missing:
        raise ValueError("No reviewed STRIDE classification for: " + join(sorted(missing)))
    return data, graph, audit, rules, warnings


def generate_chart(rows, path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    status_order = [SUPPORTED, CONDITIONAL, DEFERRED, EXCLUDED]
    counts = Counter((r["category_code"], r["feasibility"]) for r in rows)
    fig, ax = plt.subplots(figsize=(10.2, 4.8), layout="constrained")
    data = [[counts[(c, s)] for c in CATEGORIES] for s in status_order]
    image = ax.imshow(data, cmap="Blues", aspect="auto")
    ax.set_xticks(range(len(CATEGORIES)), [f"{c}\n{CATEGORIES[c][0]}" for c in CATEGORIES], fontsize=8)
    ax.set_yticks(range(len(status_order)), [s.title() for s in status_order])
    ax.set_title("STRIDE candidate review by category and feasibility", weight="bold", pad=15)
    ax.set_xlabel("Candidate counts, not measured risk")
    for i, line in enumerate(data):
        for j, v in enumerate(line):
            ax.text(j, i, str(v), ha="center", va="center", color="white" if v > max(map(max, data)) * .65 else "black")
    fig.colorbar(image, ax=ax, label="Count", shrink=.8)
    fig.savefig(path, dpi=180)
    plt.close(fig)
    return matplotlib.__version__


def run(network_path, loader_output, output, rule_path, no_chart=False):
    data, graph, audit, rules, warnings = checked_inputs(network_path, loader_output, rule_path)
    model = ThreatModel(data, graph, audit, rules["rules"])
    rows = model.enumerate()
    active = [r for r in rows if r["feasibility"] in ACTIVE]
    excluded = [r for r in rows if r["feasibility"] not in ACTIVE]
    output.mkdir(parents=True, exist_ok=True)
    write_csv(output / "threat_table.csv", FIELDS, active)
    write_json(output / "threat_table.json", active)
    write_csv(output / "supported_threats.csv", FIELDS, [r for r in active if r["feasibility"] == SUPPORTED])
    write_csv(output / "conditional_threats.csv", FIELDS, [r for r in active if r["feasibility"] == CONDITIONAL])
    write_csv(output / "excluded_threats.csv", FIELDS, excluded)
    write_csv(output / "candidate_audit.csv", FIELDS, rows)
    write_csv(output / "element_coverage.csv", ["element", "element_type", "candidates", "supported", "conditional", "deferred", "excluded"], model.coverage)
    bs = model.boundaries()
    write_csv(output / "trust_boundary_review.csv", list(bs[0]), bs)
    mat = {k: Counter(r["feasibility"] for r in rows if r["category_code"] == k) for k in CATEGORIES}
    by_type = {k: Counter(r["feasibility"] for r in rows if r["element_type"] == k) for k in APPLICABILITY}
    summary = {
        "script_version": VERSION, "python_version": platform.python_version(), "rules_version": rules["version"],
        "network_sha256": sha256(network_path), "graph_sha256": sha256(loader_output / "graph_model.json"),
        "flow_audit_sha256": sha256(loader_output / "data_flow_audit.csv"), "rules_sha256": sha256(rule_path),
        "elements_by_type": dict(Counter(r["element_type"] for r in model.coverage)), "elements_reviewed": len(model.coverage),
        "trust_boundaries_reviewed": len(bs), "candidates": len(rows), "retained_threats": len(active),
        "by_feasibility": {s: sum(r["feasibility"] == s for r in rows) for s in (SUPPORTED, CONDITIONAL, DEFERRED, EXCLUDED)},
        "by_category": {k: {s: c[s] for s in (SUPPORTED, CONDITIONAL, DEFERRED, EXCLUDED)} for k, c in mat.items()},
        "by_element_type": {k: {s: c[s] for s in (SUPPORTED, CONDITIONAL, DEFERRED, EXCLUDED)} for k, c in by_type.items()},
        "flow_audit_status": dict(Counter(r["status"] for r in audit)),
        "firewall_distinct_pairs": len({(e["source"], e["target"]) for e in graph["edges"] if e["type"] == "firewall_allows" and e["source"] != e["target"]}),
        "service_matched_distinct_pairs": len({(src, dst) for dst, entries in model.incoming.items() for src, _, _ in entries}),
        "chart_generated": not no_chart,
        "limits": ["SUPPORTED means an evidence-based threat scenario with initial access modeled; it does not mean exploitation was demonstrated.",
                   "CONDITIONAL threats have explicit unresolved preconditions and are not confirmed attacks.",
                   "DEFERRED and EXCLUDED candidates are outside the retained threat table; exclusions reflect this evidence/model, not universal impossibility.",
                   "No firewall permission, trust relation or hosting association is converted into a new business data flow.",
                   "No path or risk calculation is performed in Task 2."]
    }
    if not no_chart:
        summary["matplotlib_version"] = generate_chart(rows, output / "stride_heatmap.png")
    write_json(output / "stride_summary.json", summary)
    return summary


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input", type=Path, default=ROOT / "data" / "network.json")
    p.add_argument("--loader-output", type=Path, default=ROOT / "output" / "loader")
    p.add_argument("--output", type=Path, default=ROOT / "output" / "stride")
    p.add_argument("--rules", type=Path, default=ROOT / "data" / "stride_cve_rules.json")
    p.add_argument("--no-chart", action="store_true", help="Skip optional heatmap (no third-party dependency)")
    args = p.parse_args(argv)
    try:
        summary = run(args.input, args.loader_output, args.output, args.rules, args.no_chart)
    except (OSError, ValueError, KeyError, TypeError, ImportError) as exc:
        p.exit(2, f"STRIDE failed: {exc}\n")
    print(json.dumps({"elements_reviewed": summary["elements_reviewed"], "candidates": summary["candidates"], "retained_threats": summary["retained_threats"], "by_feasibility": summary["by_feasibility"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
