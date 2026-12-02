#!/usr/bin/env python3
"""Visual outputs for the HW3 system model.

This module is intentionally separate from loader.py. It reads the CSV artifacts
created by the loader and uses the same parsed network model to generate PNGs.
The CSV files remain the authoritative machine-readable outputs; PNGs are for
inspection and reporting.

Dependency: matplotlib (install in the active virtual environment with
    python -m pip install matplotlib
)
"""

from __future__ import annotations

import csv
import json
from collections import defaultdict
from pathlib import Path
from typing import Any


ZONE_ORDER = ["internet", "dmz", "corp-lan", "server-lan", "db-zone", "dev-lan", "mgmt"]
CONTEXT_CODES = {
    "NO_LINK_OR_ALLOW": 0,
    "FIREWALL_ONLY": 1,
    "DECLARED_FLOW_WITHOUT_FIREWALL_ALLOW": 2,
    "DECLARED_FLOW_BUT_REQUIRED_PORT_NOT_ALLOWED": 3,
    "DECLARED_FLOW_FIREWALL_ALLOWED": 4,
}
CONTEXT_LABELS = [
    "No declared flow / no firewall allow",
    "Firewall allow only",
    "Declared flow without firewall allow",
    "Declared flow; required port not allowed",
    "Declared flow and firewall allowed",
]


def _read_csv(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise FileNotFoundError(f"Required CSV output not found: {path}")
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def _read_matrix(path: Path, numeric: bool = True) -> tuple[list[str], list[list[Any]]]:
    rows = _read_csv(path)
    if not rows:
        return [], []
    columns = [key for key in rows[0].keys() if key != "source"]
    matrix: list[list[Any]] = []
    for row in rows:
        values: list[Any] = []
        for column in columns:
            raw = row[column]
            if numeric:
                try:
                    values.append(int(raw))
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"Non-numeric value in {path.name}, cell {row['source']} -> {column}: {raw}") from exc
            else:
                values.append(raw)
        matrix.append(values)
    return columns, matrix


def _prepare_matplotlib():
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.colors import BoundaryNorm, ListedColormap
        from matplotlib.patches import FancyArrowPatch, Patch
    except ImportError as exc:
        raise ImportError(
            "Matplotlib is not installed in the active Python environment. "
            "Install it with: python -m pip install matplotlib"
        ) from exc
    return matplotlib, plt, BoundaryNorm, ListedColormap, FancyArrowPatch, Patch


def _plot_binary_matrix(
    plt,
    matrix: list[list[int]],
    labels: list[str],
    title: str,
    subtitle: str,
    colorbar_label: str,
    output_path: Path,
) -> None:
    fig, ax = plt.subplots(figsize=(13.5, 11.5), constrained_layout=True)
    image = ax.imshow(matrix, interpolation="nearest", aspect="auto", cmap="Blues", vmin=0, vmax=1)
    ax.set_title(title, fontsize=15, fontweight="bold", pad=18)
    ax.text(0.5, 1.01, subtitle, transform=ax.transAxes, ha="center", va="bottom", fontsize=9)
    ax.set_xlabel("Destination", fontsize=10)
    ax.set_ylabel("Source", fontsize=10)
    ax.set_xticks(range(len(labels)), labels=labels, rotation=65, ha="right", fontsize=7)
    ax.set_yticks(range(len(labels)), labels=labels, fontsize=7)
    ax.set_xticks([x - 0.5 for x in range(1, len(labels))], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(labels))], minor=True)
    ax.grid(which="minor", color="#D9DDE3", linewidth=0.45)
    ax.tick_params(which="minor", bottom=False, left=False)
    colorbar = fig.colorbar(image, ax=ax, fraction=0.035, pad=0.025, ticks=[0, 1])
    colorbar.ax.set_yticklabels(["No", "Yes"])
    colorbar.set_label(colorbar_label)
    fig.savefig(output_path, dpi=190, bbox_inches="tight")
    plt.close(fig)


def _plot_context_matrix(
    plt,
    BoundaryNorm,
    ListedColormap,
    matrix: list[list[str]],
    labels: list[str],
    output_path: Path,
) -> None:
    encoded = [[CONTEXT_CODES.get(value, 0) for value in row] for row in matrix]
    cmap = ListedColormap(["#F2F4F7", "#8CB8D9", "#E8C46A", "#D98B83", "#4E9B75"])
    norm = BoundaryNorm([-0.5, 0.5, 1.5, 2.5, 3.5, 4.5], cmap.N)
    fig, ax = plt.subplots(figsize=(14, 11.5), constrained_layout=True)
    image = ax.imshow(encoded, interpolation="nearest", aspect="auto", cmap=cmap, norm=norm)
    ax.set_title("Reachability Context Matrix", fontsize=15, fontweight="bold", pad=18)
    ax.text(
        0.5, 1.01,
        "Firewall permissions and declared business data flows are shown as separate facts",
        transform=ax.transAxes, ha="center", va="bottom", fontsize=9,
    )
    ax.set_xlabel("Destination")
    ax.set_ylabel("Source")
    ax.set_xticks(range(len(labels)), labels=labels, rotation=65, ha="right", fontsize=7)
    ax.set_yticks(range(len(labels)), labels=labels, fontsize=7)
    ax.set_xticks([x - 0.5 for x in range(1, len(labels))], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(labels))], minor=True)
    ax.grid(which="minor", color="#D9DDE3", linewidth=0.45)
    ax.tick_params(which="minor", bottom=False, left=False)
    colorbar = fig.colorbar(image, ax=ax, fraction=0.035, pad=0.025, ticks=range(5))
    colorbar.ax.set_yticklabels(["None", "Firewall only", "Flow, no allow", "Port not allowed", "Flow + allow"])
    colorbar.set_label("Pair status (see README for full definitions)")
    fig.savefig(output_path, dpi=190, bbox_inches="tight")
    plt.close(fig)


def _plot_zone_connectivity(plt, expanded_rows: list[dict[str, str]], zones: list[str], output_path: Path) -> None:
    # Count unique directed endpoint pairs, not rule-port entries. This prevents
    # a host pair allowed on several ports from being counted several times.
    pairs_by_zone: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
    for row in expanded_rows:
        if row.get("action", "").lower() != "allow":
            continue
        pair = (row["src"], row["dst"])
        pairs_by_zone[(row["src_zone"], row["dst_zone"])].add(pair)
    matrix = [
        [len(pairs_by_zone.get((src_zone, dst_zone), set())) for dst_zone in zones]
        for src_zone in zones
    ]
    fig, ax = plt.subplots(figsize=(10.5, 8.5), constrained_layout=True)
    image = ax.imshow(matrix, cmap="YlGnBu", interpolation="nearest")
    ax.set_title("Firewall Connectivity by Zone", fontsize=15, fontweight="bold", pad=18)
    ax.text(
        0.5, 1.01,
        "Cell value = unique directed source/destination endpoint pairs with at least one allowed port",
        transform=ax.transAxes, ha="center", va="bottom", fontsize=8.5,
    )
    ax.set_xlabel("Destination zone")
    ax.set_ylabel("Source zone")
    ax.set_xticks(range(len(zones)), labels=zones, rotation=35, ha="right")
    ax.set_yticks(range(len(zones)), labels=zones)
    for i, row in enumerate(matrix):
        for j, value in enumerate(row):
            ax.text(j, i, str(value), ha="center", va="center", fontsize=9,
                    color="white" if value > max(max(r) for r in matrix) * 0.55 else "#20242A")
    fig.colorbar(image, ax=ax, label="Unique directed host pairs")
    fig.savefig(output_path, dpi=190, bbox_inches="tight")
    plt.close(fig)


def _plot_declared_flows(plt, FancyArrowPatch, data: dict[str, Any], output_path: Path) -> dict[str, int]:
    network = data["network"]
    hosts = {host["id"]: host for host in network["hosts"]}
    flows = network["data_flows"]

    def endpoint_zone(endpoint: str) -> str:
        return hosts[endpoint]["zone"] if endpoint in hosts else "internet"

    participating = sorted({endpoint for flow in flows for endpoint in (flow["src"], flow["dst"])})
    by_zone: dict[str, list[str]] = defaultdict(list)
    for endpoint in participating:
        by_zone[endpoint_zone(endpoint)].append(endpoint)

    zone_order = [zone["id"] for zone in network["zones"]]
    if "internet" not in zone_order:
        zone_order.insert(0, "internet")
    zone_order = [zone for zone in ZONE_ORDER if zone in zone_order] + [z for z in zone_order if z not in ZONE_ORDER]

    x_positions = {zone: float(index) for index, zone in enumerate(zone_order)}
    positions: dict[str, tuple[float, float]] = {}
    for zone in zone_order:
        endpoints = sorted(by_zone.get(zone, []))
        if not endpoints:
            continue
        for index, endpoint in enumerate(endpoints):
            y = (len(endpoints) - 1) / 2 - index
            positions[endpoint] = (x_positions[zone], y)

    fig_width = max(13, len(zone_order) * 2.0)
    fig, ax = plt.subplots(figsize=(fig_width, 10.5), constrained_layout=False)
    fig.subplots_adjust(left=0.055, right=0.985, top=0.86, bottom=0.28)
    ax.set_title("Declared Business Data Flows", fontsize=15, fontweight="bold", pad=18)
    ax.text(
        0.5, 1.015,
        "Only network.data_flows entries are drawn; this is not a firewall reachability graph",
        transform=ax.transAxes, ha="center", va="bottom", fontsize=9,
    )

    # Keep only flow IDs on the arrows. Full details are listed in a key below,
    # preventing labels from colliding around the database and backup hosts.
    for flow_index, flow in enumerate(flows):
        src, dst = flow["src"], flow["dst"]
        if src not in positions or dst not in positions:
            continue
        rad = 0.07 if flow_index % 2 == 0 else -0.07
        arrow = FancyArrowPatch(
            positions[src], positions[dst],
            arrowstyle="-|>", mutation_scale=11, linewidth=1.15,
            color="#3D5368", alpha=0.82,
            connectionstyle=f"arc3,rad={rad}", shrinkA=14, shrinkB=14,
            zorder=1,
        )
        ax.add_patch(arrow)
        x_mid = (positions[src][0] + positions[dst][0]) / 2
        y_mid = (positions[src][1] + positions[dst][1]) / 2
        # A small deterministic offset separates labels for adjacent edges.
        offset = ((flow_index % 3) - 1) * 0.20
        ax.text(
            x_mid, y_mid + offset, flow["id"], fontsize=7.2, fontweight="bold",
            ha="center", va="center", zorder=3,
            bbox={"boxstyle": "round,pad=0.18", "facecolor": "white", "edgecolor": "#D7DCE2", "alpha": 0.96},
        )

    for endpoint, (x, y) in positions.items():
        if endpoint in hosts:
            host = hosts[endpoint]
            label = f"{endpoint}\n{host['name']}"
            marker, face, edge = "o", "#DCEAF7", "#365C7D"
        else:
            label = endpoint.replace("ext-", "").replace("-", " ").title() + "\n(external)"
            marker, face, edge = "s", "#FCE4D6", "#A84F2C"
        ax.scatter([x], [y], s=1150 if marker == "o" else 1250, marker=marker,
                   facecolor=face, edgecolor=edge, linewidth=1.3, zorder=4)
        ax.text(x, y, label, ha="center", va="center", fontsize=7.1, zorder=5)

    ax.set_xticks([x_positions[zone] for zone in zone_order], labels=zone_order, fontsize=8)
    ax.set_xlabel("Zone (external entities are placed in the Internet column)")
    ax.set_yticks([])
    ax.set_xlim(-0.65, len(zone_order) - 0.35)
    max_y = max((abs(y) for _, y in positions.values()), default=1)
    ax.set_ylim(-max_y - 1.0, max_y + 1.0)
    ax.grid(axis="x", linestyle="--", linewidth=0.5, alpha=0.35)
    for spine in ("top", "right", "left"):
        ax.spines[spine].set_visible(False)

    flow_key = [
        f"{flow['id']}: {flow['src']} -> {flow['dst']} | {flow['protocol']} | {flow['data']}"
        for flow in flows
    ]
    left_key = "\n".join(flow_key[::2])
    right_key = "\n".join(flow_key[1::2])
    fig.text(0.055, 0.035, left_key, ha="left", va="bottom", fontsize=7.0, family="monospace")
    fig.text(0.53, 0.035, right_key, ha="left", va="bottom", fontsize=7.0, family="monospace")
    fig.savefig(output_path, dpi=190, bbox_inches="tight")
    plt.close(fig)
    return {"nodes": len(positions), "flows": len(flows)}


def _plot_zone_topology(plt, FancyArrowPatch, expanded_rows: list[dict[str, str]], data: dict[str, Any], output_path: Path) -> dict[str, int]:
    """Draw an aggregated directed topology between zones, not individual hosts."""
    zones = [zone["id"] for zone in data["network"]["zones"]]
    if "internet" not in zones:
        zones.insert(0, "internet")
    zones = [zone for zone in ZONE_ORDER if zone in zones] + [zone for zone in zones if zone not in ZONE_ORDER]
    host_counts = defaultdict(int)
    for host in data["network"]["hosts"]:
        host_counts[host["zone"]] += 1
    pairs: dict[tuple[str, str], set[tuple[str, str]]] = defaultdict(set)
    for row in expanded_rows:
        if row.get("action", "").lower() == "allow" and row["src_zone"] != row["dst_zone"]:
            pairs[(row["src_zone"], row["dst_zone"])].add((row["src"], row["dst"]))

    positions = {
        "internet": (0.0, 0.0),
        "dmz": (2.1, 0.0),
        "corp-lan": (4.2, 1.45),
        "dev-lan": (4.2, -1.45),
        "server-lan": (6.4, 0.55),
        "mgmt": (8.6, 1.5),
        "db-zone": (8.6, -0.8),
    }
    fig, ax = plt.subplots(figsize=(14, 10.5), constrained_layout=False)
    fig.subplots_adjust(left=0.045, right=0.985, top=0.85, bottom=0.26)
    ax.set_title("Aggregated Firewall Topology by Zone", fontsize=15, fontweight="bold", pad=18)
    ax.text(
        0.5, 1.015,
        "Directed arrows represent inter-zone firewall allows; thicker arrows indicate more unique host pairs",
        transform=ax.transAxes, ha="center", va="bottom", fontsize=9,
    )

    edge_items = sorted(pairs.items())
    max_count = max((len(pair_set) for _, pair_set in edge_items), default=1)
    for idx, ((src_zone, dst_zone), pair_set) in enumerate(edge_items):
        if src_zone not in positions or dst_zone not in positions:
            continue
        src_pos, dst_pos = positions[src_zone], positions[dst_zone]
        rad = 0.16 if idx % 2 == 0 else -0.16
        width = 0.85 + 2.4 * (len(pair_set) / max_count)
        edge = FancyArrowPatch(
            src_pos, dst_pos, arrowstyle="-|>", mutation_scale=13,
            linewidth=width, color="#526C82", alpha=0.68,
            connectionstyle=f"arc3,rad={rad}", shrinkA=36, shrinkB=36, zorder=1,
        )
        ax.add_patch(edge)

    for zone in zones:
        x, y = positions[zone]
        count = host_counts.get(zone, 0)
        label = f"{zone}\n{count} hosts" if zone != "internet" else "internet\nexternal"
        ax.scatter([x], [y], s=2600, marker="o", facecolor="#E8EFF5" if zone != "internet" else "#FCE4D6",
                   edgecolor="#365C7D" if zone != "internet" else "#A84F2C", linewidth=1.5, zorder=4)
        ax.text(x, y, label, ha="center", va="center", fontsize=9, fontweight="semibold", zorder=5)

    ax.set_xlim(-1.3, 10.1)
    ax.set_ylim(-2.6, 2.6)
    ax.axis("off")

    edge_key = [
        f"{src} -> {dst}: {len(pair_set)} unique host pair(s)"
        for (src, dst), pair_set in edge_items
    ]
    left_key = "\n".join(edge_key[::2])
    right_key = "\n".join(edge_key[1::2])
    fig.text(0.055, 0.035, left_key, ha="left", va="bottom", fontsize=7.1, family="monospace")
    fig.text(0.53, 0.035, right_key, ha="left", va="bottom", fontsize=7.1, family="monospace")
    fig.savefig(output_path, dpi=190, bbox_inches="tight")
    plt.close(fig)
    return {"zones": len(zones), "directed_inter_zone_zone_pairs": len(pairs)}

def _plot_trust_relations(plt, FancyArrowPatch, data: dict[str, Any], output_path: Path) -> dict[str, int]:
    network = data["network"]
    hosts = {host["id"]: host for host in network["hosts"]}
    trusts = network["trust_relations"]
    zones = [zone["id"] for zone in network["zones"]]
    zone_index = {zone: index for index, zone in enumerate(zones)}
    participating = sorted({host_id for item in trusts for host_id in (item["from_host"], item["to_host"])})
    by_zone: dict[str, list[str]] = defaultdict(list)
    for host_id in participating:
        by_zone[hosts[host_id]["zone"]].append(host_id)
    positions: dict[str, tuple[float, float]] = {}
    for zone, items in by_zone.items():
        items = sorted(items)
        for idx, host_id in enumerate(items):
            positions[host_id] = (float(zone_index[zone]), (len(items) - 1) / 2 - idx)

    fig, ax = plt.subplots(figsize=(14, 10.5), constrained_layout=False)
    fig.subplots_adjust(left=0.055, right=0.985, top=0.86, bottom=0.27)
    ax.set_title("Declared Trust Relationships", fontsize=15, fontweight="bold", pad=18)
    ax.text(
        0.5, 1.015,
        "Credential/privilege relationships from network.trust_relations; not network connectivity",
        transform=ax.transAxes, ha="center", va="bottom", fontsize=9,
    )
    for index, trust in enumerate(trusts):
        src, dst = trust["from_host"], trust["to_host"]
        rad = 0.12 if index % 2 == 0 else -0.12
        arrow = FancyArrowPatch(
            positions[src], positions[dst], arrowstyle="-|>", mutation_scale=12,
            linewidth=1.4, linestyle="--", color="#7651A8", alpha=0.85,
            connectionstyle=f"arc3,rad={rad}", shrinkA=15, shrinkB=15, zorder=1,
        )
        ax.add_patch(arrow)
        x_mid = (positions[src][0] + positions[dst][0]) / 2
        y_mid = (positions[src][1] + positions[dst][1]) / 2 + (0.16 if index % 2 == 0 else -0.16)
        ax.text(x_mid, y_mid, trust["id"], ha="center", va="center", fontsize=7.2, fontweight="bold",
                bbox={"boxstyle": "round,pad=0.16", "facecolor": "white", "edgecolor": "#D9D1E6", "alpha": 0.96},
                zorder=3)

    for host_id, (x, y) in positions.items():
        host = hosts[host_id]
        ax.scatter([x], [y], s=1000, marker="o", facecolor="#EEE7F7", edgecolor="#7651A8", linewidth=1.2, zorder=4)
        ax.text(x, y, f"{host_id}\n{host['name']}", ha="center", va="center", fontsize=7, zorder=5)
    ax.set_xticks(range(len(zones)), labels=zones, rotation=20, ha="right", fontsize=8)
    ax.set_xlabel("Host zone")
    ax.set_yticks([])
    ax.set_xlim(-0.7, len(zones) - 0.3)
    max_y = max((abs(y) for _, y in positions.values()), default=1)
    ax.set_ylim(-max_y - 0.8, max_y + 0.8)
    ax.grid(axis="x", linestyle="--", linewidth=0.5, alpha=0.35)
    for spine in ("top", "right", "left"):
        ax.spines[spine].set_visible(False)

    trust_key = [
        f"{item['id']}: {item['from_host']} -> {item['to_host']} | {item['type']} | grants {item['grants']}"
        + (f" | requires {item['requires']}" if item.get("requires") else "")
        for item in trusts
    ]
    left_key = "\n".join(trust_key[::2])
    right_key = "\n".join(trust_key[1::2])
    fig.text(0.055, 0.035, left_key, ha="left", va="bottom", fontsize=6.9, family="monospace")
    fig.text(0.53, 0.035, right_key, ha="left", va="bottom", fontsize=6.9, family="monospace")
    fig.savefig(output_path, dpi=190, bbox_inches="tight")
    plt.close(fig)
    return {"nodes": len(positions), "trust_relations": len(trusts)}

def generate_visualizations(data: dict[str, Any], output_dir: Path) -> dict[str, Any]:
    """Generate PNG visualizations from the loader's already-exported CSV files.

    The CSVs are the source of truth for matrices. This function only visualizes
    those outputs and does not recalculate firewall reachability.
    """
    _matplotlib, plt, BoundaryNorm, ListedColormap, FancyArrowPatch, _Patch = _prepare_matplotlib()
    visualization_dir = output_dir / "visualizations"
    visualization_dir.mkdir(parents=True, exist_ok=True)

    generated: list[str] = []
    warnings: list[str] = []

    def run_chart(name: str, function, *args) -> None:
        target = visualization_dir / name
        try:
            function(*args, target)
            if target.is_file() and target.stat().st_size > 0:
                generated.append(str(target))
            else:
                warnings.append(f"{name}: chart function did not produce a non-empty PNG")
        except Exception as exc:  # Keep the loader's analytical outputs even if one chart fails.
            warnings.append(f"{name}: {type(exc).__name__}: {exc}")

    firewall_labels, firewall_matrix = _read_matrix(output_dir / "reachability_matrix.csv", numeric=True)
    declared_labels, declared_matrix = _read_matrix(output_dir / "declared_data_flow_matrix.csv", numeric=True)
    transitive_labels, transitive_matrix = _read_matrix(output_dir / "reachability_transitive_matrix.csv", numeric=True)
    context_labels, context_matrix = _read_matrix(output_dir / "reachability_context_matrix.csv", numeric=False)

    if firewall_labels != declared_labels or firewall_labels != transitive_labels or firewall_labels != context_labels:
        raise ValueError("Reachability CSV matrices do not have identical source/destination labels")

    run_chart(
        "firewall_reachability_matrix.png", _plot_binary_matrix, plt, firewall_matrix,
        firewall_labels, "Direct Firewall Reachability Matrix",
        "1 = at least one directed source/destination pair has an explicitly allowed port",
        "Firewall permission", 
    )
    run_chart(
        "declared_data_flow_matrix.png", _plot_binary_matrix, plt, declared_matrix,
        declared_labels, "Declared Business Data Flow Matrix",
        "1 = a directed data flow is explicitly listed in network.data_flows",
        "Declared data flow", 
    )
    run_chart(
        "transitive_firewall_reachability_matrix.png", _plot_binary_matrix, plt, transitive_matrix,
        transitive_labels, "Transitive Firewall Reachability Matrix",
        "Topological closure over direct firewall-permitted host pairs; not an exploit/attack graph",
        "Transitively reachable (topological approximation)", 
    )
    run_chart(
        "reachability_context_matrix.png", _plot_context_matrix, plt, BoundaryNorm,
        ListedColormap, context_matrix, context_labels,
    )

    expanded_rows = _read_csv(output_dir / "expanded_firewall_rules.csv")
    zones = [zone["id"] for zone in data["network"]["zones"]]
    if "internet" not in zones:
        zones.insert(0, "internet")
    zones = [zone for zone in ZONE_ORDER if zone in zones] + [zone for zone in zones if zone not in ZONE_ORDER]
    run_chart("zone_firewall_connectivity.png", _plot_zone_connectivity, plt, expanded_rows, zones)
    run_chart("zone_firewall_topology.png", _plot_zone_topology, plt, FancyArrowPatch, expanded_rows, data)
    run_chart("declared_data_flows_graph.png", _plot_declared_flows, plt, FancyArrowPatch, data)
    run_chart("trust_relations_graph.png", _plot_trust_relations, plt, FancyArrowPatch, data)

    summary = {
        "generated": len(generated) > 0,
        "visualization_directory": str(visualization_dir),
        "generated_png_count": len(generated),
        "files": generated,
        "warnings": warnings,
        "notes": [
            "PNG visualizations are presentation artifacts; the CSV matrices remain the machine-readable source of truth.",
            "Firewall reachability is derived from expanded firewall rules, not from declared business data flows.",
            "Declared data-flow visualization includes only network.data_flows entries.",
            "Zone firewall connectivity counts unique directed endpoint pairs, not individual ports or rule rows.",
            "Transitive reachability is a topological closure and does not establish exploit feasibility.",
            "Trust relationships are visualized separately from network connectivity and business data flows.",
        ],
    }
    with (visualization_dir / "visualization_summary.json").open("w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return summary
