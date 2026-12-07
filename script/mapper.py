import argparse
import json
import os
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

# ==========================================
# CONFIGURATION & PATH RESOLUTION
# ==========================================
# script/mapper/mapper.py -> parent is script/mapper -> parent is script -> parent is project root
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
MAPPER_DATA_DIR = os.path.join(DATA_DIR, "mapper")
OUTPUT_DIR = os.path.join(BASE_DIR, "output", "mapper")


os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(MAPPER_DATA_DIR, exist_ok=True)
os.makedirs(OUTPUT_DIR, exist_ok=True)

DEFAULT_NETWORK_FILE = os.path.join(DATA_DIR, "network.json")
ATTACK_FILE = os.path.join(MAPPER_DATA_DIR, "enterprise-attack.json")
CAPEC_FILE = os.path.join(MAPPER_DATA_DIR, "capec_latest.xml")
NVD_CACHE_FILE = os.path.join(MAPPER_DATA_DIR, "nvd_cache.json")

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
CAPEC_URL = "https://capec.mitre.org/data/xml/capec_latest.xml"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="

# Canonical 14 MITRE ATT&CK Enterprise tactics (Reconnaissance through Impact)
ATTACK_TACTICS_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution",
    "persistence", "privilege-escalation", "defense-evasion", "credential-access",
    "discovery", "lateral-movement", "collection", "command-and-control",
    "exfiltration", "impact"
]
CANONICAL_TACTICS_SET = set(ATTACK_TACTICS_ORDER)

# Deterministic mapping rule: ATT&CK Tactic -> STRIDE Category
TACTIC_TO_STRIDE = {
    "reconnaissance": "Information Disclosure",
    "resource-development": "Tampering",
    "initial-access": "Elevation of Privilege / Spoofing",
    "execution": "Elevation of Privilege",
    "persistence": "Tampering / Elevation of Privilege",
    "privilege-escalation": "Elevation of Privilege",
    "defense-evasion": "Tampering / Repudiation",
    "credential-access": "Spoofing / Information Disclosure",
    "discovery": "Information Disclosure",
    "lateral-movement": "Elevation of Privilege",
    "collection": "Information Disclosure",
    "command-and-control": "Elevation of Privilege",
    "exfiltration": "Information Disclosure",
    "impact": "Denial of Service / Tampering"
}

# CWE parent fallback for leaf CWEs whose CAPEC entries link to the parent weakness
CWE_PARENT_FALLBACK = {
    "CWE-787": "CWE-119",  # Out-of-bounds Write -> Memory Buffer Restriction
    "CWE-416": "CWE-119",  # Use After Free -> Memory Buffer Restriction
    "CWE-78":  "CWE-94",   # OS Command Injection -> Code Injection
    "CWE-917": "CWE-94",   # Expression Language Injection -> Code Injection
    "CWE-502": "CWE-94",   # Deserialization of Untrusted Data -> Code Injection
    "CWE-330": "CWE-287",  # Insufficient Randomness -> Improper Authentication
}

# Manual override for historical CVEs lacking a CWE entry in NVD (e.g., vsftpd backdoor)
MANUAL_CVE_CWE_OVERRIDE = {
    "CVE-2011-2523": ["CWE-94"]
}


# ==========================================
# 1. DOWNLOAD & PARSE OFFICIAL DATASETS
# ==========================================
def download_datasets():
    """Download ATT&CK Enterprise STIX 2.1 bundle and CAPEC XML catalog if not cached."""
    if not os.path.exists(ATTACK_FILE):
        print("[*] Downloading MITRE ATT&CK Enterprise bundle (STIX 2.1)...")
        urllib.request.urlretrieve(ATTACK_URL, ATTACK_FILE)
    if not os.path.exists(CAPEC_FILE):
        print("[*] Downloading MITRE CAPEC XML catalog...")
        urllib.request.urlretrieve(CAPEC_URL, CAPEC_FILE)


def load_attack_bundle(filepath):
    """Parse the ATT&CK STIX 2.1 JSON bundle and return active techniques and version."""
    with open(filepath, "r", encoding="utf-8") as f:
        bundle = json.load(f)

    version = "unknown"
    techniques = {}
    for obj in bundle.get("objects", []):
        if obj.get("type") == "x-mitre-collection":
            version = obj.get("x_mitre_version", version)
        elif (
            obj.get("type") == "attack-pattern"
            and not obj.get("revoked")
            and not obj.get("x_mitre_deprecated")
        ):
            ext_refs = obj.get("external_references", [])
            tech_id = next(
                (r["external_id"] for r in ext_refs if r.get("source_name") == "mitre-attack"),
                None
            )
            if tech_id:
                all_phases = [
                    p["phase_name"]
                    for p in obj.get("kill_chain_phases", [])
                    if p.get("kill_chain_name") == "mitre-attack"
                ]
                canonical_tactics = [p for p in all_phases if p in CANONICAL_TACTICS_SET]
                techniques[tech_id] = {
                    "id": tech_id,
                    "name": obj.get("name"),
                    "tactics": canonical_tactics if canonical_tactics else all_phases
                }
    print(f"[+] Loaded ATT&CK Enterprise (v{version}): {len(techniques)} active techniques.")
    return techniques, version


def load_capec_catalog(filepath):
    """Parse CAPEC XML and build CWE->CAPEC and CAPEC->ATT&CK cross-reference maps."""
    tree = ET.parse(filepath)
    root = tree.getroot()
    ns = {"capec": "http://capec.mitre.org/capec-3"}

    capec_version = root.attrib.get("Version", "unknown")
    cwe_to_capec = {}
    capec_to_attack = {}
    capec_names = {}

    for ap in root.findall(".//capec:Attack_Pattern", ns):
        if ap.attrib.get("Status") in ["Deprecated", "Obsolete"]:
            continue
        capec_id = f"CAPEC-{ap.attrib['ID']}"
        capec_names[capec_id] = ap.attrib.get("Name", "")

        for rw in ap.findall(".//capec:Related_Weakness", ns):
            cwe_id = f"CWE-{rw.attrib['CWE_ID']}"
            cwe_to_capec.setdefault(cwe_id, []).append(capec_id)

        for tm in ap.findall(".//capec:Taxonomy_Mapping", ns):
            if tm.attrib.get("Taxonomy_Name") == "ATTACK":
                entry_id = tm.find("capec:Entry_ID", ns)
                if entry_id is not None and entry_id.text:
                    tech_id = f"T{entry_id.text.strip()}"
                    capec_to_attack.setdefault(capec_id, []).append(tech_id)

    print(f"[+] Loaded CAPEC catalog (v{capec_version}): {len(capec_names)} attack patterns.")
    return cwe_to_capec, capec_to_attack, capec_names, capec_version


def get_cwes_for_cve(cve_id, nvd_cache):
    """First hop (CVE -> CWE): query NVD API v2.0 with rate-limit compliance or use local cache."""
    if cve_id in MANUAL_CVE_CWE_OVERRIDE:
        return MANUAL_CVE_CWE_OVERRIDE[cve_id]
    if cve_id in nvd_cache:
        return nvd_cache[cve_id]

    req = urllib.request.Request(f"{NVD_API_URL}{cve_id}", headers={"User-Agent": "Mozilla/5.0"})
    for attempt in range(1, 4):
        print(f"[*] Querying NVD API for {cve_id} (attempt {attempt})...")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                cwes = []
                for vuln in data.get("vulnerabilities", []):
                    for w in vuln.get("cve", {}).get("weaknesses", []):
                        for desc in w.get("description", []):
                            val = desc.get("value", "")
                            if val.startswith("CWE-"):
                                cwes.append(val)
                cwes = list(dict.fromkeys(cwes))
                nvd_cache[cve_id] = cwes
                time.sleep(6.5)  # Respect NVD public API rate limit (5 req / 30s)
                return cwes
        except urllib.error.HTTPError as e:
            if e.code == 429:
                print("[!] NVD rate limit (429) hit. Waiting 32 seconds before retrying...")
                time.sleep(32)
            else:
                print(f"[!] NVD HTTP error for {cve_id}: {e}")
                break
        except Exception as e:
            print(f"[!] NVD API error for {cve_id}: {e}")
            time.sleep(6.5)
            break
    return []


# ==========================================
# 2. MAPPING ENGINE & OUTPUT GENERATION
# ==========================================
def run_mapper(network_path=DEFAULT_NETWORK_FILE):
    """Execute full CVE -> CWE -> CAPEC -> ATT&CK -> STRIDE mapping pipeline."""
    if not os.path.exists(network_path):
        raise FileNotFoundError(f"Network configuration file not found at: {network_path}")

    print(f"[*] Loading network model from: {network_path}")
    with open(network_path, "r", encoding="utf-8") as f:
        net_data = json.load(f)

    download_datasets()
    attack_techs, attack_ver = load_attack_bundle(ATTACK_FILE)
    cwe_to_capec, capec_to_attack, capec_names, capec_ver = load_capec_catalog(CAPEC_FILE)

    nvd_cache = {}
    if os.path.exists(NVD_CACHE_FILE):
        with open(NVD_CACHE_FILE, "r", encoding="utf-8") as f:
            nvd_cache = json.load(f)

    # Extract all CVEs across hosts
    cve_hosts = {}
    for host in net_data["network"]["hosts"]:
        hid = host["id"]
        for v in host.get("vulnerabilities", []):
            cve_hosts.setdefault(v["cve"], []).append(hid)

    rows = []
    tactic_counts = {t: 0 for t in ATTACK_TACTICS_ORDER}
    mapped_cves_count = 0

    for cve_id, hosts in sorted(cve_hosts.items()):
        # Hop 1: CVE -> CWE (via NVD)
        cwes = get_cwes_for_cve(cve_id, nvd_cache)
        matched_capecs = []
        used_cwes = []

        # Hop 2: CWE -> CAPEC (via CAPEC Related_Weaknesses)
        for cwe in cwes:
            if cwe in cwe_to_capec:
                matched_capecs.extend(cwe_to_capec[cwe])
                used_cwes.append(cwe)
            elif cwe in CWE_PARENT_FALLBACK and CWE_PARENT_FALLBACK[cwe] in cwe_to_capec:
                parent = CWE_PARENT_FALLBACK[cwe]
                matched_capecs.extend(cwe_to_capec[parent])
                used_cwes.append(f"{cwe} (via {parent})")

        matched_capecs = list(dict.fromkeys(matched_capecs))

        # Hop 3: CAPEC -> ATT&CK Technique & Tactic (via CAPEC Taxonomy_Mappings)
        matched_techs = []
        for cap in matched_capecs:
            for tid in capec_to_attack.get(cap, []):
                if tid in attack_techs:
                    matched_techs.append(tid)
        matched_techs = list(dict.fromkeys(matched_techs))

        if matched_techs:
            mapped_cves_count += 1
            tactics_set = []
            stride_set = []
            tech_labels = []
            for tid in matched_techs:
                t_info = attack_techs[tid]
                tech_labels.append(f"{tid}: {t_info['name']}")
                for tac in t_info["tactics"]:
                    if tac not in tactics_set:
                        tactics_set.append(tac)
                    if tac in tactic_counts:
                        tactic_counts[tac] += len(hosts)
                    s_cat = TACTIC_TO_STRIDE.get(tac, "Elevation of Privilege")
                    if s_cat not in stride_set:
                        stride_set.append(s_cat)

            rows.append({
                "ID": cve_id,
                "Type": "CVE",
                "Hosts": ", ".join(hosts),
                "CWE": ", ".join(used_cwes) if used_cwes else ", ".join(cwes),
                "CAPEC": "; ".join([f"{c} ({capec_names.get(c, '')})" for c in matched_capecs[:3]]),
                "ATTACK_Techniques": "; ".join(tech_labels),
                "ATTACK_Tactics": ", ".join(tactics_set),
                "STRIDE": " | ".join(stride_set),
                "Status": "Mapped"
            })
        else:
            # Explicitly retain and diagnose the exact hop where the mapping chain stopped
            if not cwes:
                unmapped_reason = "Unmapped at Hop 1 (No CWE assigned in NVD / NVD-CWE-noinfo)"
            elif not matched_capecs:
                unmapped_reason = f"Unmapped at Hop 2 (No CAPEC pattern linked to {', '.join(cwes)})"
            else:
                unmapped_reason = f"Unmapped at Hop 3 (CAPEC {', '.join(matched_capecs[:2])} lacks ATT&CK taxonomy link)"

            rows.append({
                "ID": cve_id,
                "Type": "CVE",
                "Hosts": ", ".join(hosts),
                "CWE": ", ".join(cwes) if cwes else "N/A",
                "CAPEC": "; ".join([f"{c} ({capec_names.get(c, '')})" for c in matched_capecs[:3]]) if matched_capecs else "None",
                "ATTACK_Techniques": "UNMAPPED",
                "ATTACK_Tactics": "UNMAPPED",
                "STRIDE": "Information Disclosure" if "CWE-200" in cwes else "Elevation of Privilege (Fallback)",
                "Status": unmapped_reason
            })

    # Persist NVD cache after queries
    with open(NVD_CACHE_FILE, "w", encoding="utf-8") as f:
        json.dump(nvd_cache, f, indent=2)

    # Explicitly handle non-CVE misconfigurations (MC1, MC2) via direct CAPEC mapping
    mc_entries = [
        ("MC1", "H12", "CWE-798", "CAPEC-70 (Try Common or Default Usernames/Passwords)", "T1078.001: Default Accounts", ["initial-access", "persistence"], "Spoofing"),
        ("MC2", "H26", "CWE-307", "CAPEC-49 (Password Brute Forcing)", "T1110.001: Password Guessing", ["credential-access"], "Spoofing")
    ]
    for mc_id, hid, cwe, cap, tech, tacs, stride in mc_entries:
        for tac in tacs:
            if tac in tactic_counts:
                tactic_counts[tac] += 1
        rows.append({
            "ID": mc_id,
            "Type": "Misconfiguration",
            "Hosts": hid,
            "CWE": cwe,
            "CAPEC": cap,
            "ATTACK_Techniques": tech,
            "ATTACK_Tactics": ", ".join(tacs),
            "STRIDE": stride,
            "Status": "Mapped (Alternative CAPEC path)"
        })

    # Save full mapping table to CSV
    df = pd.DataFrame(rows)
    csv_out = os.path.join(OUTPUT_DIR, "mapping_table.csv")
    df.to_csv(csv_out, index=False)

    total_cves = len(cve_hosts)
    pct = (mapped_cves_count / total_cves) * 100
    print("\n=== MAPPING SUMMARY ===")
    print(f"Pinned Dataset Versions: ATT&CK Enterprise v{attack_ver} | CAPEC v{capec_ver}")
    print(f"Successfully mapped CVEs: {mapped_cves_count}/{total_cves} ({pct:.1f}%)")
    print(f"Mapping table saved to: {csv_out}")

    # Generate ATT&CK Tactic Heatmap
    heatmap_df = pd.DataFrame({
        "Tactic": [t.replace("-", " ").title() for t in ATTACK_TACTICS_ORDER],
        "Technique Instances": [tactic_counts[t] for t in ATTACK_TACTICS_ORDER]
    }).set_index("Tactic")

    plt.figure(figsize=(10, 6))
    sns.heatmap(
        heatmap_df,
        annot=True,
        fmt="d",
        cmap="YlOrRd",
        cbar_kws={"label": "Mapped Technique Instances in Network"}
    )
    plt.title(f"MITRE ATT&CK Enterprise Tactic Heatmap (v{attack_ver}) - ACME Retail Ltd")
    plt.tight_layout()
    heatmap_out = os.path.join(OUTPUT_DIR, "attack_tactic_heatmap.png")
    plt.savefig(heatmap_out, dpi=300)
    print(f"Heatmap saved to: {heatmap_out}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Map network CVEs to CWE, CAPEC, ATT&CK, and STRIDE.")
    parser.add_argument(
        "--network",
        default=DEFAULT_NETWORK_FILE,
        help="Path to network.json (defaults to <project_root>/data/network.json)"
    )
    args = parser.parse_args()
    run_mapper(network_path=args.network)
