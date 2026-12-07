# Automated Threat Modeling — Security Governance (HW3)

This repository implements an automated threat modeling pipeline for the **ACME Retail Ltd** enterprise network (`data/network.json`), covering system modeling, STRIDE threat elicitation, mapping to MITRE ATT&CK / CAPEC / CWE, attack graph generation, and budget-constrained mitigation selection.

---

## Repository Structure

```text
.
├── data/
│   ├── network.json             # Input network topology, hosts, CVEs, trust relations, and mitigations
│   ├── enterprise-attack.json   # Pinned MITRE ATT&CK Enterprise STIX 2.1 bundle (v20.1)
│   ├── capec_latest.xml         # Pinned MITRE CAPEC catalog (v3.9)
│   └── nvd_cache.json           # Local cache of NVD API v2.0 CVE-to-CWE lookups
├── script/
│   └── mapper.py                # Task 3: CVE -> CWE -> CAPEC -> ATT&CK -> STRIDE mapper
├── test/
│   └── test_mapper.py           # Sanity checks and malformed-input validation tests
├── output/
│   ├── mapping_table.csv        # Generated vulnerability-to-ATT&CK mapping table
│   └── attack_tactic_heatmap.png# ATT&CK Enterprise tactic frequency heatmap
├── requirements.txt             # Python dependencies
└── README.md
```

---

## Setup & Installation

1. **Create and activate a Python virtual environment (recommended):**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

2. **Install required dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

---

## Running the Scripts

### Task 3: Vulnerability & Attack Library Mapper (`MAPPER`)
Run the mapper from the project root directory:
```bash
python3 script/mapper.py
```
*(Optional)* You can specify a custom input network file using the `--network` flag:
```bash
python3 script/mapper.py --network data/network.json
```

**Note on NVD Rate Limits:** On the first run (if `data/nvd_cache.json` is not present), the script queries the public NVD REST API v2.0 respecting the 5 requests / 30 seconds rate limit (~6.5s delay per uncached CVE). Subsequent runs read directly from `data/nvd_cache.json` and complete in ~1 second.

### Running Sanity & Validation Tests
Execute the test suite from the project root to validate malformed input handling and verify output integrity:
```bash
python3 -m unittest discover -s test -v
```
#To run the specified test for sanity check, run this command:
```bash
python3 test/mapper/test_mapper.py -v
```

---

## Expected Output

### 1. Console Output (`script/mapper.py`)
Running `mapper.py` prints dataset version pinning details, mapping coverage statistics, and output file locations:
```text
[*] Loading network model from: .../data/network.json
[+] Loaded ATT&CK Enterprise (v20.1): 706 active techniques.
[+] Loaded CAPEC catalog (v3.9): 558 attack patterns.

=== MAPPING SUMMARY ===
Pinned Dataset Versions: ATT&CK Enterprise v20.1 | CAPEC v3.9
Successfully mapped CVEs: 19/22 (86.4%)
Mapping table saved to: .../output/mapping_table.csv
Heatmap saved to: .../output/attack_tactic_heatmap.png
```
*(Exact percentage depends on whether `CWE_PARENT_FALLBACK` and `MANUAL_CVE_CWE_OVERRIDE` are enabled; all 22 CVEs and 2 misconfigurations are always retained in the output).*

### 2. Generated Artifacts in `output/`
* **`output/mapping_table.csv`**: A 24-row CSV table (22 unique CVEs + 2 non-CVE misconfigurations `MC1`, `MC2`) with columns: `ID`, `Type`, `Hosts`, `CWE`, `CAPEC`, `ATTACK_Techniques`, `ATTACK_Tactics`, `STRIDE`, and `Status`. Unmapped entries are explicitly preserved with the exact hop where resolution stopped (`Unmapped at Hop 1/2/3`).
* **`output/attack_tactic_heatmap.png`**: A high-resolution heatmap displaying the distribution of mapped ATT&CK technique instances across the 14 canonical Enterprise tactics (*Reconnaissance* through *Impact*).

### 3. Test Suite Output (`test/test_mapper.py`)
```text
test_01_missing_network_file_raises_error ... ok
test_02_malformed_json_syntax_raises_error ... ok
test_03_missing_required_schema_keys_raises_error ... ok
test_04_valid_network_execution_and_outputs ... ok

----------------------------------------------------------------------
Ran 4 tests in ~1.2s

OK
```
