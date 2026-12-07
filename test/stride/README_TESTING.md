# STRIDE threat elicitation tests

This suite checks that the ACME HW3 STRIDE script covers the declared DFD elements, classifies candidate threats consistently with the network model, distinguishes supported threats from conditional or unsupported candidates, and rejects inconsistent LOADER outputs.

## Expected project layout

```text
HMWK3/
├── data/
│   ├── network.json
│   └── stride_cve_rules.json
├── script/
│   ├── loader.py
│   ├── visualization.py
│   └── stride.py
├── output/
│   └── loader/
│       ├── graph_model.json
│       └── data_flow_audit.csv
└── test/
    └── stride/
        ├── README_TESTING.md
        └── test_stride.py
```

The test script resolves the project root relative to its own location. When moving the original `test/test_stride.py` to `test/stride/test_stride.py`, update the root definition to:

```python
ROOT = Path(__file__).resolve().parents[2]
```

The suite reads the reference network, the STRIDE CVE rules and the previously generated LOADER outputs. Tests that create or modify files use temporary directories instead of changing the original inputs.

## Run the tests

From the `HMWK3` project root, with the virtual environment active, first generate the LOADER outputs if they are missing or outdated:

```bash
python script/loader.py --input data/network.json --output output/loader --no-render --no-visualizations
```

Then run the STRIDE tests:

```bash
python -m unittest discover -s test/stride -p "test_*.py" -v
```

These commands work in Windows PowerShell and Unix-like shells. The suite uses Python's built-in `unittest` framework and calls STRIDE functions directly. Graphviz rendering is not needed, and the output-generation test disables the chart with `no_chart=True`. Previously generated STRIDE outputs are not required.

## What is tested

1. `test_duplicate_json_key_rejected`: JSON containing duplicate keys is rejected with a descriptive error.
2. `test_exact_dfd_coverage`: all 73 DFD elements (27 processes, 33 data stores, 10 data flows and 3 external entities) are covered by 330 candidate combinations.
3. `test_local_vulnerabilities_are_not_remote`: the six specified hosts with local vulnerabilities are not classified as directly exploitable for elevation of privilege; H20 and H21 are explicitly deferred.
4. `test_missing_ssh_services`: tampering, information disclosure and denial-of-service candidates on F5, F6 and F7 are deferred because the destination SSH services are not declared.
5. `test_no_assumption_of_tls_failure`: tampering and information disclosure candidates on HTTPS flows F1 and F9 are deferred; information disclosure on FTP flow F8 is conditional.
6. `test_only_declared_flows`: the data-flow elements match exactly the flows declared in the reference network configuration.
7. `test_output_partition_deterministic_and_read_only`: candidate counts, disjoint active and omitted threat sets, JSON output consistency and preservation of the five checked input files are verified.
8. `test_scenario_specific_direct_evidence`: H13 elevation of privilege is supported for S2 with FW12 evidence, while H04 information disclosure is supported with S1 and FW03 evidence.
9. `test_selected_threats_present`: the five selected threats (H13-E, H04-I, H17-E, H16-E and H03-S) are classified as supported and contain source URLs.
10. `test_service_matched_distinct_pairs`: the model contains 119 distinct directed endpoint pairs with matching destination services, excludes self-connections, identifies seven trust boundaries, and records the F10 crossing from server-lan to mgmt.
11. `test_stale_audit_is_rejected`: a temporary data-flow audit with a modified status is rejected as stale.
12. `test_stale_graph_is_rejected`: a temporary graph model with a removed edge is rejected as stale.
13. `test_unique_threat_ids_and_category_properties`: candidate identifiers are unique, STRIDE categories and violated properties are consistent, and descriptions, rationales and preconditions are present.
14. `test_unreachable_and_backdoor_prerequisites`: elevation-of-privilege candidates on H23, H24 and H05, and the spoofing candidate on H12, are deferred rather than assumed feasible.

## Expected results

For the supplied reference configuration and current STRIDE rules, the output-generation test checks the following distribution:

| Feasibility classification | Candidate count |
|---|---:|
| SUPPORTED | 25 |
| CONDITIONAL | 188 |
| DEFERRED | 46 |
| EXCLUDED | 71 |
| **Total** | **330** |

The retained threat table contains 213 supported or conditional candidates. The omitted table contains 117 deferred or excluded candidates. Conditional candidates are not confirmed attacks.

The expected test-suite result is:

```text
Ran 14 tests
OK
```

Execution time depends on the environment. The numerical assertions are specific to the supplied ACME reference network and the current rules; intentional changes to either may require reviewing the expected results.

A passing test suite provides evidence that the tested model-consistency and threat-classification checks behave as expected. It does not prove that every possible threat has been identified, that every vulnerability can be exploited, or that the DFD is fully balanced with the manual Level-0 diagram. The five selected threats still require manual discussion and feasibility justification in the homework report.
