# STRIDE threat elicitation tests

The suite verifies DFD coverage, threat classification, feasibility checks and consistency with the LOADER outputs. Only the threat table is exported, in CSV and JSON formats, with the six fields listed on assignment slide 7: `id`, `element`, `stride_category`, `violated_property`, `description`, `trust_boundary_crossed`. Feasibility, rationale, evidence and prerequisites remain available internally through the model, but are not exported.

## Run the tests

From the project root, generate the LOADER outputs if missing or outdated:

```bash
python script/loader.py --input data/network.json --output output/loader --no-render --no-visualizations
```

Generate the threat table:

```bash
python script/stride.py --input data/network.json --loader-output output/loader --output output/stride
```

Run the tests:

```bash
python -m unittest discover -s test/stride -p "test_*.py" -v
```

The tests use Python's built-in unittest framework. They read the original network, CVE rules and LOADER graph and flow audit. Temporary directories are used for output and invalid-input tests. Existing STRIDE outputs are not required. Graphviz and Matplotlib are not required for these tests.

## What is tested

1. `test_duplicate_json_key_rejected`: rejects duplicate JSON keys.
2. `test_exact_dfd_coverage`: verifies 73 DFD elements and 330 candidate combinations.
3. `test_local_vulnerabilities_are_not_remote`: prevents local privilege escalation candidates from being treated as directly remotely exploitable in the reference scenario.
4. `test_missing_ssh_services`: defers F5–F7 candidates because their destination SSH services are not declared.
5. `test_no_assumption_of_tls_failure`: avoids assuming HTTPS channel weaknesses and checks conditional FTP disclosure.
6. `test_only_declared_flows`: checks that no additional DFD flows are invented.
7. `test_output_partition_deterministic_and_read_only`: checks feasibility counts, separation of retained and omitted candidates, identical six-field CSV and JSON content, exactly two output files, and unchanged input files.
8. `test_scenario_specific_direct_evidence`: checks scenario and firewall evidence for H13 and H04.
9. `test_selected_threats_present`: checks that the five selected threats are supported and include source URLs.
10. `test_service_matched_distinct_pairs`: checks 119 distinct service-matched pairs, seven boundaries and the F10 boundary crossing.
11. `test_stale_audit_is_rejected`: rejects a modified LOADER flow audit.
12. `test_stale_graph_is_rejected`: rejects a modified LOADER graph.
13. `test_unique_threat_ids_and_category_properties`: verifies unique IDs, category/property consistency and required explanations.
14. `test_unreachable_and_backdoor_prerequisites`: verifies that the specified candidates with missing access or vulnerability prerequisites are deferred.

## Expected results

| Classification | Candidates |
|---|---:|
| SUPPORTED | 25 |
| CONDITIONAL | 188 |
| DEFERRED | 46 |
| EXCLUDED | 71 |
| Total | 330 |

The retained threat table contains 213 records with six fields each. The remaining 117 candidates are evaluated internally but are not exported. The terminal prints the classification counts. Only `output/stride/threat_table.csv` and `output/stride/threat_table.json` are generated; old supplementary files must be removed once when migrating from the previous version.

Expected test result:

```text
Ran 14 tests
OK
```

The numerical assertions are specific to the reference configuration and current rules. Supported does not imply a demonstrated exploit; conditional threats have unresolved prerequisites. These sanity checks do not prove exhaustive threat coverage, actual exploitability or balancing with the manually authored Level-0 DFD. The five most severe threats still require manual discussion in the final report.
