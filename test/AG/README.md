# AG tests

Run from the repository root:

```bash
python -m unittest discover -s test/AG -p "test_*.py" -v
```

The 23 tests verify privilege states, CVE exploit edges, preconditions and postconditions, service and firewall evidence, local privilege escalation, trust and supporting transitions, parallel edges, formal goals and partial data access, path risk calculations (MTAO, likelihood, impact and risk), path ranking, enumeration limits, computation metrics, and graph visualization and output generation.

The tests require Graphviz (`dot` available on PATH) and the following project inputs:

- `data/network.json`
- `data/stride_cve_rules.json`
- `output/loader/graph_model.json`
- `output/loader/data_flow_audit.csv`
- `output/stride/threat_table.csv`
- `output/mapper/mapping_table.csv`

Run LOADER, STRIDE and MAPPER first if their required outputs are missing or outdated. The output generation test uses a temporary directory, leaving the existing Task 4 outputs unchanged.

Expected result: `Ran 23 tests` and `OK`. Passing the tests verifies the checked properties of the model, not the real-world feasibility of the attack paths.
