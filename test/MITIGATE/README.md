# MITIGATE tests

Run from the repository root:

```bash
python -m unittest discover -s test/MITIGATE -p "test_*.py" -v
```

The suite verifies cost consistency, 30%/60% budgets, exact-host/CVE patch matching, firewall selector matching, trust and misconfiguration effects, M14 time/likelihood scaling, M18 detection-only semantics, arbitrary subset application, greedy and exact budget compliance, exact-search behavior, critical edge/vulnerability path counts, Task 2 threat treatment, and CVSS-versus-path relevance.

The tests require `data/network.json` and the Step 4 output `output/attack_graph/attack_graph.json`. Tests that inspect Task 2 or the CVSS comparison require their respective CSV inputs.
