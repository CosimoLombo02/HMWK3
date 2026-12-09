# Attack Graph Legend — ACME Retail

## Graph type
Directed state-transition **MultiGraph**. Each node is identified by the exact pair `<privilege, host>`. The primary graph contains CVE vulnerability-exploit edges only.

## Nodes
| State privilege | Meaning |
|---|---|
| `none` | External attacker starting state (`INTERNET`). |
| `user` | Host-level non-administrative execution. |
| `root` | Host-level administrative privilege; Windows SYSTEM-equivalent only where explicitly stated. |
| `domain_admin` | Domain-level administrator; distinct from an OS root shell. |
| `database_user` | Database-only identity; it cannot satisfy a local OS execution prerequisite. |
| `service_identity` | Application/service identity; it does not imply host shell access. |

Initial scenario nodes have a blue border. States matching a security goal have a double red border.

## Edges
| Appearance | Meaning |
|---|---|
| Green solid arrow | `SUPPORTED`: listed vulnerability, service/port, firewall permission and modeled preconditions have supporting evidence. Not proof of live exploitability. |
| Orange dashed arrow | `CONDITIONAL`: at least one configuration, patch-state or exploit prerequisite is not independently verified. |
| Arrow direction | Source node = precondition; destination node = postcondition. |
| Multiple arrows | Different CVEs/rules between identical node pairs remain separate MultiGraph edges. |

## Supporting transitions (separate from the MultiGraph)
Trust relationships and authentication misconfigurations are listed in `supporting_transitions.csv` and `attack_graph.json`. They are not drawn as CVE edges in the primary graph; they are included only in extended risk-path analysis.

## Top-three path highlighting
The primary graph highlights the three highest-ranked pure MultiGraph paths: red = rank 1, blue = rank 2, purple = rank 3. Solid/dashed edge style continues to indicate SUPPORTED/CONDITIONAL. See `top_three_multigraph_paths.csv` for the path ranking. `top_three_risk_paths.csv` separately ranks the top three paths across the extended risk analysis.

## Risk, MTAO and ranking
`Risk = minimum transition likelihood score along path × target-host criticality`; SUPPORTED=4 and CONDITIONAL=2. Impact is host criticality 1–5. This is an ordinal prioritization score, not probability, CVSS or expected financial loss.
MTAO is estimated as the sum of per-transition time assumptions: remote exploit 2.0 h, local exploit 1.0 h, trust use 0.5 h and misconfiguration access 1.0 h. These are analyst planning assumptions because no measured attack-time observations are supplied; they are not empirical measurements.
Paths are ranked by descending risk, then ascending MTAO, then evidence confidence (SUPPORTED before CONDITIONAL), then stable identifiers. Target risk is the maximum path risk for each goal.
The script records graph-construction time, path-enumeration time and total end-to-end execution time, including Graphviz rendering.

## CVE-to-privilege assumptions
The CVE postcondition mapping is explicit in `script/attack_graph.py` (`CVE_OUTCOMES`) and repeated in every edge's `postconditions.basis`. Privilege is not inferred from the mere presence of a root account on the target.
