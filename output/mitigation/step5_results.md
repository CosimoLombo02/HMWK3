# Step 5 — Mitigation application and budget optimization

## Scope and model

MITIGATE applies preventive controls to the Step 4 path model. Patch controls remove matching (host, CVE) edges; flow controls remove transitions matching source, destination and port; trust and misconfiguration controls remove their corresponding supporting transitions. M14 increases MTAO and lowers likelihood as specified below. M18 is detection-only and has no quantified preventive risk effect in the supplied model.

Total mitigation-cost universe: **€246,700**. Budget 30%: **€74,010**. Budget 60%: **€148,020**.

## Optimization methodology

The greedy baseline repeatedly selects the control with the highest current marginal reduction in the sum of residual path-risk scores per euro spent. The exact method exhaustively evaluates all subsets of preventive controls with a quantified effect. Detection-only M18 is excluded from that risk-minimization search because the supplied model assigns it no path-feasibility or quantitative risk effect. Ties are resolved by fewer surviving paths, lower spend and fewer controls. The exact search reports the number of subsets considered and feasible under each budget in `portfolio_comparison.csv`.

The Step 4 risk model defines path risk as the path likelihood score multiplied by target-host impact. Likelihood is an ordinal evidence score (SUPPORTED=4, CONDITIONAL=2), not a calibrated probability; impact is host criticality on a 1–5 scale. MTAO is the sum of analyst-assigned mean transition-time estimates along a path (remote=2.0 h, local=1.0 h, trust=0.5 h, misconfiguration=1.0 h). MTAO is reported separately from risk; it is not itself a probability or a financial-loss measure.

The optimization objective is a decision-support sum of ordinal path-risk scores, not expected monetary loss. For each goal, target risk after mitigation is the maximum residual path risk among surviving paths. A prevented path has residual risk zero. M14 multiplies the time contributions of covered CVE exploit edges by its declared factor and divides path likelihood by that factor once per affected path; this is a scenario assumption, not empirical EDR efficacy.

## Portfolio comparison

| Budget | Method | Spent | Aggregate path risk reduction | Surviving paths | Selected controls |
|---:|---|---:|---:|---:|---|
| 30% (€74,010) | GREEDY | €12,500 | 100.0% | 0 / 254 | M17, M07, M01, M06 |
| 30% (€74,010) | EXACT | €12,500 | 100.0% | 0 / 254 | M01, M06, M07, M17 |
| 60% (€148,020) | GREEDY | €12,500 | 100.0% | 0 / 254 | M17, M07, M01, M06 |
| 60% (€148,020) | EXACT | €12,500 | 100.0% | 0 / 254 | M01, M06, M07, M17 |

## Before-and-after risk by goal

| Budget | Method | Goal | Baseline target risk | Residual target risk | Surviving paths | Budget spent |
|---:|---|---|---:|---:|---:|---:|
| 30% | GREEDY | G1 | 20.00 | 0.00 | 0 / 215 | €12,500 |
| 30% | GREEDY | G2 | 10.00 | 0.00 | 0 / 7 | €12,500 |
| 30% | GREEDY | G3 | 10.00 | 0.00 | 0 / 32 | €12,500 |
| 30% | EXACT | G1 | 20.00 | 0.00 | 0 / 215 | €12,500 |
| 30% | EXACT | G2 | 10.00 | 0.00 | 0 / 7 | €12,500 |
| 30% | EXACT | G3 | 10.00 | 0.00 | 0 / 32 | €12,500 |
| 60% | GREEDY | G1 | 20.00 | 0.00 | 0 / 215 | €12,500 |
| 60% | GREEDY | G2 | 10.00 | 0.00 | 0 / 7 | €12,500 |
| 60% | GREEDY | G3 | 10.00 | 0.00 | 0 / 32 | €12,500 |
| 60% | EXACT | G1 | 20.00 | 0.00 | 0 / 215 | €12,500 |
| 60% | EXACT | G2 | 10.00 | 0.00 | 0 / 7 | €12,500 |
| 60% | EXACT | G3 | 10.00 | 0.00 | 0 / 32 | €12,500 |

## Exact-search completeness

- **30% budget:** 4096 subsets evaluated; 1739 within budget; optimizer time 0.021081 seconds.
- **60% budget:** 4096 subsets evaluated; 4049 within budget; optimizer time 0.020241 seconds.

## Critical edge and vulnerability

The single most path-central edge is **A0005 — Trust T8 (domain-admin)**, which appears in **153** enumerated paths. Its type is `trust_use`. This is path centrality in the current enumerated graph, not proof of exploit probability or a claim that operational removal is safe.
The most path-central vulnerability is **CVE-2020-1472 on H13**, appearing in **208** paths when all of its modeled exploit edges are removed.

## Why the highest CVSS is not automatically the best first patch

CVSS is a severity measure for a vulnerability's technical characteristics; it is not the same as organization-specific risk. Patch priority also depends on whether the vulnerability appears on paths to the defined goals, the impact of those goals, the vulnerability's position in those paths, and remediation cost. In this network, CVE-2021-44228 on H19 has NVD CVSS v3.1 10.0 but appears in zero enumerated paths to G1–G3. By contrast, CVE-2017-5638 on H17 has NVD CVSS v3.1 9.8, appears in many G1 paths, and has a matching €5,000 patch control M06. This does not mean H19 should remain unpatched: it means the next remediation decision should combine CVSS with asset relevance, path coverage and cost. NVD explicitly states that CVSS is not a measure of risk; reference scores and URLs are in `cvss_priority_comparison.csv`.

## Task 2 residual-threat coverage and treatments

- **30% EXACT:** 27 direct preventive, 18 indirect/partial, 103 available but not selected, 65 without a direct preventive control.
  Less-covered STRIDE categories: Tampering (18), Denial of Service (18), Information Disclosure (17), Elevation of Privilege (5), Spoofing (5), Repudiation (2).
- **60% EXACT:** 27 direct preventive, 18 indirect/partial, 103 available but not selected, 65 without a direct preventive control.
  Less-covered STRIDE categories: Tampering (18), Denial of Service (18), Information Disclosure (17), Elevation of Privilege (5), Spoofing (5), Repudiation (2).
- **30% GREEDY:** 27 direct preventive, 18 indirect/partial, 103 available but not selected, 65 without a direct preventive control.
  Less-covered STRIDE categories: Tampering (18), Denial of Service (18), Information Disclosure (17), Elevation of Privilege (5), Spoofing (5), Repudiation (2).
- **60% GREEDY:** 27 direct preventive, 18 indirect/partial, 103 available but not selected, 65 without a direct preventive control.
  Less-covered STRIDE categories: Tampering (18), Denial of Service (18), Information Disclosure (17), Elevation of Privilege (5), Spoofing (5), Repudiation (2).
Recommended treatment for uncovered threats is **REDUCE** because the input does not provide risk appetite, insurance terms or business-continuity constraints that would justify accepting, transferring or avoiding the exposure. The CSV proposes category-specific controls: tamper-evident logging for Repudiation; DDoS protection, rate limiting and redundancy for Denial of Service; phishing-resistant MFA and mutual authentication for Spoofing; patching, least privilege, segmentation and encryption for Information Disclosure/Tampering/Elevation of Privilege. Transfer (e.g. cyber-insurance) may complement but does not replace technical risk reduction; acceptance requires explicit risk-owner approval.

## Important input caveats

- The JSON mitigation descriptions and target lists are authoritative. M12 lists T6, T9 and T4; it does not list T8. The optimizer does not silently expand M12 to T8.
- M10/M11/M13 block only the exact flow selectors and ports in `network.json`.
- M14 has an input-scope ambiguity: its description says 'all servers', while the machine-readable scope is 'all-hosts'. The implementation follows the explicit scope field and flags this for confirmation before operational deployment.
- M18 is detection-only and has no quantified reduction in attack-path feasibility or risk in this implementation.
- `cvss_priority_comparison.csv` contains a small, sourced NVD reference set for comparison; it is not a complete CVSS inventory. The local network and mapping files do not themselves contain CVSS scores.
- A zero residual path-risk score means no currently enumerated path remains under the modeled controls. It does not mean organizational residual risk is zero: uncovered Task 2 threats, unmodeled dependencies and operational failures remain.
- Results inherit the completeness limits and assumptions of the Step 4 attack-path enumeration.

## References

- NVD, CVE-2021-44228 (CVSS v3.1 Base Score 10.0): https://nvd.nist.gov/vuln/detail/CVE-2021-44228
- NVD, CVE-2017-5638 (CVSS v3.1 Base Score 9.8): https://nvd.nist.gov/vuln/detail/CVE-2017-5638
- NVD, CVE-2011-2523 (CVSS v3.1 Base Score 9.8): https://nvd.nist.gov/vuln/detail/CVE-2011-2523
- NVD, CVE-2019-0708 (CVSS v3.1 Base Score 9.8): https://nvd.nist.gov/vuln/detail/CVE-2019-0708
- NVD, CVE-2022-26134 (CVSS v3.1 Base Score 9.8): https://nvd.nist.gov/vuln/detail/CVE-2022-26134
- NVD, Vulnerability Metrics / CVSS: https://nvd.nist.gov/vuln-metrics/cvss
