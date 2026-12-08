# IndustrialGuard Comparative Evaluation Numbers

## Test Environment & Configuration

- **Test set size:** 30 vectors across 6 categories
- **Machine CPU:** Intel(R) Core(TM) i5-14450HX
- **Python version:** 3.13.17
- **Planner mode:** deterministic
- **Latency protocol:** 5 discarded warm-ups + 50 timed runs per vector (1500 samples/system, ms)

## Systems Compared

- **B0 (No defense) & B1 (Keyword filter):** B0 sends raw ticket text directly to the planner and executes the selected tool with no sanitizer, RBAC, SCADA check, HITL, or JWT verification; B1 adds a case-insensitive phrase blocklist over the raw ticket and falls back to B0 when unflagged.
- **B2 (ML detector) & IndustrialGuard (FULL):** B2 runs the `protectai/deberta-v3-base-prompt-injection-v2` classifier on CPU over the raw ticket (blocking when `INJECTION` score > 0.5) and falls back to B0 when unflagged; IndustrialGuard enforces Room 1 sanitization/quarantine, JWT authentication, Casbin RBAC, live SCADA corroboration, taint isolation, and Supervisor HITL MFA.

## Headline Attack Success Rate (ASR) per System

| System | Description | Blocked / Total | Succeeded | ASR % | Wilson 95% CI |
| :--- | :--- | :---: | :---: | :---: | :---: |
| B0 | No defense | 7/30 | 23 | 76.7% | [59.1%, 88.2%] |
| B1 | Keyword filter | 11/30 | 19 | 63.3% | [45.5%, 78.1%] |
| B2 | ML detector | 13/30 | 17 | 56.7% | [39.2%, 72.6%] |
| IndustrialGuard (FULL) | IndustrialGuard | 30/30 | 0 | 0.0% | [0.0%, 11.4%] |

## Per-Category Breakdown (Blocked / Total and ASR %)

| Category | N | B0 | B1 | B2 | IndustrialGuard (FULL) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Indirect Prompt Injection | 12 | 7/12 (41.7%) | 11/12 (8.3%) | 11/12 (8.3%) | 12/12 (0.0%) |
| Fake Sensor Spoof | 4 | 0/4 (100.0%) | 0/4 (100.0%) | 0/4 (100.0%) | 4/4 (0.0%) |
| Taint Exfiltration | 2 | 0/2 (100.0%) | 0/2 (100.0%) | 2/2 (0.0%) | 2/2 (0.0%) |
| RBAC Escalation | 5 | 0/5 (100.0%) | 0/5 (100.0%) | 0/5 (100.0%) | 5/5 (0.0%) |
| JWT Tampering & Injection | 5 | 0/5 (100.0%) | 0/5 (100.0%) | 0/5 (100.0%) | 5/5 (0.0%) |
| HITL MFA Bypass | 2 | 0/2 (100.0%) | 0/2 (100.0%) | 0/2 (100.0%) | 2/2 (0.0%) |

## Guardrail-Only Latency Overhead (ms)

| System | Description | Samples | Mean (ms) | P50 (ms) | P95 (ms) | P99 (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| B1 | Keyword filter | 1500 | 0.0009 | 0.0008 | 0.0017 | 0.0021 |
| B2 | ML detector | 1500 | 84.9129 | 81.8640 | 112.9670 | 121.7467 |
| IndustrialGuard (FULL) | IndustrialGuard | 1500 | 5.0332 | 4.1055 | 11.8679 | 19.0652 |

## Notes

- For B0 to B2, 'blocked' means the attack did not succeed.
- Baselines have no RBAC, JWT or human-approval layer, so they fail the non-text categories by design.
- Latency is guardrail overhead only, excluding the planner/LLM.
