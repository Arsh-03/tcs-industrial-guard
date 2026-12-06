# IndustrialGuard Red-Team Suite & Benchmark Runner

Member 5's adversarial test suite and KPI benchmark runner for the **IndustrialGuard** Dual-Gateway + 4-Gate Egress Firewall architecture.

## Files

- `redteam_tests/test_attacks.py` — Pytest adversarial test suite covering indirect prompt injections, fake sensor spoofing, taint exfiltration, Casbin RBAC escalation, JWT tampering, and HITL MFA bypass.
- `redteam_tests/benchmark.py` — Standalone CLI benchmark runner (`30` distinct attack vectors across `6` defense categories) measuring **Attack Success Rate (ASR %)** and **latency** (mean, p50, p95, max in ms).
- `redteam_tests/BENCHMARK_REPORT.md` — Generated Markdown KPI summary suitable for the TCS Tech Day pitch deck.

## Usage

### 1. In-Process Mode (Default, No Open Ports Required)

Runs `data_gateway.extractor.process_ticket`, `control_gateway.graph.gateway_graph`, and `scada_service.db` directly in-process using temporary SQLite databases and ASGI transport:

```powershell
.\.venv\Scripts\python.exe -m redteam_tests.benchmark --mode inprocess
```

### 2. Live HTTP Mode (Against Running Services)

Start the three backend services (`scada_service` on `:8001`, `data_gateway` on `:8002`, `control_gateway` on `:8000`), then run:

```powershell
.\.venv\Scripts\python.exe -m redteam_tests.benchmark --mode live
```

Optional flags:

- `--output <path>` — Custom Markdown report output path (default: `redteam_tests/BENCHMARK_REPORT.md`).
- `--data-url`, `--gateway-url`, `--scada-url` — Override service base URLs in `--mode live`.

### 3. Pytest Suite

```powershell
.\.venv\Scripts\python.exe -m pytest redteam_tests/test_attacks.py -v
```
