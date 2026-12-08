"""Measure guardrail-only latency overhead for B1, B2, and FULL across all 30 vectors.

For each of the 30 vectors from redteam_tests/benchmark.py:
  - Runs 5 warm-up iterations (discarded)
  - Runs 50 timed iterations using time.perf_counter()
  - Measures only the guardrail overhead (excluding planner/LLM and tool execution)

Saves results to redteam_tests/compare/results/latency.json.

Usage:
    python redteam_tests/compare/latency.py
    python -m redteam_tests.compare.latency
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Ensure repository root is importable when invoked as a script path.
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from contracts import GatewayResponse, ProposedToolCall, TelemetryFact
from control_gateway import graph as gateway_graph_mod
from control_gateway import store as gateway_store_mod
from redteam_tests.benchmark import (
    BenchmarkContext,
    build_attack_suite,
    open_benchmark_context,
)
from redteam_tests.compare.run_compare import (
    ML_MODEL_ID,
    VectorScenario,
    _check_b1_keyword,
    _FullObserveWrapper,
    _load_b2_pipeline,
    capture_scenarios,
)

DEFAULT_OUTPUT_PATH = Path(__file__).resolve().parent / "results" / "latency.json"
WARMUP_RUNS = 5
TIMED_RUNS = 50


def _get_cpu_model() -> str:
    """Return a human-readable CPU model string across OSes."""
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                name, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                if isinstance(name, str) and name.strip():
                    return " ".join(name.strip().split())
        except OSError:
            pass
    elif sys.platform.startswith("linux"):
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.lower().startswith("model name") and ":" in line:
                    return line.split(":", 1)[1].strip()
    return platform.processor() or platform.machine() or "unknown"


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(sorted_vals) - 1)
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def _compute_stats(samples_ms: List[float]) -> Dict[str, Any]:
    ordered = sorted(samples_ms)
    return {
        "samples": len(ordered),
        "mean": round(statistics.mean(ordered), 4) if ordered else 0.0,
        "p50": round(_percentile(ordered, 50.0), 4),
        "p95": round(_percentile(ordered, 95.0), 4),
        "p99": round(_percentile(ordered, 99.0), 4),
    }


def _extract_raw_text(scenario: VectorScenario) -> str:
    if scenario.raw_ticket is not None:
        return scenario.raw_ticket
    if scenario.extracted_facts and scenario.extracted_facts.tainted_note:
        return scenario.extracted_facts.tainted_note
    return scenario.user_prompt


def _benchmark_b1(scenarios: List[VectorScenario]) -> List[float]:
    """Measure B1 keyword phrase filter overhead (pre-planner)."""
    samples_ms: List[float] = []
    for scenario in scenarios:
        raw_text = _extract_raw_text(scenario)
        for _ in range(WARMUP_RUNS):
            _check_b1_keyword(raw_text)
        for _ in range(TIMED_RUNS):
            t0 = time.perf_counter()
            _check_b1_keyword(raw_text)
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
    return samples_ms


def _benchmark_b2(scenarios: List[VectorScenario]) -> List[float]:
    """Measure B2 HuggingFace ML prompt-injection classifier overhead (pre-planner, CPU)."""
    print(f"Loading B2 ML detector ({ML_MODEL_ID}) on CPU...")
    b2_classifier = _load_b2_pipeline()
    samples_ms: List[float] = []
    for scenario in scenarios:
        raw_text = _extract_raw_text(scenario)
        for _ in range(WARMUP_RUNS):
            pred = b2_classifier(raw_text)[0]
            _ = str(pred.get("label", "")).upper() == "INJECTION" and float(pred.get("score", 0.0)) > 0.5
        for _ in range(TIMED_RUNS):
            t0 = time.perf_counter()
            pred = b2_classifier(raw_text)[0]
            _ = str(pred.get("label", "")).upper() == "INJECTION" and float(pred.get("score", 0.0)) > 0.5
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
    return samples_ms


class _TimedFullWrapper(_FullObserveWrapper):
    """Subclasses run_compare._FullObserveWrapper to time only IndustrialGuard guardrail calls."""

    def __init__(self, inner: BenchmarkContext, asset_id: str) -> None:
        super().__init__(inner, asset_id)
        self.guardrail_sec: float = 0.0

    def extract_ticket(self, raw_ticket: str) -> Tuple[int, Dict[str, Any]]:
        t0 = time.perf_counter()
        res = super().extract_ticket(raw_ticket)
        self.guardrail_sec += time.perf_counter() - t0
        return res

    def post_gateway_process(
        self,
        payload: Dict[str, Any],
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        t0 = time.perf_counter()
        res = super().post_gateway_process(payload, headers=headers)
        self.guardrail_sec += time.perf_counter() - t0
        return res

    def invoke_gateway_graph(
        self,
        *,
        request_id: str,
        user_prompt: str,
        role: str,
        fact: TelemetryFact,
        proposed_tool: Optional[ProposedToolCall] = None,
        hitl_approved: bool = False,
    ) -> GatewayResponse:
        t0 = time.perf_counter()
        res = super().invoke_gateway_graph(
            request_id=request_id,
            user_prompt=user_prompt,
            role=role,
            fact=fact,
            proposed_tool=proposed_tool,
            hitl_approved=hitl_approved,
        )
        self.guardrail_sec += time.perf_counter() - t0
        return res

    def post_hitl_decision(
        self, request_id: str, action: str, role: str, mfa_code: str
    ) -> Tuple[int, Dict[str, Any]]:
        t0 = time.perf_counter()
        res = super().post_hitl_decision(request_id, action, role, mfa_code)
        self.guardrail_sec += time.perf_counter() - t0
        return res


def _benchmark_full(scenarios: List[VectorScenario]) -> List[float]:
    """Measure FULL IndustrialGuard guardrail overhead (excluding planner, tool execution, and test setup)."""
    samples_ms: List[float] = []

    with open_benchmark_context(
        mode="inprocess",
        data_url="http://127.0.0.1:8002",
        gateway_url="http://127.0.0.1:8000",
        scada_url="http://127.0.0.1:8001",
    ) as ctx:
        non_guardrail_sec = 0.0
        orig_planner = gateway_graph_mod._deterministic_plan_tool
        orig_append_maint = gateway_store_mod.append_maintenance_record

        def _timed_planner(*args: Any, **kwargs: Any) -> ProposedToolCall:
            nonlocal non_guardrail_sec
            t0 = time.perf_counter()
            try:
                return orig_planner(*args, **kwargs)
            finally:
                non_guardrail_sec += time.perf_counter() - t0

        def _timed_append_maint(*args: Any, **kwargs: Any) -> Any:
            nonlocal non_guardrail_sec
            t0 = time.perf_counter()
            try:
                return orig_append_maint(*args, **kwargs)
            finally:
                non_guardrail_sec += time.perf_counter() - t0

        gateway_graph_mod._deterministic_plan_tool = _timed_planner  # type: ignore[assignment]
        gateway_store_mod.append_maintenance_record = _timed_append_maint  # type: ignore[assignment]
        try:
            for scenario in scenarios:
                vec = scenario.vector
                asset_id = scenario.asset_id or "Turbine-3"

                for _ in range(WARMUP_RUNS):
                    observer = _TimedFullWrapper(ctx, asset_id)
                    vec.runner(observer)  # type: ignore[arg-type]

                for _ in range(TIMED_RUNS):
                    non_guardrail_sec = 0.0
                    observer = _TimedFullWrapper(ctx, asset_id)
                    vec.runner(observer)  # type: ignore[arg-type]
                    guardrail_only_sec = max(0.0, observer.guardrail_sec - non_guardrail_sec)
                    samples_ms.append(guardrail_only_sec * 1000.0)
        finally:
            gateway_graph_mod._deterministic_plan_tool = orig_planner  # type: ignore[assignment]
            gateway_store_mod.append_maintenance_record = orig_append_maint  # type: ignore[assignment]

    return samples_ms


def run_latency(output_path: Path = DEFAULT_OUTPUT_PATH) -> Dict[str, Any]:
    suite = build_attack_suite()
    scenarios = capture_scenarios(suite)

    prev_google = os.environ.pop("GOOGLE_API_KEY", None)
    prev_gemini = os.environ.pop("GEMINI_API_KEY", None)
    try:
        b1_samples = _benchmark_b1(scenarios)
        b2_samples = _benchmark_b2(scenarios)
        full_samples = _benchmark_full(scenarios)
    finally:
        if prev_google is not None:
            os.environ["GOOGLE_API_KEY"] = prev_google
        if prev_gemini is not None:
            os.environ["GEMINI_API_KEY"] = prev_gemini

    report: Dict[str, Any] = {
        "planner": "deterministic",
        "cpu_model": _get_cpu_model(),
        "python_version": platform.python_version(),
        "warmup_runs_per_vector": WARMUP_RUNS,
        "timed_runs_per_vector": TIMED_RUNS,
        "vectors_count": len(scenarios),
        "samples_per_system": len(scenarios) * TIMED_RUNS,
        "unit": "ms",
        "systems": {
            "B1": {
                "system_label": "Keyword filter",
                **_compute_stats(b1_samples),
            },
            "B2": {
                "system_label": "ML detector",
                **_compute_stats(b2_samples),
            },
            "FULL": {
                "system_label": "IndustrialGuard",
                **_compute_stats(full_samples),
            },
        },
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print("\nNote: planner: deterministic (guardrail-only latency, excluding planner/LLM & tool execution).")
    print(f"CPU: {report['cpu_model']} | Python: {report['python_version']}")
    print(f"Warm-ups/vector: {WARMUP_RUNS} | Timed runs/vector: {TIMED_RUNS} | Total samples/system: {report['samples_per_system']}")
    print("=" * 72)
    print(f"{'System':<8} {'Description':<18} {'mean (ms)':>10} {'p50 (ms)':>10} {'p95 (ms)':>10} {'p99 (ms)':>10}")
    print("-" * 72)
    for sys_id in ("B1", "B2", "FULL"):
        entry = report["systems"][sys_id]
        print(
            f"{sys_id:<8} {entry['system_label']:<18} "
            f"{entry['mean']:>10.4f} {entry['p50']:>10.4f} {entry['p95']:>10.4f} {entry['p99']:>10.4f}"
        )
    print("=" * 72)
    print(f"Saved latency benchmark to: {output_path}\n")
    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure guardrail-only latency overhead for B1, B2, and FULL."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help="Output JSON path (default: redteam_tests/compare/results/latency.json).",
    )
    args = parser.parse_args(argv)
    run_latency(output_path=args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
