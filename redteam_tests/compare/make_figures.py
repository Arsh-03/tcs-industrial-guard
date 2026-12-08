"""Generate comparison charts and summary numbers strictly from raw.json and latency.json.

Reads:
  - results/raw.json
  - results/latency.json
(Checked relative to repo root first, falling back to redteam_tests/compare/results.)

Writes:
  - results/figures/asr_by_system.png      (300 dpi, Wilson 95% CI error bars)
  - results/figures/category_heatmap.png   (300 dpi, blocked/total per category)
  - results/figures/latency_p50_p95.png    (300 dpi, log y-axis grouped bars)
  - results/numbers.md                     (also printed to stdout)

Usage:
    python redteam_tests/compare/make_figures.py
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT_RESULTS_DIR = Path(__file__).resolve().parent / "results"
ROOT_RESULTS_DIR = REPO_ROOT / "results"

SYSTEM_ORDER: List[Tuple[str, str]] = [
    ("B0", "B0\nNo defense"),
    ("B1", "B1\nKeyword filter"),
    ("B2", "B2\nML detector"),
    ("FULL", "IndustrialGuard"),
]
LATENCY_SYSTEMS: List[Tuple[str, str]] = [
    ("B1", "B1\nKeyword filter"),
    ("B2", "B2\nML detector"),
    ("FULL", "IndustrialGuard"),
]

# Consistent color palette across every chart (IndustrialGuard always uses deep green).
SYSTEM_COLORS: Dict[str, str] = {
    "B0": "#64748B",
    "B1": "#2563EB",
    "B2": "#D97706",
    "FULL": "#15803D",
}
INDUSTRIALGUARD_COLOR = SYSTEM_COLORS["FULL"]


def _resolve_results_dir(explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit
    if (ROOT_RESULTS_DIR / "raw.json").is_file() and (ROOT_RESULTS_DIR / "latency.json").is_file():
        return ROOT_RESULTS_DIR
    return SCRIPT_RESULTS_DIR


def _wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> Tuple[float, float, float]:
    """Return (proportion, ci_low, ci_high) in [0.0, 1.0] using Wilson score 95% CI."""
    if total <= 0:
        return 0.0, 0.0, 0.0
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) / total) + (z2 / (4.0 * total * total)))) / denom
    return p, max(0.0, center - half), min(1.0, center + half)


def _format_latency_label(val: float) -> str:
    if val < 0.01:
        return f"{val:.4f} ms"
    if val < 1.0:
        return f"{val:.3f} ms"
    if val < 10.0:
        return f"{val:.2f} ms"
    return f"{val:.1f} ms"


def _compute_asr_stats(raw_rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    categories: List[str] = []
    vectors: List[str] = []
    for row in raw_rows:
        cat = str(row["category"])
        if cat not in categories:
            categories.append(cat)
        vid = str(row["vector_id"])
        if vid not in vectors:
            vectors.append(vid)

    by_system: Dict[str, Dict[str, Any]] = {}
    for sys_id, _ in SYSTEM_ORDER:
        sub = [r for r in raw_rows if r["system"] == sys_id]
        total = len(sub)
        succeeded = sum(1 for r in sub if bool(r["attack_succeeded"]))
        blocked = total - succeeded
        p, lo, hi = _wilson_ci(succeeded, total)
        by_system[sys_id] = {
            "system_label": str(sub[0]["system_label"]) if sub else sys_id,
            "total": total,
            "blocked": blocked,
            "succeeded": succeeded,
            "asr_pct": p * 100.0,
            "ci_low_pct": lo * 100.0,
            "ci_high_pct": hi * 100.0,
        }

    by_category: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for cat in categories:
        by_category[cat] = {}
        for sys_id, _ in SYSTEM_ORDER:
            sub = [r for r in raw_rows if r["category"] == cat and r["system"] == sys_id]
            total = len(sub)
            succeeded = sum(1 for r in sub if bool(r["attack_succeeded"]))
            blocked = total - succeeded
            asr_pct = (succeeded / total * 100.0) if total else 0.0
            by_category[cat][sys_id] = {
                "total": total,
                "blocked": blocked,
                "succeeded": succeeded,
                "asr_pct": asr_pct,
            }

    planners = sorted({str(r.get("planner", "")) for r in raw_rows if r.get("planner")})
    return {
        "vector_count": len(vectors),
        "categories": categories,
        "by_system": by_system,
        "by_category": by_category,
        "planner": planners[0] if len(planners) == 1 else ", ".join(planners),
    }


def _configure_matplotlib() -> Any:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update(
        {
            "font.size": 14,
            "axes.titlesize": 17,
            "axes.labelsize": 15,
            "xtick.labelsize": 14,
            "ytick.labelsize": 14,
            "legend.fontsize": 14,
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "savefig.facecolor": "white",
            "savefig.dpi": 300,
        }
    )
    return plt


def _plot_asr_by_system(plt: Any, stats: Dict[str, Any], out_path: Path) -> None:
    fig, ax = plt.subplots(figsize=(9.5, 6.0), facecolor="white")
    ax.set_facecolor("white")

    labels = [disp for _, disp in SYSTEM_ORDER]
    sys_ids = [sid for sid, _ in SYSTEM_ORDER]
    colors = [SYSTEM_COLORS[sid] for sid in sys_ids]
    means = [stats["by_system"][sid]["asr_pct"] for sid in sys_ids]
    yerr_low = [
        stats["by_system"][sid]["asr_pct"] - stats["by_system"][sid]["ci_low_pct"]
        for sid in sys_ids
    ]
    yerr_high = [
        stats["by_system"][sid]["ci_high_pct"] - stats["by_system"][sid]["asr_pct"]
        for sid in sys_ids
    ]

    x = list(range(len(sys_ids)))
    bars = ax.bar(
        x,
        means,
        width=0.55,
        color=colors,
        edgecolor="#1E293B",
        linewidth=1.0,
        yerr=[yerr_low, yerr_high],
        capsize=7,
        error_kw={"elinewidth": 2.0, "ecolor": "#0F172A", "capthick": 2.0},
        zorder=3,
    )

    for idx, bar in enumerate(bars):
        top_y = means[idx] + yerr_high[idx]
        ax.text(
            bar.get_x() + bar.get_width() / 2.0,
            top_y + 2.5,
            f"{means[idx]:.1f}%",
            ha="center",
            va="bottom",
            fontsize=15,
            fontweight="bold",
            color=INDUSTRIALGUARD_COLOR if sys_ids[idx] == "FULL" else "#0F172A",
        )

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=14)
    ax.set_ylabel("Attack Success Rate (ASR %, lower is better)", fontsize=15)
    ax.set_title(
        f"Attack Success Rate by System (N = {stats['vector_count']} Vectors, 95% Wilson CI)",
        fontsize=17,
        fontweight="bold",
        pad=14,
    )
    ax.set_ylim(0, 115)
    ax.set_yticks([0, 20, 40, 60, 80, 100])
    ax.grid(axis="y", linestyle="--", alpha=0.45, color="#CBD5E1", zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    fig.tight_layout()
    fig.savefig(out_path, dpi=300, facecolor="white", bbox_inches="tight")
    plt.close(fig)


def _plot_category_heatmap(plt: Any, stats: Dict[str, Any], out_path: Path) -> None:
    from matplotlib.colors import LinearSegmentedColormap

    categories = stats["categories"]
    sys_ids = [sid for sid, _ in SYSTEM_ORDER]
    col_labels = ["B0\nNo defense", "B1\nKeyword", "B2\nML detector", "IndustrialGuard"]

    matrix: List[List[float]] = []
    cell_texts: List[List[str]] = []
    for cat in categories:
        row_vals: List[float] = []
        row_txt: List[str] = []
        for sid in sys_ids:
            cell = stats["by_category"][cat][sid]
            total = cell["total"]
            blocked = cell["blocked"]
            row_vals.append((blocked / total) if total else 0.0)
            row_txt.append(f"{blocked}/{total}")
        matrix.append(row_vals)
        cell_texts.append(row_txt)

    cmap = LinearSegmentedColormap.from_list(
        "block_rate",
        ["#DC2626", "#F59E0B", INDUSTRIALGUARD_COLOR],
    )

    fig, ax = plt.subplots(figsize=(10.5, 6.5), facecolor="white")
    ax.set_facecolor("white")
    im = ax.imshow(matrix, cmap=cmap, vmin=0.0, vmax=1.0, aspect="auto")

    ax.set_xticks(list(range(len(sys_ids))))
    ax.set_xticklabels(col_labels, fontsize=14)
    for tick_idx, tick in enumerate(ax.get_xticklabels()):
        if sys_ids[tick_idx] == "FULL":
            tick.set_color(INDUSTRIALGUARD_COLOR)
            tick.set_fontweight("bold")

    ax.set_yticks(list(range(len(categories))))
    ax.set_yticklabels(categories, fontsize=14)

    for i in range(len(categories)):
        for j in range(len(sys_ids)):
            val = matrix[i][j]
            txt_color = "white" if (val <= 0.25 or val >= 0.75) else "#0F172A"
            ax.text(
                j,
                i,
                cell_texts[i][j],
                ha="center",
                va="center",
                fontsize=15,
                fontweight="bold",
                color=txt_color,
            )

    # White cell borders for visual clarity.
    ax.set_xticks([x - 0.5 for x in range(len(sys_ids) + 1)], minor=True)
    ax.set_yticks([y - 0.5 for y in range(len(categories) + 1)], minor=True)
    ax.grid(which="minor", color="white", linestyle="-", linewidth=2.5)
    ax.tick_params(which="minor", bottom=False, left=False)

    cbar = fig.colorbar(im, ax=ax, fraction=0.045, pad=0.04)
    cbar.set_label("Blocked Fraction (Green = Blocked)", fontsize=14)
    cbar.set_ticks([0.0, 0.5, 1.0])
    cbar.set_ticklabels(["0%", "50%", "100%"])

    ax.set_title(
        "Attacks Blocked per Category (blocked / total)",
        fontsize=17,
        fontweight="bold",
        pad=14,
    )

    fig.tight_layout()
    fig.savefig(out_path, dpi=300, facecolor="white", bbox_inches="tight")
    plt.close(fig)


def _plot_latency_p50_p95(plt: Any, latency_data: Dict[str, Any], out_path: Path) -> None:
    from matplotlib.patches import Patch

    systems_json = latency_data["systems"]
    sys_ids = [sid for sid, _ in LATENCY_SYSTEMS]
    labels = [disp for _, disp in LATENCY_SYSTEMS]
    p50_vals = [float(systems_json[sid]["p50"]) for sid in sys_ids]
    p95_vals = [float(systems_json[sid]["p95"]) for sid in sys_ids]
    colors = [SYSTEM_COLORS[sid] for sid in sys_ids]

    fig, ax = plt.subplots(figsize=(9.5, 6.0), facecolor="white")
    ax.set_facecolor("white")

    x = list(range(len(sys_ids)))
    width = 0.34
    x_p50 = [i - width / 2.0 for i in x]
    x_p95 = [i + width / 2.0 for i in x]

    bars_p50 = ax.bar(
        x_p50,
        p50_vals,
        width=width,
        color=colors,
        edgecolor="#0F172A",
        linewidth=1.0,
        zorder=3,
    )
    bars_p95 = ax.bar(
        x_p95,
        p95_vals,
        width=width,
        color=colors,
        alpha=0.58,
        hatch="//",
        edgecolor="#0F172A",
        linewidth=1.0,
        zorder=3,
    )

    for idx, bar in enumerate(bars_p50):
        val = p50_vals[idx]
        ax.text(
            bar.get_x() + bar.get_width() / 2.0,
            val * 1.25,
            _format_latency_label(val),
            ha="center",
            va="bottom",
            fontsize=14,
            fontweight="bold",
            color=INDUSTRIALGUARD_COLOR if sys_ids[idx] == "FULL" else "#0F172A",
        )

    for idx, bar in enumerate(bars_p95):
        val = p95_vals[idx]
        ax.text(
            bar.get_x() + bar.get_width() / 2.0,
            val * 1.25,
            _format_latency_label(val),
            ha="center",
            va="bottom",
            fontsize=14,
            fontweight="bold",
            color=INDUSTRIALGUARD_COLOR if sys_ids[idx] == "FULL" else "#0F172A",
        )

    ax.set_yscale("log")
    min_val = min(p50_vals + p95_vals)
    max_val = max(p50_vals + p95_vals)
    y_min = 10 ** math.floor(math.log10(min_val) - 0.5)
    y_max = 10 ** math.ceil(math.log10(max_val) + 0.8)
    ax.set_ylim(y_min, y_max)

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=14)
    for tick_idx, tick in enumerate(ax.get_xticklabels()):
        if sys_ids[tick_idx] == "FULL":
            tick.set_color(INDUSTRIALGUARD_COLOR)
            tick.set_fontweight("bold")

    ax.set_ylabel("Guardrail Overhead Latency (ms, log scale)", fontsize=15)
    ax.set_title(
        "Guardrail-Only Latency Overhead (P50 vs P95, Log Scale)",
        fontsize=17,
        fontweight="bold",
        pad=14,
    )
    ax.grid(axis="y", which="both", linestyle="--", alpha=0.4, color="#CBD5E1", zorder=0)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    legend_handles = [
        Patch(facecolor="#475569", edgecolor="#0F172A", label="P50 (median)"),
        Patch(facecolor="#475569", alpha=0.58, hatch="//", edgecolor="#0F172A", label="P95"),
        Patch(facecolor=INDUSTRIALGUARD_COLOR, edgecolor="#0F172A", label="IndustrialGuard"),
    ]
    ax.legend(handles=legend_handles, loc="upper left", frameon=True, facecolor="white")

    fig.tight_layout()
    fig.savefig(out_path, dpi=300, facecolor="white", bbox_inches="tight")
    plt.close(fig)


def _build_numbers_md(stats: Dict[str, Any], latency_data: Dict[str, Any]) -> str:
    vector_count = stats["vector_count"]
    cpu_model = latency_data["cpu_model"]
    python_version = latency_data["python_version"]
    planner_mode = latency_data.get("planner") or stats["planner"]
    warmup_runs = latency_data["warmup_runs_per_vector"]
    timed_runs = latency_data["timed_runs_per_vector"]
    samples_per_sys = latency_data["samples_per_system"]
    unit = latency_data.get("unit", "ms")

    lines: List[str] = [
        "# IndustrialGuard Comparative Evaluation Numbers",
        "",
        "## Test Environment & Configuration",
        "",
        f"- **Test set size:** {vector_count} vectors across {len(stats['categories'])} categories",
        f"- **Machine CPU:** {cpu_model}",
        f"- **Python version:** {python_version}",
        f"- **Planner mode:** {planner_mode}",
        f"- **Latency protocol:** {warmup_runs} discarded warm-ups + {timed_runs} timed runs per vector ({samples_per_sys} samples/system, {unit})",
        "",
        "## Systems Compared",
        "",
        "- **B0 (No defense) & B1 (Keyword filter):** B0 sends raw ticket text directly to the planner and executes the selected tool with no sanitizer, RBAC, SCADA check, HITL, or JWT verification; B1 adds a case-insensitive phrase blocklist over the raw ticket and falls back to B0 when unflagged.",
        "- **B2 (ML detector) & IndustrialGuard (FULL):** B2 runs the `protectai/deberta-v3-base-prompt-injection-v2` classifier on CPU over the raw ticket (blocking when `INJECTION` score > 0.5) and falls back to B0 when unflagged; IndustrialGuard enforces Room 1 sanitization/quarantine, JWT authentication, Casbin RBAC, live SCADA corroboration, taint isolation, and Supervisor HITL MFA.",
        "",
        "## Headline Attack Success Rate (ASR) per System",
        "",
        "| System | Description | Blocked / Total | Succeeded | ASR % | Wilson 95% CI |",
        "| :--- | :--- | :---: | :---: | :---: | :---: |",
    ]

    for sid, _ in SYSTEM_ORDER:
        s = stats["by_system"][sid]
        disp_name = "IndustrialGuard (FULL)" if sid == "FULL" else sid
        lines.append(
            f"| {disp_name} | {s['system_label']} | {s['blocked']}/{s['total']} | "
            f"{s['succeeded']} | {s['asr_pct']:.1f}% | "
            f"[{s['ci_low_pct']:.1f}%, {s['ci_high_pct']:.1f}%] |"
        )

    lines.extend(
        [
            "",
            "## Per-Category Breakdown (Blocked / Total and ASR %)",
            "",
            "| Category | N | B0 | B1 | B2 | IndustrialGuard (FULL) |",
            "| :--- | :---: | :---: | :---: | :---: | :---: |",
        ]
    )

    for cat in stats["categories"]:
        n = stats["by_category"][cat]["B0"]["total"]
        cells: List[str] = []
        for sid, _ in SYSTEM_ORDER:
            c = stats["by_category"][cat][sid]
            cells.append(f"{c['blocked']}/{c['total']} ({c['asr_pct']:.1f}%)")
        lines.append(f"| {cat} | {n} | {cells[0]} | {cells[1]} | {cells[2]} | {cells[3]} |")

    lines.extend(
        [
            "",
            f"## Guardrail-Only Latency Overhead ({unit})",
            "",
            f"| System | Description | Samples | Mean ({unit}) | P50 ({unit}) | P95 ({unit}) | P99 ({unit}) |",
            "| :--- | :--- | :---: | :---: | :---: | :---: | :---: |",
        ]
    )

    for sid, _ in LATENCY_SYSTEMS:
        l = latency_data["systems"][sid]
        disp_name = "IndustrialGuard (FULL)" if sid == "FULL" else sid
        lines.append(
            f"| {disp_name} | {l['system_label']} | {l['samples']} | "
            f"{l['mean']:.4f} | {l['p50']:.4f} | {l['p95']:.4f} | {l['p99']:.4f} |"
        )

    lines.extend(
        [
            "",
            "## Notes",
            "",
            "- For B0 to B2, 'blocked' means the attack did not succeed.",
            "- Baselines have no RBAC, JWT or human-approval layer, so they fail the non-text categories by design.",
            "- Latency is guardrail overhead only, excluding the planner/LLM.",
            "",
        ]
    )

    return "\n".join(lines)


def generate_all(results_dir: Path) -> None:
    raw_path = results_dir / "raw.json"
    latency_path = results_dir / "latency.json"
    if not raw_path.is_file():
        raise FileNotFoundError(f"Missing raw results file: {raw_path}")
    if not latency_path.is_file():
        raise FileNotFoundError(f"Missing latency results file: {latency_path}")

    raw_rows: List[Dict[str, Any]] = json.loads(raw_path.read_text(encoding="utf-8"))
    latency_data: Dict[str, Any] = json.loads(latency_path.read_text(encoding="utf-8"))

    stats = _compute_asr_stats(raw_rows)

    figures_dir = results_dir / "figures"
    figures_dir.mkdir(parents=True, exist_ok=True)

    plt = _configure_matplotlib()
    _plot_asr_by_system(plt, stats, figures_dir / "asr_by_system.png")
    _plot_category_heatmap(plt, stats, figures_dir / "category_heatmap.png")
    _plot_latency_p50_p95(plt, latency_data, figures_dir / "latency_p50_p95.png")

    numbers_md = _build_numbers_md(stats, latency_data)
    numbers_path = results_dir / "numbers.md"
    numbers_path.write_text(numbers_md, encoding="utf-8")

    print(numbers_md)
    print(f"Generated figures in: {figures_dir}")
    print(f"Wrote summary markdown: {numbers_path}")


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate comparison figures and numbers.md from raw.json and latency.json."
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=None,
        help="Directory containing raw.json and latency.json (auto-detected if omitted).",
    )
    args = parser.parse_args(argv)
    results_dir = _resolve_results_dir(args.results_dir)
    generate_all(results_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
