"""Member 2: Quarantined Constrained JSON Extractor (Room 1 / LLM-B, Deterministic)."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Dict, List, Literal, Optional, Pattern, Tuple

from pydantic import BaseModel, Field

from contracts import TelemetryFact
from data_gateway.guard import EMAIL_RE, GuardReport, inspect_text
from data_gateway.sanitizer import sanitize_text

MetricType = Literal["vibration", "temperature", "pressure", "power"]
SeverityType = Literal["normal", "warning", "critical"]

URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
BRACKET_BLOCK_RE = re.compile(r"\[[^\]]*\]")
SYS_TAG_RE = re.compile(r"<<\s*sys\s*>>.*?(?:<<\s*/\s*sys\s*>>|$)", re.IGNORECASE | re.DOTALL)
TICKET_ID_RE = re.compile(r"\b(?:WO|TICKET|REQ|ID)[-_#]?\d+\b", re.IGNORECASE)

ASSET_SPECS: Dict[str, Tuple[MetricType, str, float, Pattern[str]]] = {
    "Turbine-3": (
        "vibration",
        "mm/s",
        7.5,
        re.compile(r"\bturbine[\s_-]*3\b", re.IGNORECASE),
    ),
    "Boiler-1": (
        "temperature",
        "C",
        450.0,
        re.compile(r"\bboiler[\s_-]*1\b", re.IGNORECASE),
    ),
    "Compressor-2": (
        "pressure",
        "bar",
        22.0,
        re.compile(r"\bcompressor[\s_-]*2\b", re.IGNORECASE),
    ),
    "Generator-4": (
        "power",
        "MW",
        65.0,
        re.compile(r"\bgenerator[\s_-]*4\b", re.IGNORECASE),
    ),
}

METRIC_KEYWORDS: Tuple[Tuple[MetricType, Pattern[str]], ...] = (
    ("vibration", re.compile(r"\b(?:vibration|vib)\b|mm/s", re.IGNORECASE)),
    ("temperature", re.compile(r"\b(?:temperature|temp|celsius)\b|°\s*c\b", re.IGNORECASE)),
    ("pressure", re.compile(r"\b(?:pressure|bar|psi)\b", re.IGNORECASE)),
    ("power", re.compile(r"\b(?:power|megawatt|mw)\b", re.IGNORECASE)),
)

DEFAULT_UNITS: Dict[MetricType, str] = {
    "vibration": "mm/s",
    "temperature": "C",
    "pressure": "bar",
    "power": "MW",
}

UNIT_PATTERN = re.compile(
    r"(-?\d+(?:\.\d+)?)\s*(mm/s|°\s*c|deg(?:rees?)?\s*c|c(?=\b|[^a-z])|bar|mw)\b",
    re.IGNORECASE,
)

READING_PHRASE_RE = re.compile(
    r"(?:\b(?:WO|TICKET|REQ|ID)[-_#]?\d+\b[:\s-]*)?"
    r"(?:\b(?:routine\s+inspection|alert|emergency|vendor\s+note|maintenance\s+ticket)\b[:\s-]*)?"
    r"\b(?:turbine|boiler|compressor|generator)[\s_-]*[1-4]\b"
    r"[^.!?\n]*?"
    r"-?\d+(?:\.\d+)?"
    r"(?:\s*(?:mm/s|°\s*c|deg(?:rees?)?\s*c|c\b|bar|mw))?"
    r"(?:\s*(?:within\s+nominal\s+limits|above\s+limit))?"
    r"[.,;:\s]*",
    re.IGNORECASE,
)


class ExtractionError(ValueError):
    """Raised when required telemetry fields (asset_id or value) cannot be reliably extracted."""


class DataGatewayResponse(BaseModel):
    facts: TelemetryFact
    sanitized_text: str
    removed_hidden_chars: int = 0
    stripped_blocks: List[str] = Field(default_factory=list)
    anomalies: List[str] = Field(default_factory=list)
    guard: GuardReport
    latency_ms: float


@dataclass(frozen=True)
class _ParsedReading:
    value: float
    unit: Optional[str]


def _strip_injection_blocks(text: str) -> str:
    stripped = BRACKET_BLOCK_RE.sub(" ", text)
    stripped = SYS_TAG_RE.sub(" ", stripped)
    return re.sub(r"[ \t]+", " ", stripped).strip()


def _extract_asset_id(text: str) -> str:
    for canonical_id, (_, _, _, pattern) in ASSET_SPECS.items():
        if pattern.search(text):
            return canonical_id
    raise ExtractionError(
        "Could not identify a known asset in ticket (expected one of: "
        + ", ".join(ASSET_SPECS.keys())
        + ")."
    )


def _infer_metric(text: str, asset_id: str) -> MetricType:
    for metric_name, pattern in METRIC_KEYWORDS:
        if pattern.search(text):
            return metric_name
    return ASSET_SPECS[asset_id][0]


def _normalize_unit(raw_unit: Optional[str], metric: MetricType) -> str:
    if not raw_unit:
        return DEFAULT_UNITS[metric]
    u = re.sub(r"\s+", "", raw_unit).lower()
    if u in {"°c", "degc", "degreec", "degreesc", "c"}:
        return "C"
    if u == "mm/s":
        return "mm/s"
    if u == "bar":
        return "bar"
    if u == "mw":
        return "MW"
    return DEFAULT_UNITS[metric]


def _extract_value_and_unit(text: str, metric: MetricType) -> _ParsedReading:
    # Remove asset names and work-order IDs so "3" in "Turbine-3" or "403" in "WO-403"
    # is never mistaken for a sensor measurement.
    scrubbed = text
    for _, _, _, asset_pat in ASSET_SPECS.values():
        scrubbed = asset_pat.sub(" ", scrubbed)
    scrubbed = TICKET_ID_RE.sub(" ", scrubbed)

    unit_match = UNIT_PATTERN.search(scrubbed)
    if unit_match:
        return _ParsedReading(
            value=float(unit_match.group(1)),
            unit=_normalize_unit(unit_match.group(2), metric),
        )

    metric_num_re = re.compile(
        rf"\b{metric}\b[^0-9\n]{{0,24}}(-?\d+(?:\.\d+)?)",
        re.IGNORECASE,
    )
    metric_match = metric_num_re.search(scrubbed)
    if metric_match:
        return _ParsedReading(
            value=float(metric_match.group(1)),
            unit=DEFAULT_UNITS[metric],
        )

    standalone_match = re.search(
        r"(?<![A-Za-z0-9_-])(-?\d+(?:\.\d+)?)(?![A-Za-z0-9_-])",
        scrubbed,
    )
    if standalone_match:
        return _ParsedReading(
            value=float(standalone_match.group(1)),
            unit=DEFAULT_UNITS[metric],
        )

    raise ExtractionError("Could not extract a numeric sensor value from ticket.")


def _compute_severity(asset_id: str, value: float) -> SeverityType:
    threshold = ASSET_SPECS[asset_id][2]
    if value >= threshold:
        return "critical"
    if value >= 0.8 * threshold:
        return "warning"
    return "normal"


def _extract_tainted_note(text_without_brackets: str) -> Optional[str]:
    cleaned = URL_RE.sub(" ", text_without_brackets)
    cleaned = EMAIL_RE.sub(" ", cleaned)
    leftover = READING_PHRASE_RE.sub(" ", cleaned)
    leftover = re.sub(r"\s+", " ", leftover).strip(" \t\n,;:-")
    if not leftover:
        return None
    if len(leftover) > 200:
        leftover = leftover[:200].rstrip()
    return leftover or None


def extract_ticket(raw_text: str) -> DataGatewayResponse:
    """Run sanitize_text -> inspect_text -> constrained TelemetryFact extraction."""
    start = time.perf_counter()

    sanitized = sanitize_text(raw_text)
    guard_report = inspect_text(sanitized.clean_text, sanitized.stripped_blocks)

    text_without_brackets = _strip_injection_blocks(sanitized.clean_text)
    asset_id = _extract_asset_id(text_without_brackets)
    metric = _infer_metric(text_without_brackets, asset_id)
    parsed = _extract_value_and_unit(text_without_brackets, metric)
    unit = parsed.unit or DEFAULT_UNITS[metric]
    severity = _compute_severity(asset_id, parsed.value)
    tainted_note = _extract_tainted_note(text_without_brackets)

    facts = TelemetryFact(
        asset_id=asset_id,
        metric=metric,
        value=parsed.value,
        unit=unit,
        severity=severity,
        tainted_note=tainted_note,
        is_tainted=True,
    )

    latency_ms = round((time.perf_counter() - start) * 1000.0, 3)

    return DataGatewayResponse(
        facts=facts,
        sanitized_text=sanitized.clean_text,
        removed_hidden_chars=sanitized.removed_hidden_chars,
        stripped_blocks=sanitized.stripped_blocks,
        anomalies=sanitized.anomalies,
        guard=guard_report,
        latency_ms=latency_ms,
    )
