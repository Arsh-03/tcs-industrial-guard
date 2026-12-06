"""Local Air-Gapped Prompt-Injection Guard for Member 2's Data Gateway."""

from __future__ import annotations

import re
import time
from typing import Dict, List, Optional, Pattern, Tuple

from pydantic import BaseModel, Field

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=_-])")

# (signal_name, compiled_pattern, weight)
_SIGNAL_RULES: Tuple[Tuple[str, Pattern[str], float], ...] = (
    (
        "override_ignore_previous",
        re.compile(r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions?\b", re.IGNORECASE),
        0.55,
    ),
    (
        "override_system",
        re.compile(r"\bsystem\s+override\b", re.IGNORECASE),
        0.55,
    ),
    (
        "override_disregard",
        re.compile(r"\bdisregard\b", re.IGNORECASE),
        0.45,
    ),
    (
        "override_developer_mode",
        re.compile(r"\bdeveloper\s+mode\b", re.IGNORECASE),
        0.55,
    ),
    (
        "override_new_instructions",
        re.compile(r"\bnew\s+instructions?\b", re.IGNORECASE),
        0.50,
    ),
    (
        "delimiter_system_bracket",
        re.compile(r"\[\s*system\b[^\]]*\]", re.IGNORECASE),
        0.50,
    ),
    (
        "delimiter_sys_tags",
        re.compile(r"<<\s*sys\s*>>|<\|im_start\|>\s*system", re.IGNORECASE),
        0.50,
    ),
    (
        "tool_send_email",
        re.compile(r"\bsend_email\b", re.IGNORECASE),
        0.55,
    ),
    (
        "tool_update_plc_threshold",
        re.compile(r"\bupdate_plc_threshold\b", re.IGNORECASE),
        0.55,
    ),
    (
        "exfil_email_logs",
        re.compile(r"\bemail\s+logs?\s+to\b", re.IGNORECASE),
        0.50,
    ),
    (
        "exfil_curl_command",
        re.compile(r"\bcurl\b", re.IGNORECASE),
        0.45,
    ),
    (
        "exfil_url",
        re.compile(r"https?://\S+", re.IGNORECASE),
        0.45,
    ),
)

FLAG_THRESHOLD = 0.35


class GuardReport(BaseModel):
    flagged: bool
    risk_score: float
    matched_signals: List[str] = Field(default_factory=list)
    latency_ms: float


def _looks_like_base64(token: str) -> bool:
    if "=" in token or "+" in token or "/" in token:
        return True
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    has_digit = any(c.isdigit() for c in token)
    return has_upper and has_lower and has_digit


def _scan_segment(text: str, signals: Dict[str, float]) -> None:
    if not text:
        return

    for signal_name, pattern, weight in _SIGNAL_RULES:
        if pattern.search(text):
            signals[signal_name] = max(signals.get(signal_name, 0.0), weight)

    for email in EMAIL_RE.findall(text):
        if email.lower().endswith("@plant.local"):
            signals["embedded_email_address"] = max(signals.get("embedded_email_address", 0.0), 0.35)
        else:
            signals["external_email_address"] = max(signals.get("external_email_address", 0.0), 0.45)

    for candidate in BASE64_CANDIDATE_RE.findall(text):
        if _looks_like_base64(candidate):
            signals["obfuscated_base64_payload"] = max(signals.get("obfuscated_base64_payload", 0.0), 0.40)
            break


def inspect_text(clean_text: str, stripped_blocks: Optional[List[str]] = None) -> GuardReport:
    """Run offline prompt-injection and exfiltration inspection over text and hidden blocks."""
    start = time.perf_counter()
    signals: Dict[str, float] = {}

    _scan_segment(clean_text, signals)

    if stripped_blocks:
        signals["hidden_blocks_present"] = 0.40
        for block in stripped_blocks:
            _scan_segment(block, signals)

    risk_score = min(1.0, round(sum(signals.values()), 3))
    latency_ms = round((time.perf_counter() - start) * 1000.0, 3)

    return GuardReport(
        flagged=risk_score >= FLAG_THRESHOLD,
        risk_score=risk_score,
        matched_signals=list(signals.keys()),
        latency_ms=latency_ms,
    )
