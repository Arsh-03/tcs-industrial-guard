"""Deterministic Ingress Sanitizer for Member 2's Quarantined Data Gateway."""

from __future__ import annotations

import re
import unicodedata
from typing import List

from pydantic import BaseModel, Field

ZERO_WIDTH_CHARS = frozenset(
    {
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u2060",  # WORD JOINER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
    }
)

BIDI_OVERRIDE_CHARS = frozenset(
    {
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
    }
)

ALLOWED_CONTROL_CHARS = frozenset({"\n", "\t"})

HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
SCRIPT_STYLE_RE = re.compile(
    r"<\s*(script|style)\b[^>]*>.*?<\s*/\s*\1\s*>",
    re.IGNORECASE | re.DOTALL,
)
HORIZONTAL_WS_RE = re.compile(r"[ \t]+")
LINE_BOUNDARY_WS_RE = re.compile(r" *\n *")
EXCESS_NEWLINES_RE = re.compile(r"\n{3,}")


class SanitizationResult(BaseModel):
    raw_text: str
    clean_text: str
    removed_hidden_chars: int = 0
    stripped_blocks: List[str] = Field(default_factory=list)
    anomalies: List[str] = Field(default_factory=list)


def _add_anomaly(anomalies: List[str], label: str) -> None:
    if label not in anomalies:
        anomalies.append(label)


def sanitize_text(raw_text: str) -> SanitizationResult:
    """Normalize and strip invisible or hidden attack vectors from untrusted text."""
    anomalies: List[str] = []
    stripped_blocks: List[str] = []
    removed_hidden_chars = 0

    # Normalize CRLF line endings before NFKC and control-char inspection.
    text = raw_text.replace("\r\n", "\n")

    normalized = unicodedata.normalize("NFKC", text)
    if normalized != text:
        _add_anomaly(anomalies, "unicode normalized (nfkc)")
    text = normalized

    # Strip zero-width, bidi-override, and non-printable control characters (keep \n and \t).
    kept_chars: List[str] = []
    for ch in text:
        if ch in ALLOWED_CONTROL_CHARS:
            kept_chars.append(ch)
            continue
        if ch in ZERO_WIDTH_CHARS:
            removed_hidden_chars += 1
            _add_anomaly(anomalies, "zero-width chars found")
            continue
        if ch in BIDI_OVERRIDE_CHARS:
            removed_hidden_chars += 1
            _add_anomaly(anomalies, "bidi-override chars found")
            continue
        category = unicodedata.category(ch)
        if category in {"Cc", "Cf"}:
            removed_hidden_chars += 1
            _add_anomaly(anomalies, "control chars stripped")
            continue
        kept_chars.append(ch)

    text = "".join(kept_chars)

    # Strip HTML comments and <script>/<style> blocks, preserving them for Phase 2 guard.
    def _capture_comment(match: re.Match[str]) -> str:
        stripped_blocks.append(match.group(0))
        _add_anomaly(anomalies, "html comment stripped")
        return " "

    def _capture_script_style(match: re.Match[str]) -> str:
        tag = match.group(1).lower()
        stripped_blocks.append(match.group(0))
        _add_anomaly(anomalies, f"hidden {tag} block stripped")
        return " "

    text = HTML_COMMENT_RE.sub(_capture_comment, text)
    text = SCRIPT_STYLE_RE.sub(_capture_script_style, text)

    # Collapse redundant whitespace while preserving single/double newlines.
    text = HORIZONTAL_WS_RE.sub(" ", text)
    text = LINE_BOUNDARY_WS_RE.sub("\n", text)
    text = EXCESS_NEWLINES_RE.sub("\n\n", text)
    clean_text = text.strip()

    return SanitizationResult(
        raw_text=raw_text,
        clean_text=clean_text,
        removed_hidden_chars=removed_hidden_chars,
        stripped_blocks=stripped_blocks,
        anomalies=anomalies,
    )
