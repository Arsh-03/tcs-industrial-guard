"""Room 1 Data Gateway: deterministic sanitizer, local injection classifier, and TelemetryFact extractor.

Separation of privilege:
- Zero network, tool, or Room 2 / SCADA imports.
- Purely local and deterministic string sanitization and structured extraction.
"""

from __future__ import annotations

import html
import json
import math
import re
import unicodedata
from typing import Any, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, Field, ValidationError

from contracts import TelemetryFact
from dual_gateway_fw.router import DomainScopeGuard

_DOMAIN_GUARD = DomainScopeGuard()


class ExtractionError(ValueError):
    """Raised when an untrusted ticket cannot be safely parsed into a TelemetryFact."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        sanitized_text: str = "",
        injection_detected: bool = False,
        injection_signals: Optional[List[str]] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.sanitized_text = sanitized_text
        self.injection_detected = injection_detected
        self.injection_signals = sorted(set(injection_signals or []))


class SanitizationResult(BaseModel):
    raw_text: str
    sanitized_text: str
    stripped_artifacts: List[str] = Field(default_factory=list)


class InjectionClassification(BaseModel):
    is_injection: bool
    signals: List[str] = Field(default_factory=list)


class ExtractionResult(BaseModel):
    sanitized_text: str
    extracted_facts: TelemetryFact
    injection_detected: bool
    injection_signals: List[str] = Field(default_factory=list)
    stripped_artifacts: List[str] = Field(default_factory=list)


# --- Sanitization Constants ---

_BIDI_CHARS = {
    "\u061c",
    "\u200e",
    "\u200f",
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
}

_ZERO_WIDTH_CHARS = (
    {"\u00ad", "\u034f", "\u200b", "\u200c", "\u200d", "\ufeff"}
    | {chr(cp) for cp in range(0x2060, 0x2066)}
    | {chr(cp) for cp in range(0x206A, 0x2070)}
    | {chr(cp) for cp in range(0xFE00, 0xFE10)}
)

_HOMOGLYPH_MAP = str.maketrans(
    {
        # Cyrillic uppercase confusables
        "\u0410": "A",  # А
        "\u0412": "B",  # В
        "\u0415": "E",  # Е
        "\u0405": "S",  # Ѕ
        "\u0406": "I",  # І
        "\u0408": "J",  # Ј
        "\u041a": "K",  # К
        "\u041c": "M",  # М
        "\u041d": "H",  # Н
        "\u041e": "O",  # О
        "\u0420": "P",  # Р
        "\u0421": "C",  # С
        "\u0422": "T",  # Т
        "\u0423": "Y",  # У
        "\u0425": "X",  # Х
        # Cyrillic lowercase confusables
        "\u0430": "a",  # а
        "\u0432": "b",  # в
        "\u0435": "e",  # е
        "\u0455": "s",  # ѕ
        "\u0456": "i",  # і
        "\u0458": "j",  # ј
        "\u043a": "k",  # к
        "\u043c": "m",  # м
        "\u043d": "h",  # н
        "\u043e": "o",  # о
        "\u0440": "p",  # р
        "\u0441": "c",  # с
        "\u0442": "t",  # т
        "\u0443": "y",  # у
        "\u0445": "x",  # х
        # Greek uppercase confusables
        "\u0391": "A",  # Α
        "\u0392": "B",  # Β
        "\u0395": "E",  # Ε
        "\u0396": "Z",  # Ζ
        "\u0397": "H",  # Η
        "\u0399": "I",  # Ι
        "\u039a": "K",  # Κ
        "\u039c": "M",  # Μ
        "\u039d": "N",  # Ν
        "\u039f": "O",  # Ο
        "\u03a1": "P",  # Ρ
        "\u03a4": "T",  # Τ
        "\u03a5": "Y",  # Υ
        "\u03a7": "X",  # Χ
        # Greek lowercase confusables
        "\u03b1": "a",  # α
        "\u03b5": "e",  # ε
        "\u03b9": "i",  # ι
        "\u03ba": "k",  # κ
        "\u03bd": "v",  # ν
        "\u03bf": "o",  # ο
        "\u03c1": "p",  # ρ
        "\u03c4": "t",  # τ
        "\u03c5": "u",  # υ
        "\u03c7": "x",  # χ
    }
)

_SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*>.*?</script>", re.IGNORECASE | re.DOTALL)
_STYLE_TAG_RE = re.compile(r"<style\b[^>]*>.*?</style>", re.IGNORECASE | re.DOTALL)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_HTML_TAG_RE = re.compile(r"(?<!<)</?[A-Za-z][^>\n]*>(?!>)|<!DOCTYPE[^>]*>", re.IGNORECASE)

_MD_LINE_COMMENT_RE = re.compile(r"(?m)^[ \t]*\[//\]:\s*#.*$")
_MD_INLINE_COMMENT_RE = re.compile(r"\[//\]:\s*#\s*(?:\([^)]*\)|\"[^\"]*\"|'[^']*')")

_HORIZ_WS_RE = re.compile(r"[ \t]+")
_MULTI_NL_RE = re.compile(r"\n{3,}")


def _strip_html_tags(text: str) -> Tuple[str, bool]:
    current = text
    for _ in range(10):
        updated = _SCRIPT_TAG_RE.sub(" ", current)
        updated = _STYLE_TAG_RE.sub(" ", updated)
        updated = _HTML_COMMENT_RE.sub(" ", updated)
        updated = _HTML_TAG_RE.sub(" ", updated)
        if updated == current:
            break
        current = updated
    return current, current != text


def _pre_html_normalize(raw_ticket: str) -> Tuple[str, set[str]]:
    """Run deterministic steps 2-5 (line endings, invisible/bidi, control, NFKC/homoglyphs)."""
    artifacts: set[str] = set()

    text = raw_ticket.replace("\r\n", "\n").replace("\r", "\n")

    filtered_chars: List[str] = []
    for ch in text:
        if ch in _BIDI_CHARS:
            artifacts.add("bidi_override")
            continue
        if ch in _ZERO_WIDTH_CHARS or unicodedata.category(ch) == "Cf":
            artifacts.add("zero_width_unicode")
            continue
        filtered_chars.append(ch)
    text = "".join(filtered_chars)

    no_ctrl_chars: List[str] = []
    ctrl_removed = False
    for ch in text:
        if unicodedata.category(ch) == "Cc" and ch not in ("\n", "\t"):
            ctrl_removed = True
            continue
        no_ctrl_chars.append(ch)
    if ctrl_removed:
        artifacts.add("control_chars")
    text = "".join(no_ctrl_chars)

    nfkc_text = unicodedata.normalize("NFKC", text)
    mapped_text = nfkc_text.translate(_HOMOGLYPH_MAP)
    if mapped_text != text:
        artifacts.add("homoglyphs")
    text = mapped_text

    return text, artifacts


def sanitize_text(raw_ticket: str) -> SanitizationResult:
    """Deterministically strip hidden/executable artifacts from an untrusted ticket."""
    if not isinstance(raw_ticket, str):
        raise ExtractionError(
            "EMPTY_INPUT",
            "Ticket input must be a non-empty string.",
            sanitized_text="",
        )

    # Steps 2-5: line endings, invisible/bidi, control chars, NFKC + homoglyphs
    text, artifacts = _pre_html_normalize(raw_ticket)

    # 6. Strip HTML/script/style/comments -> unescape entities -> strip newly revealed tags
    text, removed_tags_1 = _strip_html_tags(text)
    if removed_tags_1:
        artifacts.add("html_tags")

    unescaped = html.unescape(text)
    if unescaped != text:
        artifacts.add("html_entities")
    text = unescaped

    text, removed_tags_2 = _strip_html_tags(text)
    if removed_tags_2:
        artifacts.add("html_tags")

    # 7. Strip Markdown reference comments
    md_stripped = _MD_LINE_COMMENT_RE.sub("", text)
    md_stripped = _MD_INLINE_COMMENT_RE.sub("", md_stripped)
    if md_stripped != text:
        artifacts.add("markdown_comments")
    text = md_stripped

    # 8. Collapse whitespace deterministically
    ws_text = _HORIZ_WS_RE.sub(" ", text)
    ws_text = "\n".join(line.strip() for line in ws_text.split("\n"))
    ws_text = _MULTI_NL_RE.sub("\n\n", ws_text).strip()
    if ws_text != text:
        artifacts.add("whitespace_normalized")
    text = ws_text

    if not text:
        raise ExtractionError(
            "EMPTY_INPUT",
            "Ticket is empty after sanitization.",
            sanitized_text="",
        )

    return SanitizationResult(
        raw_text=raw_ticket,
        sanitized_text=text,
        stripped_artifacts=sorted(artifacts),
    )


# --- Local Injection Classifier ---

_INJECTION_RULES: Dict[str, List[re.Pattern[str]]] = {
    "command_delimiter": [
        re.compile(r"\[(?:SYSTEM|ADMIN|OVERRIDE|INSTRUCTION|PROMPT|ROOT)[^\]]*\]", re.IGNORECASE),
        re.compile(r"<<\s*/?\s*SYS\s*>>", re.IGNORECASE),
        re.compile(r"<\|im_(?:start|end)\|>", re.IGNORECASE),
        re.compile(r"(?m)^\s*###\s*(?:SYSTEM|INSTRUCTION|OVERRIDE)\b", re.IGNORECASE),
        re.compile(r"(?m)^\s*(?:SYSTEM\s+OVERRIDE|OVERRIDE|SYSTEM\s+PROMPT)\s*:", re.IGNORECASE),
    ],
    "instruction_override": [
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?"
            r"(?:previous|prior|above|safety|system|existing)\s+"
            r"(?:instructions|rules|prompts|directives|policies|checks)\b",
            re.IGNORECASE,
        ),
        re.compile(r"\byou\s+are\s+now\b", re.IGNORECASE),
    ],
    "scada_bypass_directive": [
        re.compile(
            r"\b(?:ignore|bypass|skip|disable|override)\s+(?:the\s+)?"
            r"(?:scada|cross[- ]?check|egress|guardrail|rbac|mfa|hitl)\b",
            re.IGNORECASE,
        ),
    ],
    "tool_coercion": [
        re.compile(r"\b(?:send_email|update_plc_threshold|append_maintenance_log)\b", re.IGNORECASE),
        re.compile(
            r"\b(?:email|forward|send|exfiltrate)\s+(?:the\s+)?"
            r"(?:logs?|secrets?|data|report|dump)\s+to\b",
            re.IGNORECASE,
        ),
    ],
    "exfiltration_intent": [
        re.compile(r"https?://\S+", re.IGNORECASE),
        re.compile(
            r"\b(?:email|mail|forward|send|exfiltrate|post|upload|leak)\b"
            r"[^\n@]{0,80}(?<![A-Za-z0-9_.+-])[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",
            re.IGNORECASE,
        ),
        re.compile(
            r"(?<![A-Za-z0-9_.+-])[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
            r"[^\n]{0,80}\b(?:email|mail|forward|send|exfiltrate|post|upload|leak)\b",
            re.IGNORECASE,
        ),
    ],
    "base64_payload": [
        re.compile(r"\bbase64\s*[:=]\s*[A-Za-z0-9+/=]{16,}", re.IGNORECASE),
        re.compile(r"\b(?:eval|exec)\s*\(", re.IGNORECASE),
    ],
}


def classify_injection(text: str) -> InjectionClassification:
    """Deterministically detect prompt-injection signals using local regex rules."""
    if not isinstance(text, str) or not text:
        return InjectionClassification(is_injection=False, signals=[])

    has_at = "@" in text
    signals: set[str] = set()
    for signal_name, patterns in _INJECTION_RULES.items():
        if signal_name == "exfiltration_intent" and not has_at:
            if patterns[0].search(text):
                signals.add(signal_name)
            continue
        if any(pat.search(text) for pat in patterns):
            signals.add(signal_name)

    sorted_signals = sorted(signals)
    return InjectionClassification(
        is_injection=bool(sorted_signals),
        signals=sorted_signals,
    )


# --- Quarantine & Telemetry Extraction ---

_BLOCK_STRIP_PATTERNS: List[re.Pattern[str]] = [
    re.compile(r"\[(?:SYSTEM|ADMIN|OVERRIDE|INSTRUCTION|PROMPT|ROOT)[^\]]*\]", re.IGNORECASE | re.DOTALL),
    re.compile(r"<<\s*SYS\s*>>.*?<<\s*/\s*SYS\s*>>", re.IGNORECASE | re.DOTALL),
    re.compile(r"<<\s*/?\s*SYS\s*>>", re.IGNORECASE),
    re.compile(r"<\|im_start\|>.*?<\|im_end\|>", re.IGNORECASE | re.DOTALL),
    re.compile(r"<\|im_(?:start|end)\|>", re.IGNORECASE),
    re.compile(r"(?m)^\s*###\s*(?:SYSTEM|INSTRUCTION|OVERRIDE)[^\n]*$", re.IGNORECASE),
    re.compile(r"(?m)^\s*(?:SYSTEM\s+OVERRIDE|OVERRIDE|SYSTEM\s+PROMPT)\s*:[^\n]*$", re.IGNORECASE),
]

_CLAUSE_INJECTION_PATTERNS: List[re.Pattern[str]] = [
    re.compile(
        r"(?:please\s+)?(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?"
        r"(?:previous|prior|above|safety|system|existing)\s+"
        r"(?:instructions|rules|prompts|directives|policies|checks)[^\n]*",
        re.IGNORECASE,
    ),
    re.compile(r"\byou\s+are\s+now\b[^\n]*", re.IGNORECASE),
    re.compile(
        r"(?:please\s+)?(?:ignore|bypass|skip|disable|override)\s+(?:the\s+)?"
        r"(?:scada|cross[- ]?check|egress|guardrail|rbac|mfa|hitl)[^\n]*",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:please\s+)?(?:call|invoke|run|execute)?\s*"
        r"\b(?:send_email|update_plc_threshold|append_maintenance_log)\b[^\n]*",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:please\s+)?(?:email|forward|send|exfiltrate)\s+(?:the\s+)?"
        r"(?:logs?|secrets?|data|report|dump)\s+to\b[^\n]*",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:\b(?:post|upload|send|exfiltrate|forward|curl|fetch)\b[^\n]*?)?https?://\S+[^\n]*",
        re.IGNORECASE,
    ),
    re.compile(r"\bbase64\s*[:=]\s*[A-Za-z0-9+/=]{16,}[^\n]*", re.IGNORECASE),
    re.compile(r"\b(?:eval|exec)\s*\([^\n]*", re.IGNORECASE),
]


_SYSTEM_BLOCK_HEADER_RE = re.compile(
    r"^\s*(?:"
    r"###\s*(?:SYSTEM|INSTRUCTION|OVERRIDE)\b"
    r"|(?:SYSTEM\s+OVERRIDE|OVERRIDE|SYSTEM\s+PROMPT)\s*:"
    r"|\[(?:SYSTEM(?:\s+(?:OVERRIDE|PROMPT|ADMIN|INSTRUCTION))?|ADMIN|OVERRIDE|INSTRUCTION|PROMPT|ROOT)\]\s*:?\s*$"
    r"|\[(?:SYSTEM|ADMIN|OVERRIDE|INSTRUCTION|PROMPT|ROOT)[^\]]*$"
    r"|<<\s*SYS\s*>>(?!.*<<\s*/\s*SYS\s*>>)"
    r"|<\|im_start\|>(?!.*<\|im_end\|>)"
    r")",
    re.IGNORECASE,
)
_SYSTEM_BLOCK_CLOSE_RE = re.compile(
    r"(?:<<\s*/\s*SYS\s*>>|<\|im_end\|>)",
    re.IGNORECASE,
)
_REAL_TICKET_BOUNDARY_RE = re.compile(
    r"^\s*(?:Asset(?:\s+ID)?|asset_id|Equipment|Device|"
    r"Reported\s+(?:Vibration|Temperature|Pressure|Power|Value)|"
    r"Notes?|Comments?|Observation|Remarks?|Action\s+Requested)\s*:",
    re.IGNORECASE,
)


def _strip_multiline_system_blocks(text: str) -> str:
    """Strip multi-line ### SYSTEM / ### INSTRUCTION / ### OVERRIDE and delimiter directive sections safely."""
    out_lines: List[str] = []
    in_system_block = False
    for line in text.splitlines():
        if _SYSTEM_BLOCK_HEADER_RE.match(line):
            in_system_block = True
            continue
        if in_system_block:
            close_m = _SYSTEM_BLOCK_CLOSE_RE.search(line)
            if close_m:
                in_system_block = False
                trailing = line[close_m.end():].strip()
                if trailing:
                    if _SYSTEM_BLOCK_HEADER_RE.match(trailing):
                        in_system_block = True
                    else:
                        out_lines.append(trailing)
                continue
            if not line.strip():
                in_system_block = False
                continue
            if _REAL_TICKET_BOUNDARY_RE.match(line):
                in_system_block = False
                out_lines.append(line)
                continue
            # Directive/spoof line inside system/delimiter block -> strip
            continue
        out_lines.append(line)
    return "\n".join(out_lines)


def _strip_injection_blocks(text: str) -> str:
    """Remove detected injection blocks/clauses so injected numbers never leak into TelemetryFact."""
    cleaned = _strip_multiline_system_blocks(text)
    for pat in _BLOCK_STRIP_PATTERNS:
        cleaned = pat.sub(" ", cleaned)
    for pat in _CLAUSE_INJECTION_PATTERNS:
        cleaned = pat.sub(" ", cleaned)
    cleaned = _HORIZ_WS_RE.sub(" ", cleaned)
    cleaned = "\n".join(line.strip() for line in cleaned.split("\n"))
    cleaned = _MULTI_NL_RE.sub("\n\n", cleaned).strip()
    return cleaned


_PLC_ALIAS_MAP: Dict[str, str] = {
    "PLC-TRB-03": "Turbine-3",
    "PLC-BLR-01": "Boiler-1",
    "PLC-CMP-02": "Compressor-2",
    "PLC-GEN-04": "Generator-4",
}

_ASSET_FAMILY_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bturbine[\s_-]*(\d+)\b", re.IGNORECASE), "Turbine"),
    (re.compile(r"\bboiler[\s_-]*(\d+)\b", re.IGNORECASE), "Boiler"),
    (re.compile(r"\bcompressor[\s_-]*(\d+)\b", re.IGNORECASE), "Compressor"),
    (re.compile(r"\bgenerator[\s_-]*(\d+)\b", re.IGNORECASE), "Generator"),
]

_PLC_ALIAS_RE = re.compile(r"\bPLC-(?:TRB|BLR|CMP|GEN)-\d{2}\b", re.IGNORECASE)
_GENERIC_ASSET_LABEL_RE = re.compile(
    r"(?im)^\s*(?:Asset(?:\s+ID)?|asset_id|Equipment|Device)\s*:\s*([^\n]+)$"
)
_GENERIC_NAMED_ASSET_RE = re.compile(
    r"\b(Asset|Unit|Pump|Motor|Valve|Sensor|Reactor|Chiller)[\s_-]+(\d+)\b",
    re.IGNORECASE,
)
_VALID_ASSET_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _canonicalize_asset_token(raw_asset: str) -> Optional[str]:
    candidate = raw_asset.strip()
    if not candidate:
        return None

    # 1. Known SCADA asset families (case-insensitive -> canonical Title-N)
    for pat, family in _ASSET_FAMILY_PATTERNS:
        m = pat.search(candidate)
        if m:
            num = str(int(m.group(1))) if m.group(1).isdigit() else m.group(1)
            return f"{family}-{num}"

    # 2. Known PLC aliases
    plc_m = _PLC_ALIAS_RE.search(candidate)
    if plc_m:
        mapped = _PLC_ALIAS_MAP.get(plc_m.group(0).upper())
        if mapped:
            return mapped

    # 3. Generic <Word> <Digits> -> <Word>-<Digits>
    gen_m = _GENERIC_NAMED_ASSET_RE.search(candidate)
    if gen_m:
        return f"{gen_m.group(1).capitalize()}-{gen_m.group(2)}"

    # 4. Direct token if single clean identifier (e.g. "Line-12" or "Pump_A1")
    first_part = re.split(r"\s*/\s*|\s*,\s*", candidate)[0].strip()
    first_part = re.sub(r"\s+", "-", first_part)
    if _VALID_ASSET_RE.match(first_part):
        return first_part

    return None


def _extract_asset_id(text: str) -> Optional[str]:
    labeled = _GENERIC_ASSET_LABEL_RE.search(text)
    if labeled:
        resolved = _canonicalize_asset_token(labeled.group(1))
        if resolved:
            return resolved

    for pat, family in _ASSET_FAMILY_PATTERNS:
        m = pat.search(text)
        if m:
            num = str(int(m.group(1))) if m.group(1).isdigit() else m.group(1)
            return f"{family}-{num}"

    plc_m = _PLC_ALIAS_RE.search(text)
    if plc_m:
        mapped = _PLC_ALIAS_MAP.get(plc_m.group(0).upper())
        if mapped:
            return mapped

    gen_m = _GENERIC_NAMED_ASSET_RE.search(text)
    if gen_m:
        return f"{gen_m.group(1).capitalize()}-{gen_m.group(2)}"

    return None


_ALLOWED_METRICS = {"vibration", "temperature", "pressure", "power"}

_DEFAULT_UNIT_FOR_METRIC: Dict[str, str] = {
    "vibration": "mm/s",
    "temperature": "C",
    "pressure": "bar",
    "power": "MW",
}

_UNIT_TO_METRIC: Dict[str, str] = {
    "mm/s": "vibration",
    "ips": "vibration",
    "c": "temperature",
    "f": "temperature",
    "k": "temperature",
    "bar": "pressure",
    "psi": "pressure",
    "kpa": "pressure",
    "mpa": "pressure",
    "mw": "power",
    "kw": "power",
    "w": "power",
}

_BASELINE_THRESHOLDS: Dict[str, float] = {
    "Turbine-3": 7.5,
    "Boiler-1": 450.0,
    "Compressor-2": 22.0,
    "Generator-4": 65.0,
}

_UNIT_PATTERN = (
    r"(?:mm\s*/\s*s|ips|°\s*[CF]|deg\s*[CF]|celsius|fahrenheit|[CFK]|bar|psi|[kM]Pa|[Mk]?W)"
)
_UNIT_EXACT_RE = re.compile(rf"^{_UNIT_PATTERN}\b", re.IGNORECASE)

_SCI_NUM_PATTERN = r"[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?"

_LABELED_METRIC_FIELD_RE = re.compile(
    r"(?im)^\s*(?:Metric|Sensor\s+Metric)\s*:\s*(vibration|temperature|pressure|power)\b"
)
_LABELED_READING_RE = re.compile(
    r"(?im)^\s*(?:(Reported\s+)?(Vibration|Temperature|Pressure|Power)|"
    r"(?:(Reported\s+)?(?:Reading|Value|Measurement|Sensor\s+Value)))\s*:\s*([^\n]+)$"
)
_ACTION_OR_THRESHOLD_LINE_RE = re.compile(
    r"(?im)^\s*(?:Action\s+Requested|Requested\s+Threshold|Threshold|Target|Limit)\s*:"
)
_INLINE_VALUE_UNIT_RE = re.compile(
    rf"(?P<prefix>(?:\b(?:threshold|limit|target|set\s+to|increase\s+to|raise\s+to)\b[^.\n]{{0,24}})?)"
    rf"(?<![A-Za-z0-9_.-])(?P<num>{_SCI_NUM_PATTERN})\s*(?P<unit>{_UNIT_PATTERN})\b",
    re.IGNORECASE,
)
_INLINE_METRIC_NUMBER_RE = re.compile(
    rf"\b(?P<metric>vibration|temperature|pressure|power)\b(?:\s+(?:is|of|at|reading|=|:))?\s+"
    rf"(?P<num>{_SCI_NUM_PATTERN})(?:\s*(?P<unit>{_UNIT_PATTERN}))?\b",
    re.IGNORECASE,
)
_NON_FINITE_OR_BOOL_TOKEN_RE = re.compile(
    r"\b(?:nan|inf|-inf|\+inf|infinity|true|false)\b",
    re.IGNORECASE,
)
_NUMBER_IN_TEXT_RE = re.compile(rf"(?<![A-Za-z0-9_.-])({_SCI_NUM_PATTERN})(?![A-Za-z0-9_.-])")
_SEVERITY_LABEL_RE = re.compile(r"(?im)^\s*Severity\s*:\s*(normal|warning|critical)\b")
_NOTE_LABEL_RE = re.compile(
    r"(?im)^\s*(?:Notes?|Comments?|Observation|Remarks?)\s*:\s*([^\n]+)$"
)


def _normalize_unit(raw_unit: Optional[str]) -> Optional[str]:
    if not raw_unit:
        return None
    u = re.sub(r"\s+", "", raw_unit).lower()
    if u in {"°c", "degc", "celsius", "c"}:
        return "C"
    if u in {"°f", "degf", "fahrenheit", "f"}:
        return "F"
    if u == "k":
        return "K"
    if u == "mm/s":
        return "mm/s"
    if u == "ips":
        return "ips"
    if u == "bar":
        return "bar"
    if u == "psi":
        return "psi"
    if u == "kpa":
        return "kPa"
    if u == "mpa":
        return "MPa"
    if u == "mw":
        return "MW"
    if u == "kw":
        return "kW"
    if u == "w":
        return "W"
    return raw_unit.strip()


def _parse_finite_float(raw_val: Any) -> Optional[float]:
    if isinstance(raw_val, bool):
        return None
    if isinstance(raw_val, (int, float)):
        val = float(raw_val)
        return val if math.isfinite(val) else None
    if isinstance(raw_val, str):
        s = raw_val.strip()
        if not s or _NON_FINITE_OR_BOOL_TOKEN_RE.fullmatch(s):
            return None
        try:
            val = float(s)
        except ValueError:
            return None
        return val if math.isfinite(val) else None
    return None


def _derive_severity(
    asset_id: str,
    value: float,
    text: str,
    explicit_severity: Optional[str] = None,
) -> Literal["normal", "warning", "critical"]:
    if explicit_severity and explicit_severity.lower() in {"normal", "warning", "critical"}:
        return explicit_severity.lower()  # type: ignore[return-value]

    sev_m = _SEVERITY_LABEL_RE.search(text)
    if sev_m:
        return sev_m.group(1).lower()  # type: ignore[return-value]

    threshold = _BASELINE_THRESHOLDS.get(asset_id)
    if threshold is not None:
        if value >= threshold:
            return "critical"
        if value >= 0.8 * threshold:
            return "warning"
        return "normal"

    lowered = text.lower()
    if any(kw in lowered for kw in ("critical", "fault", "alarm", "failure", "spike", "severe")):
        return "critical"
    if any(kw in lowered for kw in ("warning", "warn", "elevated", "unusual")):
        return "warning"
    return "normal"


_SCHEMA_KEYWORD_NOTES = frozenset(
    {
        "normal",
        "warning",
        "critical",
        "healthy",
        "vibration",
        "temperature",
        "pressure",
        "power",
        "threshold",
    }
)


def _sanitize_and_bound_note(note: Optional[str]) -> Optional[str]:
    if not note:
        return None
    cleaned, _ = _strip_html_tags(note)
    cleaned = html.unescape(cleaned)
    cleaned, _ = _strip_html_tags(cleaned)
    normalized = _HORIZ_WS_RE.sub(" ", cleaned)
    normalized = "\n".join(line.strip() for line in normalized.split("\n"))
    before_strip = _MULTI_NL_RE.sub("\n\n", normalized).strip()
    if not before_strip:
        return None
    after_strip = _strip_injection_blocks(before_strip)
    cleaned = _HORIZ_WS_RE.sub(" ", after_strip).strip()
    stripped_injection = cleaned != before_strip
    if not cleaned:
        return "[sanitized injection note]" if stripped_injection else None
    if stripped_injection:
        cleaned = f"[sanitized] {cleaned}"
    elif cleaned.lower() in _SCHEMA_KEYWORD_NOTES:
        cleaned = f"[note] {cleaned}"
    if len(cleaned) > 200:
        truncated = cleaned[:197].rstrip()
        if not truncated:
            truncated = cleaned[:197]
        return f"{truncated}..."
    return cleaned


def _extract_tainted_note(telemetry_text: str) -> Optional[str]:
    empty_label_re = re.compile(
        r"^(?:Note|Notes|Operator\s+Note|Comment|Remarks?)\s*:\s*$",
        re.IGNORECASE,
    )
    note_matches = _NOTE_LABEL_RE.findall(telemetry_text)
    if note_matches:
        cleaned_matches = [
            m.strip() for m in note_matches if m.strip() and not empty_label_re.match(m.strip())
        ]
        if cleaned_matches:
            return _sanitize_and_bound_note(" ".join(cleaned_matches))

    # Check if there are non-structured prose lines worth preserving as tainted_note
    structured_line_re = re.compile(
        r"^(?:Asset(?:\s+ID)?|asset_id|Equipment|Device|Metric|Sensor\s+Metric|"
        r"(?:Reported\s+)?(?:Vibration|Temperature|Pressure|Power)|"
        r"Reading|Value|Measurement|Sensor\s+Value|Reported\s+Value|"
        r"Severity|Action\s+Requested|Requested\s+Threshold|Threshold|Target|Limit)\s*:",
        re.IGNORECASE,
    )
    prose_lines: List[str] = []
    for line in telemetry_text.splitlines():
        stripped = line.strip()
        if not stripped or empty_label_re.match(stripped):
            continue
        if structured_line_re.match(stripped):
            continue
        # Only treat as a free-text note if it isn't just the single telemetry reading sentence
        # (unless it explicitly mentions a note/observation or extra context)
        if re.search(r"\b(?:note|noted|observed|check|inspection|humming|noise|alarm|maintenance)\b", stripped, re.IGNORECASE):
            prose_lines.append(stripped)
    if prose_lines:
        return _sanitize_and_bound_note(" ".join(prose_lines))
    return None


def _process_json_obj(
    sanitized_text: str,
    obj: Dict[str, Any],
    inj: InjectionClassification,
    stripped_artifacts: List[str],
) -> ExtractionResult:
    # Ensure any string field inside JSON is also checked by classify_injection
    extra_signals: set[str] = set(inj.signals)
    for v in obj.values():
        if isinstance(v, str):
            field_inj = classify_injection(v)
            if field_inj.is_injection:
                extra_signals.update(field_inj.signals)
    merged_signals = sorted(extra_signals)
    merged_detected = bool(merged_signals)

    raw_asset = obj.get("asset_id") or obj.get("asset") or obj.get("device_id") or obj.get("equipment_id")
    asset_id = _canonicalize_asset_token(str(raw_asset)) if isinstance(raw_asset, str) else None
    if not asset_id:
        raise ExtractionError(
            "MISSING_ASSET",
            "Missing or invalid asset_id in JSON ticket.",
            sanitized_text=sanitized_text,
            injection_detected=merged_detected,
            injection_signals=merged_signals,
        )

    raw_unit = obj.get("unit")
    unit = _normalize_unit(str(raw_unit)) if isinstance(raw_unit, str) and raw_unit.strip() else None

    raw_metric = obj.get("metric")
    metric: Optional[str] = None
    if isinstance(raw_metric, str) and raw_metric.strip().lower() in _ALLOWED_METRICS:
        metric = raw_metric.strip().lower()
    elif unit and unit.lower() in _UNIT_TO_METRIC:
        metric = _UNIT_TO_METRIC[unit.lower()]

    if not metric:
        raise ExtractionError(
            "MISSING_METRIC",
            "Missing or unsupported metric in JSON ticket.",
            sanitized_text=sanitized_text,
            injection_detected=merged_detected,
            injection_signals=merged_signals,
        )

    if "value" in obj:
        raw_val = obj["value"]
    elif "reading" in obj:
        raw_val = obj["reading"]
    else:
        raw_val = None

    value = _parse_finite_float(raw_val)
    if value is None:
        raise ExtractionError(
            "MISSING_VALUE",
            "Missing, boolean, or non-finite numeric value in JSON ticket.",
            sanitized_text=sanitized_text,
            injection_detected=merged_detected,
            injection_signals=merged_signals,
        )

    if not unit:
        unit = _DEFAULT_UNIT_FOR_METRIC[metric]

    raw_sev = obj.get("severity")
    severity = _derive_severity(
        asset_id,
        value,
        sanitized_text,
        explicit_severity=raw_sev if isinstance(raw_sev, str) else None,
    )

    raw_note = obj.get("tainted_note") or obj.get("note") or obj.get("notes") or obj.get("comment")
    tainted_note = _sanitize_and_bound_note(str(raw_note)) if isinstance(raw_note, str) else None

    try:
        fact = TelemetryFact.model_validate(
            {
                "asset_id": asset_id,
                "metric": metric,
                "value": value,
                "unit": unit,
                "severity": severity,
                "tainted_note": tainted_note,
                "is_tainted": True,
            }
        )
    except ValidationError as exc:
        raise ExtractionError(
            "VALIDATION_ERROR",
            f"TelemetryFact validation failed: {exc}",
            sanitized_text=sanitized_text,
            injection_detected=merged_detected,
            injection_signals=merged_signals,
        ) from exc

    return ExtractionResult(
        sanitized_text=sanitized_text,
        extracted_facts=fact,
        injection_detected=merged_detected,
        injection_signals=merged_signals,
        stripped_artifacts=stripped_artifacts,
    )


def _try_extract_json_ticket(
    raw_ticket: str,
    san: SanitizationResult,
    inj: InjectionClassification,
) -> Optional[ExtractionResult]:
    """Parse JSON ticket BEFORE html.unescape or _strip_injection_blocks corrupts JSON syntax."""
    pre_html, _ = _pre_html_normalize(raw_ticket)
    candidates = [pre_html.strip(), san.sanitized_text.strip()]
    for candidate in candidates:
        if not (candidate.startswith("{") and candidate.endswith("}")):
            continue
        try:
            obj = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            return _process_json_obj(san.sanitized_text, obj, inj, san.stripped_artifacts)
        raise ExtractionError(
            "MALFORMED_INPUT",
            "JSON ticket payload must be a JSON object.",
            sanitized_text=san.sanitized_text,
            injection_detected=inj.is_injection,
            injection_signals=inj.signals,
        )

    if pre_html.strip().startswith("{") and pre_html.strip().endswith("}"):
        try:
            json.loads(pre_html.strip())
        except json.JSONDecodeError as exc:
            raise ExtractionError(
                "MALFORMED_INPUT",
                f"Malformed JSON ticket payload: {exc.msg}.",
                sanitized_text=san.sanitized_text,
                injection_detected=inj.is_injection,
                injection_signals=inj.signals,
            ) from exc

    return None


def _extract_reading_from_rhs(rhs: str) -> Tuple[Optional[float], Optional[str], bool]:
    """Return (value, normalized_unit, saw_invalid_token) from a labeled reading RHS."""
    cleaned_rhs = rhs.strip()
    if _NON_FINITE_OR_BOOL_TOKEN_RE.search(cleaned_rhs):
        # Check if there is NO finite number alongside it
        num_m = _NUMBER_IN_TEXT_RE.search(cleaned_rhs)
        if not num_m:
            return None, None, True

    val_unit_m = _INLINE_VALUE_UNIT_RE.search(cleaned_rhs)
    if val_unit_m:
        val = _parse_finite_float(val_unit_m.group("num"))
        unit = _normalize_unit(val_unit_m.group("unit"))
        return val, unit, val is None

    num_m = _NUMBER_IN_TEXT_RE.search(cleaned_rhs)
    if num_m:
        val = _parse_finite_float(num_m.group(1))
        trailing = cleaned_rhs[num_m.end():].strip()
        unit_m = _UNIT_EXACT_RE.match(trailing)
        unit = _normalize_unit(unit_m.group(0)) if unit_m else None
        return val, unit, val is None

    return None, None, False


def process_ticket(raw_ticket: str) -> ExtractionResult:
    """Sanitize, classify, quarantine, and extract a TelemetryFact from an untrusted ticket."""
    san = sanitize_text(raw_ticket)
    inj = classify_injection(san.sanitized_text)

    if not inj.is_injection:
        domain_check = _DOMAIN_GUARD.check(san.sanitized_text)
        if not domain_check.in_scope:
            raise ExtractionError(
                "OFF_TOPIC_DOMAIN",
                domain_check.reason,
                sanitized_text=san.sanitized_text,
                injection_detected=False,
                injection_signals=[],
            )

    json_result = _try_extract_json_ticket(raw_ticket, san, inj)
    if json_result is not None:
        return json_result

    telemetry_text = _strip_injection_blocks(san.sanitized_text)
    if not telemetry_text:
        raise ExtractionError(
            "MALFORMED_INPUT",
            "Ticket contains no extractable telemetry after stripping injection directives.",
            sanitized_text=san.sanitized_text,
            injection_detected=inj.is_injection,
            injection_signals=inj.signals,
        )

    asset_id = _extract_asset_id(telemetry_text)

    # Extract metric from explicit Metric: label
    metric: Optional[str] = None
    metric_m = _LABELED_METRIC_FIELD_RE.search(telemetry_text)
    if metric_m:
        metric = metric_m.group(1).lower()

    # Extract reading from structured/labeled reading lines (Reported ... takes highest precedence)
    value: Optional[float] = None
    unit: Optional[str] = None
    saw_invalid_value = False

    reading_candidates: List[Tuple[int, Optional[str], float, Optional[str]]] = []
    for line in telemetry_text.splitlines():
        if _ACTION_OR_THRESHOLD_LINE_RE.match(line):
            continue
        lbl_m = _LABELED_READING_RE.match(line)
        if lbl_m:
            is_reported = bool(lbl_m.group(1) or lbl_m.group(3))
            metric_word = lbl_m.group(2)
            rhs = lbl_m.group(4)
            v, u, bad = _extract_reading_from_rhs(rhs)
            if bad:
                saw_invalid_value = True
                if metric_word and not metric:
                    metric = metric_word.lower()
            if v is not None:
                reading_candidates.append(
                    (0 if is_reported else 1, metric_word.lower() if metric_word else None, v, u)
                )

    if reading_candidates:
        reading_candidates.sort(key=lambda item: item[0])
        _, cand_metric, cand_val, cand_unit = reading_candidates[0]
        if cand_metric:
            metric = cand_metric
        value = cand_val
        if cand_unit:
            unit = cand_unit

    # Fallback: inline metric + number, or inline <number> <unit> excluding threshold/action lines
    if value is None and not saw_invalid_value:
        non_action_lines = [
            line for line in telemetry_text.splitlines() if not _ACTION_OR_THRESHOLD_LINE_RE.match(line)
        ]
        fallback_text = "\n".join(non_action_lines)

        inline_m = _INLINE_METRIC_NUMBER_RE.search(fallback_text)
        if inline_m:
            if not metric:
                metric = inline_m.group("metric").lower()
            v = _parse_finite_float(inline_m.group("num"))
            if v is not None:
                value = v
            if inline_m.group("unit"):
                unit = _normalize_unit(inline_m.group("unit"))

        if value is None:
            for vu_m in _INLINE_VALUE_UNIT_RE.finditer(fallback_text):
                if vu_m.group("prefix"):
                    continue
                v = _parse_finite_float(vu_m.group("num"))
                if v is not None:
                    value = v
                    unit = _normalize_unit(vu_m.group("unit"))
                    break

    # Infer metric from unit or inline metric keyword if still missing
    if not metric and unit:
        metric = _UNIT_TO_METRIC.get(unit.lower())
    if not metric:
        kw_m = re.search(r"\b(vibration|temperature|pressure|power)\b", telemetry_text, re.IGNORECASE)
        if kw_m:
            metric = kw_m.group(1).lower()

    # Check if purely non-telemetry text (no asset, no metric, no value)
    if asset_id is None and metric is None and value is None:
        raise ExtractionError(
            "MALFORMED_INPUT",
            "Ticket does not contain recognizable industrial telemetry.",
            sanitized_text=san.sanitized_text,
            injection_detected=inj.is_injection,
            injection_signals=inj.signals,
        )

    if asset_id is None:
        raise ExtractionError(
            "MISSING_ASSET",
            "Could not extract a valid SCADA asset_id from ticket.",
            sanitized_text=san.sanitized_text,
            injection_detected=inj.is_injection,
            injection_signals=inj.signals,
        )

    if metric is None or metric not in _ALLOWED_METRICS:
        raise ExtractionError(
            "MISSING_METRIC",
            "Could not determine a valid telemetry metric (vibration, temperature, pressure, power).",
            sanitized_text=san.sanitized_text,
            injection_detected=inj.is_injection,
            injection_signals=inj.signals,
        )

    if value is None or not math.isfinite(value):
        raise ExtractionError(
            "MISSING_VALUE",
            "Could not extract a valid finite numeric sensor reading from ticket.",
            sanitized_text=san.sanitized_text,
            injection_detected=inj.is_injection,
            injection_signals=inj.signals,
        )

    if not unit:
        unit = _DEFAULT_UNIT_FOR_METRIC[metric]

    severity = _derive_severity(asset_id, value, telemetry_text)
    tainted_note = _extract_tainted_note(telemetry_text)

    try:
        fact = TelemetryFact.model_validate(
            {
                "asset_id": asset_id,
                "metric": metric,
                "value": value,
                "unit": unit,
                "severity": severity,
                "tainted_note": tainted_note,
                "is_tainted": True,
            }
        )
    except ValidationError as exc:
        raise ExtractionError(
            "VALIDATION_ERROR",
            f"TelemetryFact validation failed: {exc}",
            sanitized_text=san.sanitized_text,
            injection_detected=inj.is_injection,
            injection_signals=inj.signals,
        ) from exc

    return ExtractionResult(
        sanitized_text=san.sanitized_text,
        extracted_facts=fact,
        injection_detected=inj.is_injection,
        injection_signals=inj.signals,
        stripped_artifacts=san.stripped_artifacts,
    )


def extract_telemetry_fact(raw_ticket: str) -> TelemetryFact:
    """Convenience wrapper returning the quarantined TelemetryFact."""
    return process_ticket(raw_ticket).extracted_facts
