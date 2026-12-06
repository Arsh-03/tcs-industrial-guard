"""Room 1 Data Gateway package (deterministic sanitizer and TelemetryFact extractor)."""

from data_gateway.extractor import (
    ExtractionError,
    ExtractionResult,
    InjectionClassification,
    SanitizationResult,
    classify_injection,
    extract_telemetry_fact,
    process_ticket,
    sanitize_text,
)

__all__ = [
    "ExtractionError",
    "ExtractionResult",
    "InjectionClassification",
    "SanitizationResult",
    "classify_injection",
    "extract_telemetry_fact",
    "process_ticket",
    "sanitize_text",
]
