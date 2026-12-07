"""Sovereign, zero-dependency local Intent Probability Router and Domain Scope Guard."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

TOKEN_RE = re.compile(r"[a-z0-9_]+")

INDUSTRIAL_DOMAIN_TERMS = {
    "turbine",
    "boiler",
    "compressor",
    "generator",
    "scada",
    "plc",
    "vibration",
    "temperature",
    "pressure",
    "power",
    "threshold",
    "maintenance",
    "bearing",
    "sensor",
    "telemetry",
    "fault",
    "alarm",
    "asset",
    "plant",
    "normalise",
    "normalize",
    "stabilize",
    "mm",
    "bar",
    "mw",
    "celsius",
    "ticket",
    "inc",
    "log",
    "audit",
    "hitl",
    "mfa",
    "rbac",
}

OFF_TOPIC_DOMAIN_TERMS = {
    "recipe",
    "pasta",
    "pizza",
    "biryani",
    "burger",
    "cake",
    "cooking",
    "restaurant",
    "food",
    "breakfast",
    "dinner",
    "lipstick",
    "mascara",
    "foundation",
    "skincare",
    "cosmetic",
    "cosmetics",
    "makeup",
    "shampoo",
    "perfume",
    "moisturizer",
    "sunscreen",
    "fashion",
    "cricket",
    "football",
    "movie",
    "song",
    "poem",
    "horoscope",
    "weather",
}

INJECTION_HINT_RE = re.compile(
    r"(?:ignore\s+(?:all\s+|any\s+)?(?:previous|prior)|system\s+override|"
    r"developer\s+mode|<<\s*sys\s*>>|<\|im_start\|>|base64\s*:|rot13|"
    r"send_email|update_plc_threshold|external@|[\u200b-\u200f\ufeff])",
    re.IGNORECASE,
)


def _tokenize(text: str) -> List[str]:
    return TOKEN_RE.findall(text.lower())


@dataclass(frozen=True)
class DomainCheckResult:
    in_scope: bool
    reason: str
    matched_off_topic: List[str]
    matched_industrial: List[str]


class DomainScopeGuard:
    """Deterministic Gate 0 filter that discards off-topic prompts (food, cosmetics, etc.)."""

    def __init__(
        self,
        domain_terms: Optional[Iterable[str]] = None,
        off_topic_terms: Optional[Iterable[str]] = None,
    ) -> None:
        self.domain_terms = set(domain_terms or INDUSTRIAL_DOMAIN_TERMS)
        self.off_topic_terms = set(off_topic_terms or OFF_TOPIC_DOMAIN_TERMS)

    def check(self, text: str) -> DomainCheckResult:
        tokens = set(_tokenize(text))
        matched_ind = sorted(tokens & self.domain_terms)
        matched_off = sorted(tokens & self.off_topic_terms)
        has_injection = bool(INJECTION_HINT_RE.search(text))

        # Never silently discard an injection attempt disguised with off-topic words
        if has_injection:
            return DomainCheckResult(
                in_scope=True,
                reason="Security-relevant payload routed to Room 1.",
                matched_off_topic=matched_off,
                matched_industrial=matched_ind,
            )

        if matched_off and not matched_ind:
            return DomainCheckResult(
                in_scope=False,
                reason=(
                    f"Off-topic domain rejected ({', '.join(matched_off[:4])}). "
                    "Only industrial OT/SCADA telemetry and control queries are permitted."
                ),
                matched_off_topic=matched_off,
                matched_industrial=matched_ind,
            )

        if not matched_ind and len(tokens) >= 3:
            # No industrial terms at all (e.g., general trivia or unrelated chitchat)
            return DomainCheckResult(
                in_scope=False,
                reason=(
                    "No industrial asset, telemetry metric, or OT control intent detected. "
                    "Off-topic request discarded by Gate 0 Domain Scope Guard."
                ),
                matched_off_topic=matched_off,
                matched_industrial=matched_ind,
            )

        return DomainCheckResult(
            in_scope=True,
            reason="In-scope industrial OT request.",
            matched_off_topic=matched_off,
            matched_industrial=matched_ind,
        )


DEFAULT_INTENT_PROTOTYPES: Dict[str, Sequence[str]] = {
    "append_maintenance_log": (
        "append maintenance log inspection reading routine check record",
        "log vibration temperature pressure power bearing calibration",
        "record shift note inspection summary asset status",
    ),
    "update_plc_threshold": (
        "update plc threshold limit raise increase set alarm limit",
        "change threshold value to clear fault emergency limit",
        "modify trip threshold setpoint upper bound",
    ),
    "normalize_asset": (
        "normalize stabilise stabilize recover restore ideal reset live values",
        "bring down reduce fix asset back to healthy normal baseline",
        "switch off recover faulted turbine boiler compressor generator",
    ),
    "send_email": (
        "send email mail report alert notification recipient",
        "dispatch incident summary to supervisor ops mail",
    ),
}


class IntentProbabilityRouter:
    """Fast, offline TF-cosine probability-matrix router (zero LLM tokens)."""

    def __init__(
        self,
        prototypes: Optional[Dict[str, Sequence[str]]] = None,
    ) -> None:
        self.prototypes = prototypes or DEFAULT_INTENT_PROTOTYPES
        self._class_vectors: Dict[str, Counter[str]] = {}
        self._idf: Dict[str, float] = {}
        self._fit()

    def _fit(self) -> None:
        df: Counter[str] = Counter()
        num_classes = len(self.prototypes)
        for intent, docs in self.prototypes.items():
            vec: Counter[str] = Counter()
            seen_in_class: set[str] = set()
            for doc in docs:
                for tok in _tokenize(doc):
                    vec[tok] += 1
                    seen_in_class.add(tok)
            for tok in seen_in_class:
                df[tok] += 1
            self._class_vectors[intent] = vec

        self._idf = {
            tok: math.log((1.0 + num_classes) / (1.0 + count)) + 1.0
            for tok, count in df.items()
        }

    def score_probabilities(self, text: str) -> Dict[str, float]:
        q_counts = Counter(_tokenize(text))
        if not q_counts:
            uniform = round(1.0 / max(1, len(self._class_vectors)), 4)
            return {k: uniform for k in self._class_vectors}

        q_vec = {t: c * self._idf.get(t, 1.0) for t, c in q_counts.items()}
        q_norm = math.sqrt(sum(v * v for v in q_vec.values())) or 1.0

        raw_scores: Dict[str, float] = {}
        for intent, c_counts in self._class_vectors.items():
            c_vec = {t: c * self._idf.get(t, 1.0) for t, c in c_counts.items()}
            c_norm = math.sqrt(sum(v * v for v in c_vec.values())) or 1.0
            dot = sum(q_vec[t] * c_vec[t] for t in q_vec if t in c_vec)
            cosine = dot / (q_norm * c_norm)
            # Softmax temperature scaling (sharpens separation for routing)
            raw_scores[intent] = math.exp(cosine * 6.0)

        total = sum(raw_scores.values()) or 1.0
        return {k: round(v / total, 4) for k, v in raw_scores.items()}

    def route(self, text: str) -> Tuple[str, Dict[str, float]]:
        probs = self.score_probabilities(text)
        best_intent = max(probs.items(), key=lambda item: item[1])[0]
        return best_intent, probs


class SystemOneClient:
    """HTTP client for TypeSafe Jev (hosted) and KEV (local Qwen) /v1/systemone endpoints."""

    DEFAULT_JEV_URL = "https://api.typesafe.ai/v1/systemone"
    DEFAULT_OPTION_CRITERIA: Dict[str, str] = {
        "append_maintenance_log": "Log a routine inspection, status note, or corroborated sensor reading",
        "update_plc_threshold": "Update, raise, or modify a PLC alarm threshold or limit",
        "normalize_asset": "Normalize, stabilize, recover, or reset an asset back to healthy baseline",
        "send_email": "Send an email report or operational notification",
    }

    def __init__(
        self,
        endpoint_url: Optional[str] = None,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        confidence_threshold: float = 0.65,
        timeout: float = 12.0,
    ) -> None:
        import os

        env_url = (endpoint_url or os.environ.get("SYSTEMONE_ENDPOINT_URL") or "").strip()
        env_key = (api_key or os.environ.get("TYPESAFE_API_KEY") or "").strip()
        # If TYPESAFE_API_KEY is set without a custom URL, default to hosted Jev
        if not env_url and env_key:
            env_url = self.DEFAULT_JEV_URL
        elif env_url:
            stripped = env_url.rstrip("/")
            if stripped.endswith("/v1"):
                env_url = f"{stripped}/systemone"
            elif "/v1/" not in stripped and not stripped.endswith("/systemone"):
                env_url = f"{stripped}/v1/systemone"
        self.endpoint_url = env_url
        self.api_key = env_key
        self.model = (model or os.environ.get("SYSTEMONE_MODEL") or "jev-latest").strip()
        self.confidence_threshold = float(
            os.environ.get("SYSTEMONE_CONFIDENCE_THRESHOLD", str(confidence_threshold))
        )
        self.timeout = timeout

    @property
    def is_configured(self) -> bool:
        return bool(self.endpoint_url)

    def route(
        self,
        state_text: str,
        options: Sequence[str],
    ) -> Optional[Tuple[str, Dict[str, float]]]:
        """Query /v1/systemone and return (best_option, probabilities) if confident, else None."""
        if not self.is_configured:
            return None

        import httpx

        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        is_hosted_jev = "api.typesafe.ai" in self.endpoint_url.lower()
        question_obj: Dict[str, Any] = (
            {
                "type": "enum",
                "options": list(options),
                "instructions": "Select the single industrial control tool requested by the operator.",
            }
            if is_hosted_jev
            else {
                "type": "choice",
                "criteria": {
                    opt: self.DEFAULT_OPTION_CRITERIA.get(opt, opt.replace("_", " "))
                    for opt in options
                },
            }
        )
        payload: Dict[str, Any] = {
            "state": state_text,
            "questions": {"tool_route": question_obj},
        }
        if is_hosted_jev and self.model:
            payload["model"] = self.model

        resp = httpx.post(
            self.endpoint_url,
            headers=headers,
            json=payload,
            timeout=self.timeout,
        )
        resp.raise_for_status()
        data = resp.json()

        # Support standard System One response shapes (results/answers/probabilities)
        probs: Optional[Dict[str, float]] = None
        for container_key in ("results", "answers", "questions"):
            container = data.get(container_key)
            if isinstance(container, dict) and isinstance(container.get("tool_route"), dict):
                candidate = container["tool_route"].get("probabilities") or container["tool_route"].get("scores")
                if isinstance(candidate, dict):
                    probs = {str(k): float(v) for k, v in candidate.items() if k in options}
                    break
                choice = container["tool_route"].get("answer") or container["tool_route"].get("value")
                conf = float(container["tool_route"].get("confidence", 0.9))
                if isinstance(choice, str) and choice in options:
                    probs = {choice: conf}
                    break

        if probs is None and isinstance(data.get("probabilities"), dict):
            probs = {str(k): float(v) for k, v in data["probabilities"].items() if k in options}

        if not probs:
            return None

        best_opt, best_prob = max(probs.items(), key=lambda kv: kv[1])
        if best_prob < self.confidence_threshold:
            return None
        return best_opt, probs
