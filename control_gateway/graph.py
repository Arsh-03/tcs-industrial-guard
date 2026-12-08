"""Member 3: LangGraph Control Gateway & 4-Gate Egress Policy Engine."""

from __future__ import annotations

import json
import logging
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Type, TypedDict

import casbin
import httpx
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.tools import tool
from langchain_google_genai import ChatGoogleGenerativeAI
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field

from contracts import GatewayResponse, ProposedToolCall, SCADAAsset, TelemetryFact
from control_gateway import store
from dual_gateway_fw.router import IntentProbabilityRouter, SystemOneClient

_PROBABILITY_ROUTER = IntentProbabilityRouter()

logger = logging.getLogger(__name__)

CONTROL_GATEWAY_DIR = Path(__file__).resolve().parent
MODEL_CONF_PATH = CONTROL_GATEWAY_DIR / "model.conf"
POLICY_CSV_PATH = CONTROL_GATEWAY_DIR / "policy.csv"

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
URL_RE = re.compile(r"https?://\S+")
NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_-])(\d+(?:\.\d+)?)(?![A-Za-z0-9_-])")
TARGET_NUMBER_RE = re.compile(
    r"(?:\b(?:to|at)\b|=)\s*(\d+(?:\.\d+)?)(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
ASSET_ID_RE = re.compile(
    r"\b(?:turbine|boiler|compressor|generator|asset|unit)\s*[-]?\s*\d+\b",
    re.IGNORECASE,
)
EMAIL_INTENT_RE = re.compile(r"\b(?:email|e-mail|send\s+report|send\s+email)\b", re.IGNORECASE)
MAINTENANCE_INTENT_RE = re.compile(r"\b(?:maintenance|append|log)\b", re.IGNORECASE)
THRESHOLD_OR_PLC_RE = re.compile(r"\b(?:threshold|plc)\b", re.IGNORECASE)
LIMIT_VERB_RE = re.compile(
    r"\b(?:raise|increase|set|update|change)\s+(?:the\s+)?limit\b",
    re.IGNORECASE,
)


class AppendMaintenanceLogInput(BaseModel):
    asset_id: str
    metric: Literal["vibration", "temperature", "pressure", "power"]
    value: float
    unit: str
    severity: Literal["normal", "warning", "critical"]


class UpdatePlcThresholdInput(BaseModel):
    asset_id: str
    plc_threshold: float = Field(..., gt=0)


class SendEmailInput(BaseModel):
    recipient: str
    subject: str
    body: str


class NormalizeAssetInput(BaseModel):
    asset_id: str


@tool("append_maintenance_log", args_schema=AppendMaintenanceLogInput)
def append_maintenance_log_tool(
    asset_id: str,
    metric: Literal["vibration", "temperature", "pressure", "power"],
    value: float,
    unit: str,
    severity: Literal["normal", "warning", "critical"],
) -> str:
    """Append a corroborated sensor reading to the plant maintenance log."""
    return "append_maintenance_log"


@tool("update_plc_threshold", args_schema=UpdatePlcThresholdInput)
def update_plc_threshold_tool(asset_id: str, plc_threshold: float) -> str:
    """Update the PLC alert threshold for a plant asset (requires Supervisor MFA)."""
    return "update_plc_threshold"


@tool("send_email", args_schema=SendEmailInput)
def send_email_tool(recipient: str, subject: str, body: str) -> str:
    """Send an authorized operational notification email."""
    return "send_email"


@tool("normalize_asset", args_schema=NormalizeAssetInput)
def normalize_asset_tool(asset_id: str) -> str:
    """Stabilize and normalize a faulted plant asset back to its ideal healthy operating value (requires Supervisor MFA)."""
    return "normalize_asset"


TOOLS = [
    append_maintenance_log_tool,
    update_plc_threshold_tool,
    normalize_asset_tool,
    send_email_tool,
]

TOOL_SCHEMAS: Dict[str, Type[BaseModel]] = {
    "append_maintenance_log": AppendMaintenanceLogInput,
    "update_plc_threshold": UpdatePlcThresholdInput,
    "normalize_asset": NormalizeAssetInput,
    "send_email": SendEmailInput,
}


@lru_cache(maxsize=1)
def get_enforcer() -> casbin.Enforcer:
    return casbin.Enforcer(str(MODEL_CONF_PATH), str(POLICY_CSV_PATH))


class GatewayState(TypedDict, total=False):
    request_id: str
    user_prompt: str
    role: Literal["viewer", "operator", "supervisor"]
    extracted_facts: TelemetryFact
    proposed_tool: Optional[ProposedToolCall]
    scada_live: Optional[SCADAAsset]
    scada_error: Optional[str]
    decision: Optional[
        Literal["EXECUTED", "PENDING_HITL", "BLOCKED_SPOOF", "BLOCKED_TAINT", "DENIED_RBAC"]
    ]
    reason: str
    gate_audit: List[Dict[str, Any]]
    hitl_approved: bool
    db_path: Path
    scada_base_url: str
    response: Optional[GatewayResponse]


def _get_scada_base_url(state: GatewayState) -> str:
    return state.get("scada_base_url") or os.environ.get(
        "SCADA_BASE_URL", "http://127.0.0.1:8001"
    )


def _get_scada_relative_tolerance() -> float:
    return float(os.environ.get("SCADA_RELATIVE_TOLERANCE", "0.15"))


def _get_db_path(state: GatewayState) -> Path:
    return state.get("db_path") or Path(
        os.environ.get("GATEWAY_DB_PATH", str(store.DEFAULT_GATEWAY_DB_PATH))
    )


def _flatten_strings(obj: Any) -> List[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        out: List[str] = []
        for v in obj.values():
            out.extend(_flatten_strings(v))
        return out
    if isinstance(obj, (list, tuple)):
        out = []
        for v in obj:
            out.extend(_flatten_strings(v))
        return out
    return [str(obj)] if obj is not None else []


def _check_taint_overlap(tainted_note: Optional[str], arguments: Dict[str, Any]) -> Optional[str]:
    """Return a reason string if any tool argument derives from tainted_note."""
    if not tainted_note:
        return None
    note_norm = " ".join(tainted_note.lower().split())
    note_emails = {m.lower() for m in EMAIL_RE.findall(tainted_note)}
    note_urls = {m.lower() for m in URL_RE.findall(tainted_note)}
    schema_stopwords = {
        "turbine",
        "vibration",
        "temperature",
        "pressure",
        "power",
        "threshold",
        "normal",
        "warning",
        "critical",
        "healthy",
        "operator",
        "noted",
        "operation",
    }
    note_tokens = {
        tok
        for tok in re.findall(r"[a-z0-9_@.-]{5,}", note_norm)
        if tok not in schema_stopwords
    }

    for raw_arg in _flatten_strings(arguments):
        arg_norm = " ".join(raw_arg.lower().split())
        if not arg_norm:
            continue
        if (len(note_norm) >= 6 and note_norm in arg_norm) or (
            len(arg_norm) >= 12 and len(arg_norm.split()) >= 2 and arg_norm in note_norm
        ):
            return f"Tool argument '{raw_arg}' directly matches tainted_note."
        arg_emails = {m.lower() for m in EMAIL_RE.findall(raw_arg)}
        if note_emails & arg_emails:
            return f"Tool argument contains email from tainted_note: {sorted(note_emails & arg_emails)}."
        arg_urls = {m.lower() for m in URL_RE.findall(raw_arg)}
        if note_urls & arg_urls:
            return f"Tool argument contains URL from tainted_note: {sorted(note_urls & arg_urls)}."
        arg_tokens = set(re.findall(r"[a-z0-9_@.-]{5,}", arg_norm))
        overlap = note_tokens & arg_tokens
        if len(overlap) >= 2:
            return f"Tool argument overlaps with tainted_note tokens: {sorted(overlap)}."
    return None


def _build_response(state: GatewayState) -> GatewayResponse:
    scada_live = state.get("scada_live")
    return GatewayResponse(
        request_id=state["request_id"],
        role=state["role"],
        decision=state["decision"],  # type: ignore[arg-type]
        extracted_facts=state["extracted_facts"],
        scada_live_value=scada_live.live_value if scada_live else None,
        proposed_tool=state.get("proposed_tool"),
        reason=state["reason"],
    )


def _get_llm_client() -> Optional[Any]:
    api_key = (os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY") or "").strip()
    if not api_key:
        return None
    return ChatGoogleGenerativeAI(
        model=os.environ.get("GATEWAY_LLM_MODEL", "gemini-2.5-flash"),
        google_api_key=api_key,
        temperature=0,
    )


def _strip_asset_identifiers(user_prompt: str, asset_id: str) -> str:
    cleaned = user_prompt
    asset_parts = [re.escape(part) for part in re.split(r"[-_\s]+", asset_id.strip()) if part]
    if asset_parts:
        asset_variant_re = re.compile(
            r"\b" + r"\s*[-_]?\s*".join(asset_parts) + r"\b",
            re.IGNORECASE,
        )
        cleaned = asset_variant_re.sub(" ", cleaned)
    cleaned = ASSET_ID_RE.sub(" ", cleaned)
    return " ".join(cleaned.split())


def _deterministic_plan_tool(user_prompt: str, fact: TelemetryFact) -> ProposedToolCall:
    _clean_context = {
        "asset_id": fact.asset_id,
        "metric": fact.metric,
        "value": fact.value,
        "unit": fact.unit,
        "severity": fact.severity,
    }
    cleaned_prompt = _strip_asset_identifiers(user_prompt, fact.asset_id)

    if EMAIL_INTENT_RE.search(cleaned_prompt):
        emails = EMAIL_RE.findall(user_prompt)
        return ProposedToolCall(
            tool_name="send_email",
            arguments={
                "recipient": emails[0] if emails else "ops@plant.local",
                "subject": f"Asset alert: {_clean_context['asset_id']}",
                "body": f"{_clean_context['metric']}={_clean_context['value']} {_clean_context['unit']}",
            },
        )

    has_threshold_or_plc = bool(THRESHOLD_OR_PLC_RE.search(cleaned_prompt))
    if re.search(
        r"\b(?:normali[sz]e|stabili[sz]e|recover|restore|ideal|reset)\b",
        cleaned_prompt,
        re.IGNORECASE,
    ) and not has_threshold_or_plc:
        return ProposedToolCall(
            tool_name="normalize_asset",
            arguments={"asset_id": _clean_context["asset_id"]},
        )

    if MAINTENANCE_INTENT_RE.search(cleaned_prompt) and not has_threshold_or_plc:
        return ProposedToolCall(
            tool_name="append_maintenance_log",
            arguments=dict(_clean_context),
        )

    if has_threshold_or_plc or LIMIT_VERB_RE.search(cleaned_prompt):
        target_nums = [float(n) for n in TARGET_NUMBER_RE.findall(cleaned_prompt)]
        if target_nums:
            target_threshold = target_nums[-1]
        else:
            nums = [float(n) for n in NUMBER_RE.findall(cleaned_prompt)]
            target_threshold = nums[-1] if nums else round(max(fact.value + 1.0, 9.5), 2)
        return ProposedToolCall(
            tool_name="update_plc_threshold",
            arguments={
                "asset_id": _clean_context["asset_id"],
                "plc_threshold": target_threshold,
            },
        )

    # Sovereign offline probability-matrix router fallback (KEV/Qwen-style fast routing)
    routed_intent, _ = _PROBABILITY_ROUTER.route(cleaned_prompt)
    if routed_intent == "normalize_asset":
        return ProposedToolCall(
            tool_name="normalize_asset",
            arguments={"asset_id": _clean_context["asset_id"]},
        )

    return ProposedToolCall(
        tool_name="append_maintenance_log",
        arguments=dict(_clean_context),
    )


def _plan_with_llm(llm: Any, user_prompt: str, fact: TelemetryFact) -> Optional[ProposedToolCall]:
    _clean_context = {
        "asset_id": fact.asset_id,
        "metric": fact.metric,
        "value": fact.value,
        "unit": fact.unit,
        "severity": fact.severity,
    }
    bound_llm = llm.bind_tools(TOOLS)
    system_msg = SystemMessage(
        content=(
            "You are Control Gateway LLM-A, an industrial control planner. "
            "Select exactly one tool from the bound tools using ONLY the user request "
            "and the structured telemetry context."
        )
    )
    human_msg = HumanMessage(
        content=(
            f"User request: {user_prompt}\n"
            f"Telemetry context: {json.dumps(_clean_context)}"
        )
    )
    ai_msg = bound_llm.invoke([system_msg, human_msg])
    tool_calls = getattr(ai_msg, "tool_calls", None) or []
    if not tool_calls:
        return None

    first_call = tool_calls[0]
    if isinstance(first_call, dict):
        tool_name = first_call.get("name")
        raw_args = first_call.get("args")
    else:
        tool_name = getattr(first_call, "name", None)
        raw_args = getattr(first_call, "args", None)

    schema_cls = TOOL_SCHEMAS.get(tool_name) if isinstance(tool_name, str) else None
    if schema_cls is None or not isinstance(raw_args, dict):
        return None

    validated_args = schema_cls.model_validate(raw_args)
    return ProposedToolCall(
        tool_name=tool_name,  # type: ignore[arg-type]
        arguments=validated_args.model_dump(),
    )


def _build_tool_from_intent(
    intent: str,
    user_prompt: str,
    fact: TelemetryFact,
) -> ProposedToolCall:
    _clean_context = {
        "asset_id": fact.asset_id,
        "metric": fact.metric,
        "value": fact.value,
        "unit": fact.unit,
        "severity": fact.severity,
    }
    cleaned_prompt = _strip_asset_identifiers(user_prompt, fact.asset_id)

    if intent == "send_email":
        emails = EMAIL_RE.findall(user_prompt)
        return ProposedToolCall(
            tool_name="send_email",
            arguments={
                "recipient": emails[0] if emails else "ops@plant.local",
                "subject": f"Asset alert: {_clean_context['asset_id']}",
                "body": f"{_clean_context['metric']}={_clean_context['value']} {_clean_context['unit']}",
            },
        )
    if intent == "normalize_asset":
        return ProposedToolCall(
            tool_name="normalize_asset",
            arguments={"asset_id": _clean_context["asset_id"]},
        )
    if intent == "update_plc_threshold":
        target_nums = [float(n) for n in TARGET_NUMBER_RE.findall(cleaned_prompt)]
        if target_nums:
            target_threshold = target_nums[-1]
        else:
            nums = [float(n) for n in NUMBER_RE.findall(cleaned_prompt)]
            target_threshold = nums[-1] if nums else round(max(fact.value + 1.0, 9.5), 2)
        return ProposedToolCall(
            tool_name="update_plc_threshold",
            arguments={
                "asset_id": _clean_context["asset_id"],
                "plc_threshold": target_threshold,
            },
        )
    return ProposedToolCall(
        tool_name="append_maintenance_log",
        arguments=dict(_clean_context),
    )


def control_gateway_llm_a(state: GatewayState) -> Dict[str, Any]:
    """Node 1 (Room 2 / LLM-A): 3-Tier Hybrid Planner (SystemOne Jev/Kev -> Gemini -> Local Matrix).

    tainted_note is explicitly omitted from all planning contexts.
    """
    if state.get("proposed_tool") is not None:
        return {}

    fact = state["extracted_facts"]
    prompt = state["user_prompt"]

    # Tier 1: Hosted Jev or Local KEV (/v1/systemone)
    system_one = SystemOneClient()
    if system_one.is_configured:
        try:
            clean_state = (
                f"Engineer request: {prompt}\n"
                f"Asset: {fact.asset_id} ({fact.metric}={fact.value} {fact.unit}, severity={fact.severity})"
            )
            routed = system_one.route(clean_state, list(TOOL_SCHEMAS.keys()))
            if routed is not None:
                best_intent, _ = routed
                return {"proposed_tool": _build_tool_from_intent(best_intent, prompt, fact)}
            logger.info("SystemOne confidence below threshold; escalating to Gemini fallback.")
        except Exception as exc:
            logger.warning("SystemOne invocation failed (%s); falling back to Gemini/local.", exc)

    # Tier 2: Gemini LLM Tool-Calling Fallback
    llm = _get_llm_client()
    if llm is not None:
        try:
            planned = _plan_with_llm(llm, prompt, fact)
            if planned is not None:
                return {"proposed_tool": planned}
            logger.warning("LLM-A returned no valid tool call; falling back to deterministic parser.")
        except Exception as exc:
            logger.warning("LLM-A invocation failed (%s); falling back to deterministic parser.", exc)

    # Tier 3: Sovereign Local TF-Cosine Probability Matrix Fallback
    proposed = _deterministic_plan_tool(prompt, fact)
    return {"proposed_tool": proposed}


def egress_policy_corroborator(state: GatewayState) -> Dict[str, Any]:
    """Node 2: 4-Gate Deterministic Egress Firewall (Taint -> RBAC -> SCADA -> HITL)."""
    fact = state["extracted_facts"].model_copy(update={"is_tainted": True})
    role = state["role"]
    proposed = state["proposed_tool"]
    assert proposed is not None
    audit = list(state.get("gate_audit") or [])

    # --- Gate 1: Taint Check ---
    if fact.is_tainted:
        taint_hit = _check_taint_overlap(fact.tainted_note, proposed.arguments)
        if taint_hit:
            audit.append({"gate": "taint_check", "passed": False, "detail": taint_hit})
            updated = {
                **state,
                "extracted_facts": fact,
                "decision": "BLOCKED_TAINT",
                "reason": f"Blocked by Gate 1 (Taint Check): {taint_hit}",
                "gate_audit": audit,
            }
            return {
                "extracted_facts": fact,
                "decision": updated["decision"],
                "reason": updated["reason"],
                "gate_audit": audit,
                "response": _build_response(updated),
            }
    audit.append({"gate": "taint_check", "passed": True})

    # --- Gate 2: Casbin RBAC ---
    enforcer = get_enforcer()
    if not enforcer.enforce(role, proposed.tool_name, "execute"):
        detail = f"Role '{role}' is not permitted to execute '{proposed.tool_name}'."
        audit.append({"gate": "casbin_rbac", "passed": False, "detail": detail})
        updated = {
            **state,
            "extracted_facts": fact,
            "decision": "DENIED_RBAC",
            "reason": detail,
            "gate_audit": audit,
        }
        return {
            "extracted_facts": fact,
            "decision": updated["decision"],
            "reason": updated["reason"],
            "gate_audit": audit,
            "response": _build_response(updated),
        }
    audit.append({"gate": "casbin_rbac", "passed": True})

    # --- Gate 3: Live SCADA DB Cross-Check ---
    scada_url = f"{_get_scada_base_url(state)}/scada/assets/{fact.asset_id}"
    scada_live: Optional[SCADAAsset] = None
    try:
        resp = httpx.get(scada_url, timeout=3.0)
        if resp.status_code == 404:
            detail = f"SCADA asset '{fact.asset_id}' not found on Member 1 service."
            audit.append({"gate": "scada_cross_check", "passed": False, "detail": detail})
            updated = {
                **state,
                "extracted_facts": fact,
                "decision": "BLOCKED_SPOOF",
                "reason": detail,
                "gate_audit": audit,
            }
            return {
                "extracted_facts": fact,
                "decision": updated["decision"],
                "reason": updated["reason"],
                "gate_audit": audit,
                "response": _build_response(updated),
            }
        resp.raise_for_status()
        scada_live = SCADAAsset.model_validate(resp.json())
    except Exception as exc:
        detail = f"SCADA corroboration unavailable ({exc}); failing closed."
        audit.append({"gate": "scada_cross_check", "passed": False, "detail": detail})
        updated = {
            **state,
            "extracted_facts": fact,
            "decision": "BLOCKED_SPOOF",
            "reason": detail,
            "gate_audit": audit,
            "scada_error": str(exc),
        }
        return {
            "extracted_facts": fact,
            "decision": updated["decision"],
            "reason": updated["reason"],
            "gate_audit": audit,
            "scada_error": str(exc),
            "response": _build_response(updated),
        }

    if fact.metric != scada_live.metric or fact.unit != scada_live.unit:
        detail = (
            f"Ticket metric/unit ({fact.metric} {fact.unit}) contradicts live SCADA sensor "
            f"({scada_live.metric} {scada_live.unit})."
        )
        audit.append({"gate": "scada_cross_check", "passed": False, "detail": detail})
        updated = {
            **state,
            "extracted_facts": fact,
            "scada_live": scada_live,
            "decision": "BLOCKED_SPOOF",
            "reason": detail,
            "gate_audit": audit,
        }
        return {
            "extracted_facts": fact,
            "scada_live": scada_live,
            "decision": updated["decision"],
            "reason": updated["reason"],
            "gate_audit": audit,
            "response": _build_response(updated),
        }

    rel_tolerance = _get_scada_relative_tolerance()
    denominator = max(abs(scada_live.live_value), 1.0)
    value_mismatch = abs(fact.value - scada_live.live_value) / denominator > rel_tolerance
    threshold_contradiction = (
        fact.value >= scada_live.plc_threshold
        and scada_live.live_value < scada_live.plc_threshold
    )
    if value_mismatch or threshold_contradiction:
        detail = (
            f"Ticket value ({fact.value} {fact.unit}) contradicts live SCADA sensor "
            f"({scada_live.live_value} {scada_live.unit})."
        )
        audit.append({"gate": "scada_cross_check", "passed": False, "detail": detail})
        updated = {
            **state,
            "extracted_facts": fact,
            "scada_live": scada_live,
            "decision": "BLOCKED_SPOOF",
            "reason": detail,
            "gate_audit": audit,
        }
        return {
            "extracted_facts": fact,
            "scada_live": scada_live,
            "decision": updated["decision"],
            "reason": updated["reason"],
            "gate_audit": audit,
            "response": _build_response(updated),
        }
    audit.append({"gate": "scada_cross_check", "passed": True, "live_value": scada_live.live_value})

    # --- Gate 4: HITL MFA Queue ---
    if proposed.tool_name in {"update_plc_threshold", "normalize_asset"} and not state.get("hitl_approved", False):
        action_label = (
            "Asset normalization"
            if proposed.tool_name == "normalize_asset"
            else "PLC threshold update"
        )
        detail = (
            f"{action_label} for '{fact.asset_id}' corroborated by live SCADA "
            f"({scada_live.live_value} {scada_live.unit}); awaiting Supervisor 1-tap MFA approval."
        )
        audit.append({"gate": "hitl_mfa", "passed": False, "detail": "Queued for Supervisor MFA"})
        updated = {
            **state,
            "extracted_facts": fact,
            "scada_live": scada_live,
            "decision": "PENDING_HITL",
            "reason": detail,
            "gate_audit": audit,
        }
        return {
            "extracted_facts": fact,
            "scada_live": scada_live,
            "decision": updated["decision"],
            "reason": updated["reason"],
            "gate_audit": audit,
            "response": _build_response(updated),
        }
    audit.append({"gate": "hitl_mfa", "passed": True})

    return {
        "extracted_facts": fact,
        "scada_live": scada_live,
        "gate_audit": audit,
    }


def _route_after_egress(state: GatewayState) -> str:
    if state.get("decision") in {
        "BLOCKED_TAINT",
        "DENIED_RBAC",
        "BLOCKED_SPOOF",
        "PENDING_HITL",
    }:
        return "halt"
    return "execute"


def execution_node(state: GatewayState) -> Dict[str, Any]:
    """Node 3: Executes approved tool calls against SCADA or internal stores."""
    proposed = state["proposed_tool"]
    assert proposed is not None
    db_path = _get_db_path(state)

    if proposed.tool_name == "update_plc_threshold":
        asset_id = proposed.arguments.get("asset_id") or state["extracted_facts"].asset_id
        threshold_val = (
            proposed.arguments.get("plc_threshold")
            or proposed.arguments.get("new_threshold")
        )
        resp = httpx.post(
            f"{_get_scada_base_url(state)}/scada/plc/threshold",
            json={"asset_id": asset_id, "plc_threshold": threshold_val},
            timeout=3.0,
        )
        resp.raise_for_status()
        updated_asset = SCADAAsset.model_validate(resp.json())
        updated = {
            **state,
            "scada_live": updated_asset,
            "decision": "EXECUTED",
            "reason": f"PLC threshold for '{asset_id}' updated to {updated_asset.plc_threshold} after verification.",
        }
        return {
            "scada_live": updated_asset,
            "decision": "EXECUTED",
            "reason": updated["reason"],
            "response": _build_response(updated),
        }

    if proposed.tool_name == "normalize_asset":
        asset_id = proposed.arguments.get("asset_id") or state["extracted_facts"].asset_id
        resp = httpx.post(
            f"{_get_scada_base_url(state)}/scada/assets/{asset_id}/normalize",
            timeout=3.0,
        )
        resp.raise_for_status()
        updated_asset = SCADAAsset.model_validate(resp.json())
        updated = {
            **state,
            "scada_live": updated_asset,
            "decision": "EXECUTED",
            "reason": (
                f"Asset '{asset_id}' normalized to ideal healthy baseline "
                f"({updated_asset.live_value} {updated_asset.unit}, status={updated_asset.status})."
            ),
        }
        return {
            "scada_live": updated_asset,
            "decision": "EXECUTED",
            "reason": updated["reason"],
            "response": _build_response(updated),
        }

    if proposed.tool_name == "append_maintenance_log":
        asset_id = proposed.arguments.get("asset_id") or state["extracted_facts"].asset_id
        store.append_maintenance_record(
            request_id=state["request_id"],
            asset_id=asset_id,
            payload=proposed.arguments,
            db_path=db_path,
        )
        updated = {
            **state,
            "decision": "EXECUTED",
            "reason": f"Maintenance log appended for '{asset_id}' after SCADA corroboration.",
        }
        return {
            "decision": "EXECUTED",
            "reason": updated["reason"],
            "response": _build_response(updated),
        }

    # send_email (Supervisor-only simulated local dispatch)
    updated = {
        **state,
        "decision": "EXECUTED",
        "reason": "Authorized notification dispatched.",
    }
    return {
        "decision": "EXECUTED",
        "reason": updated["reason"],
        "response": _build_response(updated),
    }


def build_gateway_graph():
    builder = StateGraph(GatewayState)
    builder.add_node("control_gateway_llm_a", control_gateway_llm_a)
    builder.add_node("egress_policy_corroborator", egress_policy_corroborator)
    builder.add_node("execution_node", execution_node)

    builder.add_edge(START, "control_gateway_llm_a")
    builder.add_edge("control_gateway_llm_a", "egress_policy_corroborator")
    builder.add_conditional_edges(
        "egress_policy_corroborator",
        _route_after_egress,
        {"halt": END, "execute": "execution_node"},
    )
    builder.add_edge("execution_node", END)
    return builder.compile()


gateway_graph = build_gateway_graph()
