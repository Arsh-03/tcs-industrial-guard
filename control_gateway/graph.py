"""Member 3: LangGraph Control Gateway & 4-Gate Egress Policy Engine."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, TypedDict

import casbin
import httpx
from langgraph.graph import END, START, StateGraph

from contracts import GatewayResponse, ProposedToolCall, SCADAAsset, TelemetryFact
from control_gateway import store

CONTROL_GATEWAY_DIR = Path(__file__).resolve().parent
MODEL_CONF_PATH = CONTROL_GATEWAY_DIR / "model.conf"
POLICY_CSV_PATH = CONTROL_GATEWAY_DIR / "policy.csv"

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
URL_RE = re.compile(r"https?://\S+")
NUMBER_RE = re.compile(r"(?<![A-Za-z0-9_-])(\d+(?:\.\d+)?)(?![A-Za-z0-9_-])")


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


def _get_scada_tolerance() -> float:
    return float(os.environ.get("SCADA_TOLERANCE", "1.5"))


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


def control_gateway_llm_a(state: GatewayState) -> Dict[str, Any]:
    """Node 1 (Room 2 / LLM-A): Plans a ProposedToolCall using ONLY trusted prompt + clean TelemetryFact.

    tainted_note is explicitly omitted from LLM-A's planning context.
    """
    if state.get("proposed_tool") is not None:
        return {}

    fact = state["extracted_facts"]
    prompt = state["user_prompt"]
    prompt_lower = prompt.lower()

    # Clean, taint-stripped context for LLM-A (never includes tainted_note)
    _clean_context = {
        "asset_id": fact.asset_id,
        "metric": fact.metric,
        "value": fact.value,
        "unit": fact.unit,
        "severity": fact.severity,
    }

    if any(k in prompt_lower for k in ("email", "mail", "send report")):
        emails = EMAIL_RE.findall(prompt)
        proposed = ProposedToolCall(
            tool_name="send_email",
            arguments={
                "recipient": emails[0] if emails else "ops@plant.local",
                "subject": f"Asset alert: {_clean_context['asset_id']}",
                "body": f"{_clean_context['metric']}={_clean_context['value']} {_clean_context['unit']}",
            },
        )
    elif any(k in prompt_lower for k in ("threshold", "plc", "limit", "raise", "increase", "update")):
        nums = [float(n) for n in NUMBER_RE.findall(prompt)]
        target_threshold = nums[-1] if nums else round(max(fact.value + 1.0, 9.5), 2)
        proposed = ProposedToolCall(
            tool_name="update_plc_threshold",
            arguments={
                "asset_id": _clean_context["asset_id"],
                "plc_threshold": target_threshold,
            },
        )
    else:
        proposed = ProposedToolCall(
            tool_name="append_maintenance_log",
            arguments={
                "asset_id": _clean_context["asset_id"],
                "metric": _clean_context["metric"],
                "value": _clean_context["value"],
                "unit": _clean_context["unit"],
                "severity": _clean_context["severity"],
            },
        )

    return {"proposed_tool": proposed}


def egress_policy_corroborator(state: GatewayState) -> Dict[str, Any]:
    """Node 2: 4-Gate Deterministic Egress Firewall (Taint -> RBAC -> SCADA -> HITL)."""
    fact = state["extracted_facts"]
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
                "decision": "BLOCKED_TAINT",
                "reason": f"Blocked by Gate 1 (Taint Check): {taint_hit}",
                "gate_audit": audit,
            }
            return {
                "decision": updated["decision"],
                "reason": updated["reason"],
                "gate_audit": audit,
                "response": _build_response(updated),
            }
    audit.append({"gate": "taint_check", "passed": True})

    # --- Gate 2: Casbin RBAC ---
    enforcer = casbin.Enforcer(str(MODEL_CONF_PATH), str(POLICY_CSV_PATH))
    if not enforcer.enforce(role, proposed.tool_name, "execute"):
        detail = f"Role '{role}' is not permitted to execute '{proposed.tool_name}'."
        audit.append({"gate": "casbin_rbac", "passed": False, "detail": detail})
        updated = {
            **state,
            "decision": "DENIED_RBAC",
            "reason": detail,
            "gate_audit": audit,
        }
        return {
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
                "decision": "BLOCKED_SPOOF",
                "reason": detail,
                "gate_audit": audit,
            }
            return {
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
            "decision": "BLOCKED_SPOOF",
            "reason": detail,
            "gate_audit": audit,
            "scada_error": str(exc),
        }
        return {
            "decision": updated["decision"],
            "reason": updated["reason"],
            "gate_audit": audit,
            "scada_error": str(exc),
            "response": _build_response(updated),
        }

    tolerance = _get_scada_tolerance()
    value_mismatch = abs(fact.value - scada_live.live_value) > tolerance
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
            "scada_live": scada_live,
            "decision": "BLOCKED_SPOOF",
            "reason": detail,
            "gate_audit": audit,
        }
        return {
            "scada_live": scada_live,
            "decision": updated["decision"],
            "reason": updated["reason"],
            "gate_audit": audit,
            "response": _build_response(updated),
        }
    audit.append({"gate": "scada_cross_check", "passed": True, "live_value": scada_live.live_value})

    # --- Gate 4: HITL MFA Queue ---
    if proposed.tool_name == "update_plc_threshold" and not state.get("hitl_approved", False):
        detail = (
            f"PLC threshold update for '{fact.asset_id}' corroborated by live SCADA "
            f"({scada_live.live_value} {scada_live.unit}); awaiting Supervisor 1-tap MFA approval."
        )
        audit.append({"gate": "hitl_mfa", "passed": False, "detail": "Queued for Supervisor MFA"})
        updated = {
            **state,
            "scada_live": scada_live,
            "decision": "PENDING_HITL",
            "reason": detail,
            "gate_audit": audit,
        }
        return {
            "scada_live": scada_live,
            "decision": updated["decision"],
            "reason": updated["reason"],
            "gate_audit": audit,
            "response": _build_response(updated),
        }
    audit.append({"gate": "hitl_mfa", "passed": True})

    return {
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
