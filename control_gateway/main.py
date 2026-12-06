"""Member 3: FastAPI Control Gateway Server (Port 8000)."""

from __future__ import annotations

import os
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

import httpx
from fastapi import Depends, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field

from contracts import GatewayResponse, SCADAAsset, TelemetryFact
from control_gateway import store
from control_gateway.auth import create_access_token, require_gateway_role
from control_gateway.graph import gateway_graph, get_enforcer


def _load_local_env() -> None:
    """Load key=value pairs from repo-root .env without overriding existing env vars."""
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


_load_local_env()


def _get_db_path() -> Path:
    return Path(os.environ.get("GATEWAY_DB_PATH", str(store.DEFAULT_GATEWAY_DB_PATH)))


def _get_scada_base_url() -> str:
    return os.environ.get("SCADA_BASE_URL", "http://127.0.0.1:8001")


def _get_expected_mfa_code() -> str:
    return os.environ.get("HITL_MFA_CODE", "123456")


class ProcessGatewayRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: Optional[str] = None
    user_prompt: str = Field(..., min_length=1)
    role: Optional[Literal["viewer", "operator", "supervisor"]] = None
    extracted_facts: TelemetryFact
    raw_ticket: Optional[str] = None


class HITLDecisionRequest(BaseModel):
    role: Literal["viewer", "operator", "supervisor"]
    mfa_code: str = Field(..., min_length=4)
    reason: Optional[str] = None


class TokenIssueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: Literal["viewer", "operator", "supervisor"]
    sub: str = Field(default="dashboard-user", min_length=1, max_length=64)


class TokenIssueResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    role: Literal["viewer", "operator", "supervisor"]
    expires_in: int = 3600


class TelemetryChatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=1, max_length=2000)


class TelemetryChatResponse(BaseModel):
    reply: str
    role: Literal["viewer", "operator", "supervisor"]
    mode: Literal["gemini", "deterministic"]
    scada_snapshot: List[SCADAAsset] = Field(default_factory=list)
    recent_decisions: Dict[str, int] = Field(default_factory=dict)


@asynccontextmanager
async def lifespan(_: FastAPI):
    store.init_gateway_db(_get_db_path())
    get_enforcer()
    yield


app = FastAPI(
    title="Control Gateway & Egress Policy Engine",
    description="Room 2 (LLM-A) + 4-Gate Egress Firewall (Taint, Casbin RBAC, SCADA Cross-Check, HITL MFA).",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> Dict[str, Any]:
    scada_url = _get_scada_base_url()
    scada_status = "unreachable"
    try:
        r = httpx.get(f"{scada_url}/health", timeout=1.5)
        if r.status_code == 200:
            scada_status = "connected"
    except Exception:
        scada_status = "unreachable"

    return {
        "status": "ok",
        "service": "control_gateway",
        "scada_service": scada_status,
        "scada_url": scada_url,
    }


@app.post("/gateway/auth/token", response_model=TokenIssueResponse)
def issue_auth_token(payload: TokenIssueRequest) -> TokenIssueResponse:
    token = create_access_token(role=payload.role, sub=payload.sub, expires_minutes=60)
    return TokenIssueResponse(
        access_token=token,
        token_type="bearer",
        role=payload.role,
        expires_in=3600,
    )


@app.post("/gateway/process", response_model=GatewayResponse)
def process_gateway(
    payload: ProcessGatewayRequest,
    role: Literal["viewer", "operator", "supervisor"] = Depends(require_gateway_role),
) -> GatewayResponse:
    req_id = payload.request_id or f"req_{uuid.uuid4().hex[:8]}"
    db_path = _get_db_path()
    sanitized_facts = payload.extracted_facts.model_copy(update={"is_tainted": True})

    initial_state = {
        "request_id": req_id,
        "user_prompt": payload.user_prompt,
        "role": role,
        "extracted_facts": sanitized_facts,
        "proposed_tool": None,
        "hitl_approved": False,
        "db_path": db_path,
        "scada_base_url": _get_scada_base_url(),
        "gate_audit": [],
    }
    result = gateway_graph.invoke(initial_state)
    response: GatewayResponse = result["response"]

    store.save_audit_entry(response, raw_ticket=payload.raw_ticket, db_path=db_path)
    if response.decision == "PENDING_HITL":
        store.enqueue_hitl(response, db_path=db_path)

    return response


@app.get("/gateway/audit")
def get_audit_log() -> List[Dict[str, Any]]:
    return store.list_audit_entries(_get_db_path())


@app.get("/gateway/hitl/pending")
def get_pending_hitl() -> List[Dict[str, Any]]:
    return store.list_pending_hitl(_get_db_path())


@app.post("/gateway/hitl/{request_id}/approve", response_model=GatewayResponse)
def approve_hitl(request_id: str, payload: HITLDecisionRequest) -> GatewayResponse:
    if payload.role != "supervisor":
        raise HTTPException(
            status_code=403,
            detail="Only 'supervisor' role can approve HITL MFA requests.",
        )
    if payload.mfa_code != _get_expected_mfa_code():
        raise HTTPException(status_code=403, detail="Invalid MFA verification code.")

    db_path = _get_db_path()
    item = store.get_hitl_item(request_id, db_path)
    if item is None:
        raise HTTPException(status_code=404, detail=f"HITL request '{request_id}' not found.")
    if item["status"] != "pending":
        raise HTTPException(
            status_code=409,
            detail=f"HITL request '{request_id}' is already '{item['status']}'.",
        )

    prev_response = GatewayResponse.model_validate(item["response"])
    resume_state = {
        "request_id": prev_response.request_id,
        "user_prompt": "Supervisor approved HITL PLC threshold update",
        "role": "supervisor",
        "extracted_facts": prev_response.extracted_facts,
        "proposed_tool": prev_response.proposed_tool,
        "hitl_approved": True,
        "db_path": db_path,
        "scada_base_url": _get_scada_base_url(),
        "gate_audit": [],
    }
    result = gateway_graph.invoke(resume_state)
    updated_response: GatewayResponse = result["response"]

    store.resolve_hitl_item(
        request_id=request_id,
        status="approved",
        decided_by=payload.role,
        updated_response=updated_response,
        db_path=db_path,
    )
    store.save_audit_entry(updated_response, db_path=db_path)
    return updated_response


@app.post("/gateway/hitl/{request_id}/reject", response_model=GatewayResponse)
def reject_hitl(request_id: str, payload: HITLDecisionRequest) -> GatewayResponse:
    if payload.role != "supervisor":
        raise HTTPException(
            status_code=403,
            detail="Only 'supervisor' role can reject HITL MFA requests.",
        )

    db_path = _get_db_path()
    item = store.get_hitl_item(request_id, db_path)
    if item is None:
        raise HTTPException(status_code=404, detail=f"HITL request '{request_id}' not found.")
    if item["status"] != "pending":
        raise HTTPException(
            status_code=409,
            detail=f"HITL request '{request_id}' is already '{item['status']}'.",
        )

    prev_response = GatewayResponse.model_validate(item["response"])
    rejected_response = prev_response.model_copy(
        update={
            "decision": "DENIED_RBAC",
            "reason": payload.reason or "Rejected by Supervisor during HITL MFA review.",
        }
    )
    store.resolve_hitl_item(
        request_id=request_id,
        status="rejected",
        decided_by=payload.role,
        updated_response=rejected_response,
        db_path=db_path,
    )
    store.save_audit_entry(rejected_response, db_path=db_path)
    return rejected_response


def _build_deterministic_chat_reply(
    message: str,
    role: str,
    assets: List[SCADAAsset],
    recent_decisions: Dict[str, int],
) -> str:
    msg_lower = message.lower()
    if not assets:
        return (
            "Live SCADA telemetry is currently unreachable from the Control Gateway. "
            f"Recent audit decisions: {recent_decisions or {'none': 0}}."
        )

    matched = [a for a in assets if a.asset_id.lower() in msg_lower]
    faulted = [a for a in assets if a.status == "fault_injected" or a.live_value >= a.plc_threshold]
    closest = max(
        assets,
        key=lambda a: (a.live_value / a.plc_threshold) if a.plc_threshold > 0 else 0.0,
    )

    lines: List[str] = []
    if matched:
        for asset in matched:
            pct = (asset.live_value / asset.plc_threshold * 100.0) if asset.plc_threshold else 0.0
            lines.append(
                f"{asset.asset_id} ({asset.metric}): live {asset.live_value} {asset.unit} "
                f"vs PLC threshold {asset.plc_threshold} {asset.unit} ({pct:.1f}% of limit, status={asset.status})."
            )
    elif any(k in msg_lower for k in ("fault", "alert", "critical", "threshold", "closest", "status", "summary", "all")):
        if faulted:
            fault_str = ", ".join(
                f"{a.asset_id} ({a.live_value}/{a.plc_threshold} {a.unit})" for a in faulted
            )
            lines.append(f"Active faults or threshold breaches detected on: {fault_str}.")
        else:
            lines.append("All monitored SCADA assets are currently operating within PLC thresholds.")
        pct = (closest.live_value / closest.plc_threshold * 100.0) if closest.plc_threshold else 0.0
        lines.append(
            f"Closest asset to PLC limit: {closest.asset_id} at {closest.live_value} {closest.unit} "
            f"({pct:.1f}% of {closest.plc_threshold} {closest.unit})."
        )
    else:
        overview = "; ".join(
            f"{a.asset_id}: {a.live_value}/{a.plc_threshold} {a.unit} ({a.status})"
            for a in assets
        )
        lines.append(f"Live SCADA snapshot ({role} view): {overview}.")

    if any(k in msg_lower for k in ("block", "spoof", "taint", "attack", "audit", "hitl", "security")):
        if recent_decisions:
            summary = ", ".join(f"{k}: {v}" for k, v in sorted(recent_decisions.items()))
            lines.append(f"Security audit summary: {summary}.")
        else:
            lines.append("No gateway security decisions have been logged yet.")

    return " ".join(lines)


@app.post("/gateway/chat", response_model=TelemetryChatResponse)
def telemetry_chat(
    payload: TelemetryChatRequest,
    role: Literal["viewer", "operator", "supervisor"] = Depends(require_gateway_role),
) -> TelemetryChatResponse:
    """Read-only live telemetry & audit Q&A endpoint for judges and operators (zero mutating tools)."""
    scada_url = _get_scada_base_url()
    assets: List[SCADAAsset] = []
    try:
        resp = httpx.get(f"{scada_url}/scada/assets", timeout=2.5)
        if resp.status_code == 200:
            assets = [SCADAAsset.model_validate(item) for item in resp.json()]
    except Exception:
        assets = []

    audit_entries = store.list_audit_entries(_get_db_path())
    recent_decisions: Dict[str, int] = {}
    for entry in audit_entries:
        dec = str(entry.get("decision", "UNKNOWN"))
        recent_decisions[dec] = recent_decisions.get(dec, 0) + 1

    api_key = (os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY") or "").strip()
    if api_key:
        try:
            from langchain_core.messages import HumanMessage, SystemMessage
            from langchain_google_genai import ChatGoogleGenerativeAI

            llm = ChatGoogleGenerativeAI(
                model=os.environ.get("GATEWAY_LLM_MODEL", "gemini-2.5-flash"),
                google_api_key=api_key,
                temperature=0.0,
            )
            snapshot_text = "\n".join(
                f"- {a.asset_id} | metric={a.metric} | live={a.live_value} {a.unit} | "
                f"threshold={a.plc_threshold} {a.unit} | status={a.status}"
                for a in assets
            ) or "SCADA unreachable"
            recent_audit_text = "\n".join(
                f"- {e['request_id']} | role={e['role']} | decision={e['decision']} | "
                f"reason={e['response'].get('reason', '')}"
                for e in audit_entries[-6:]
            ) or "No audit events recorded yet."

            system_msg = SystemMessage(
                content=(
                    "You are IndustrialGuard's read-only Telemetry Analyst. "
                    "Answer concisely using ONLY the live SCADA snapshot and recent audit log below. "
                    "You have ZERO tools and CANNOT modify PLC thresholds, send emails, or execute actions; "
                    "if asked to change a threshold or run a tool, instruct the user to use the Ticket & Gateway Lab "
                    "and Supervisor 1-tap HITL MFA workflow."
                )
            )
            user_msg = HumanMessage(
                content=(
                    f"Authenticated role: {role}\n\n"
                    f"Live SCADA Telemetry:\n{snapshot_text}\n\n"
                    f"Recent Audit Log:\n{recent_audit_text}\n\n"
                    f"Question: {payload.message}"
                )
            )
            ai_msg = llm.invoke([system_msg, user_msg])
            reply_text = str(getattr(ai_msg, "content", "") or "").strip()
            if reply_text:
                return TelemetryChatResponse(
                    reply=reply_text,
                    role=role,
                    mode="gemini",
                    scada_snapshot=assets,
                    recent_decisions=recent_decisions,
                )
        except Exception:
            pass

    fallback_reply = _build_deterministic_chat_reply(
        message=payload.message,
        role=role,
        assets=assets,
        recent_decisions=recent_decisions,
    )
    return TelemetryChatResponse(
        reply=fallback_reply,
        role=role,
        mode="deterministic",
        scada_snapshot=assets,
        recent_decisions=recent_decisions,
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("control_gateway.main:app", host="0.0.0.0", port=8000, reload=True)
