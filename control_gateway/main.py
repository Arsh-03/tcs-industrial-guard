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

from contracts import GatewayResponse, TelemetryFact
from control_gateway import store
from control_gateway.auth import create_access_token, require_gateway_role
from control_gateway.graph import gateway_graph, get_enforcer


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


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("control_gateway.main:app", host="0.0.0.0", port=8000, reload=True)
