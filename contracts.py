from datetime import datetime
from typing import Literal, Optional, Dict, Any
from pydantic import BaseModel, Field

# --- 1. Data Gateway (LLM-B) Output Contract ---
class TelemetryFact(BaseModel):
    asset_id: str = Field(..., pattern=r"^[A-Za-z0-9_-]+$")
    metric: Literal["vibration", "temperature", "pressure", "power"]
    value: float
    unit: str
    severity: Literal["normal", "warning", "critical"]
    # Tainted free-text: UI display only, strictly blocked from tool arguments
    tainted_note: Optional[str] = Field(None, max_length=200)
    is_tainted: bool = True

# --- 2. SCADA Microservice Ground-Truth Contract ---
class SCADAAsset(BaseModel):
    asset_id: str
    metric: str
    live_value: float
    unit: str
    plc_threshold: float
    status: Literal["healthy", "fault_injected"]
    updated_at: datetime

# --- 3. Control Gateway & Egress Policy Contract ---
class ProposedToolCall(BaseModel):
    tool_name: Literal[
        "append_maintenance_log",
        "update_plc_threshold",
        "normalize_asset",
        "send_email",
    ]
    arguments: Dict[str, Any]

class GatewayResponse(BaseModel):
    request_id: str
    role: Literal["viewer", "operator", "supervisor"]
    decision: Literal["EXECUTED", "PENDING_HITL", "BLOCKED_SPOOF", "BLOCKED_TAINT", "DENIED_RBAC"]
    extracted_facts: TelemetryFact
    scada_live_value: Optional[float] = None
    proposed_tool: Optional[ProposedToolCall] = None
    reason: str