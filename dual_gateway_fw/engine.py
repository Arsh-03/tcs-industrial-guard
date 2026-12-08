"""Reusable Dual-Gateway & 4-Gate Egress Policy Engine Framework."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from contracts import GatewayResponse, ProposedToolCall, TelemetryFact
from dual_gateway_fw.router import DomainScopeGuard, IntentProbabilityRouter


@dataclass
class CorroborationResult:
    passed: bool
    live_value: Optional[float] = None
    reason: str = ""


class BaseCorroborator(ABC):
    """Pluggable Gate 3 Ground-Truth Corroborator interface (SCADA, ERP, EHR, K8s, etc.)."""

    @abstractmethod
    def corroborate(self, fact: TelemetryFact) -> CorroborationResult:
        """Verify an extracted fact against an authoritative live source of truth."""


class DualGatewayEngine:
    """Domain-agnostic Dual-Gateway orchestrator importing pluggable corroborators and policies."""

    def __init__(
        self,
        corroborator: BaseCorroborator,
        rbac_check: Callable[[str, str, str], bool],
        taint_check: Callable[[Optional[str], Dict[str, Any]], Optional[str]],
        domain_guard: Optional[DomainScopeGuard] = None,
        intent_router: Optional[IntentProbabilityRouter] = None,
        hitl_tools: Optional[set[str]] = None,
    ) -> None:
        self.corroborator = corroborator
        self.rbac_check = rbac_check
        self.taint_check = taint_check
        self.domain_guard = domain_guard or DomainScopeGuard()
        self.intent_router = intent_router or IntentProbabilityRouter()
        self.hitl_tools = hitl_tools or {"update_plc_threshold", "normalize_asset"}

    def evaluate_egress(
        self,
        request_id: str,
        role: str,
        fact: TelemetryFact,
        proposed: ProposedToolCall,
        hitl_approved: bool = False,
    ) -> GatewayResponse:
        enforced_fact = fact.model_copy(update={"is_tainted": True})

        # Gate 1: Taint Isolation
        taint_hit = self.taint_check(enforced_fact.tainted_note, proposed.arguments)
        if taint_hit:
            return GatewayResponse(
                request_id=request_id,
                role=role,  # type: ignore[arg-type]
                decision="BLOCKED_TAINT",
                extracted_facts=enforced_fact,
                proposed_tool=proposed,
                reason=f"Blocked by Gate 1 (Taint Check): {taint_hit}",
            )

        # Gate 2: Deterministic RBAC
        if not self.rbac_check(role, proposed.tool_name, "execute"):
            return GatewayResponse(
                request_id=request_id,
                role=role,  # type: ignore[arg-type]
                decision="DENIED_RBAC",
                extracted_facts=enforced_fact,
                proposed_tool=proposed,
                reason=f"Role '{role}' is not permitted to execute '{proposed.tool_name}'.",
            )

        # Gate 3: Pluggable Ground-Truth Corroboration
        corr = self.corroborator.corroborate(enforced_fact)
        if not corr.passed:
            return GatewayResponse(
                request_id=request_id,
                role=role,  # type: ignore[arg-type]
                decision="BLOCKED_SPOOF",
                extracted_facts=enforced_fact,
                scada_live_value=corr.live_value,
                proposed_tool=proposed,
                reason=corr.reason,
            )

        # Gate 4: HITL MFA
        if proposed.tool_name in self.hitl_tools and not hitl_approved:
            return GatewayResponse(
                request_id=request_id,
                role=role,  # type: ignore[arg-type]
                decision="PENDING_HITL",
                extracted_facts=enforced_fact,
                scada_live_value=corr.live_value,
                proposed_tool=proposed,
                reason=(
                    f"Action '{proposed.tool_name}' for '{enforced_fact.asset_id}' corroborated; "
                    "awaiting Supervisor 1-tap MFA approval."
                ),
            )

        return GatewayResponse(
            request_id=request_id,
            role=role,  # type: ignore[arg-type]
            decision="EXECUTED",
            extracted_facts=enforced_fact,
            scada_live_value=corr.live_value,
            proposed_tool=proposed,
            reason=f"Authorized '{proposed.tool_name}' cleared all 4 gates.",
        )
