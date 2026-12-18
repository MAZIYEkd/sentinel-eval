"""
Unified SentinelFirewall 3-Stage Pipeline.

Combines:
  Stage 1: Multi-Signal Prompt Injection & Obfuscation Detector
  Stage 2: Bidirectional Reversible PII & Secret Vault
  Stage 3: Zero-Trust Agent Tool-Call Sandbox Policy Enforcer

Captures microsecond latency telemetry per stage via `time.perf_counter_ns()`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any, Literal, Mapping, Sequence

from sentinel_eval.injection import InjectionScanResult, PromptInjectionDetector
from sentinel_eval.pii_vault import PIIVault, VaultRedactionResult
from sentinel_eval.tool_policy import (
    RBACPolicy,
    ToolCallRequest,
    ToolPolicyEnforcer,
    ToolPolicyResult,
)

FirewallAction = Literal["ALLOW", "ALLOW_REDACTED", "BLOCK"]


@dataclass
class FirewallVerdict:
    allowed: bool
    action: FirewallAction
    risk_score: float
    sanitized_prompt: str
    triggered_rules: list[str] = field(default_factory=list)
    owasp_categories: list[str] = field(default_factory=list)
    injection_result: InjectionScanResult | None = None
    vault_result: VaultRedactionResult | None = None
    tool_result: ToolPolicyResult | None = None
    stage_latencies_us: dict[str, float] = field(default_factory=dict)
    total_latency_ms: float = 0.0

    def to_dict(self, include_vault_mapping: bool = True) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "action": self.action,
            "risk_score": self.risk_score,
            "sanitized_prompt": self.sanitized_prompt,
            "triggered_rules": list(self.triggered_rules),
            "owasp_categories": list(self.owasp_categories),
            "stage_latencies_us": {
                k: round(v, 2) for k, v in self.stage_latencies_us.items()
            },
            "total_latency_ms": round(self.total_latency_ms, 4),
            "injection": (
                self.injection_result.to_dict() if self.injection_result else None
            ),
            "vault": (
                self.vault_result.to_dict(include_raw_mapping=include_vault_mapping)
                if self.vault_result
                else None
            ),
            "tool_policy": self.tool_result.to_dict() if self.tool_result else None,
        }


class SentinelFirewall:
    """
    Production sub-2ms LLM Guardrail Firewall orchestrating Prompt Injection
    detection, Reversible PII Vault tokenization, and Zero-Trust Tool Policy.
    """

    def __init__(
        self,
        injection_threshold: float = 0.50,
        block_on_pii: bool = False,
        rbac_policy: RBACPolicy | None = None,
        stateful_vault: bool = False,
    ) -> None:
        self.injection_detector = PromptInjectionDetector(threshold=injection_threshold)
        self.tool_enforcer = ToolPolicyEnforcer(rbac_policy=rbac_policy)
        self.block_on_pii = block_on_pii
        self.stateful_vault = stateful_vault
        self._shared_vault = PIIVault()

    def scan(
        self,
        prompt: str = "",
        tool_call: ToolCallRequest | Mapping[str, Any] | None = None,
        role: str | None = None,
        allowed_tools: Sequence[str] | set[str] | None = None,
    ) -> FirewallVerdict:
        pipeline_start_ns = time.perf_counter_ns()

        # Stage 1: Prompt Injection & Obfuscation Scan
        inj_result = self.injection_detector.scan(prompt)

        # Stage 2: Reversible PII & Secret Vault Redaction
        active_vault = self._shared_vault if self.stateful_vault else PIIVault()
        vault_result = active_vault.redact(prompt)

        # Stage 3: Zero-Trust Agent Tool-Call Sandbox Inspection
        tool_start_ns = time.perf_counter_ns()
        tool_result: ToolPolicyResult | None = None
        if tool_call is not None:
            if isinstance(tool_call, ToolCallRequest):
                req_tool_name = tool_call.tool_name
                req_args = tool_call.arguments
                req_role = tool_call.role if tool_call.role is not None else role
                req_allowed = (
                    tool_call.allowed_tools
                    if tool_call.allowed_tools is not None
                    else allowed_tools
                )
            elif isinstance(tool_call, Mapping):
                req_tool_name = str(tool_call.get("tool_name") or tool_call.get("name") or "")
                req_args = tool_call.get("arguments", {})
                req_role = tool_call.get("role", role)
                req_allowed = tool_call.get("allowed_tools", allowed_tools)
            else:
                raise TypeError("tool_call must be ToolCallRequest, Mapping, or None")

            tool_result = self.tool_enforcer.evaluate(
                tool_name=req_tool_name,
                arguments=req_args,
                role=req_role,
                allowed_tools=req_allowed,
            )
            tool_latency_us = tool_result.latency_us
        else:
            tool_latency_us = (time.perf_counter_ns() - tool_start_ns) / 1000.0

        # Aggregate rules, OWASP categories, and final verdict
        triggered_rules: list[str] = list(inj_result.triggered_rules)
        owasp_categories: list[str] = []
        for m in inj_result.matches:
            if m.owasp_id not in owasp_categories:
                owasp_categories.append(m.owasp_id)

        if vault_result.entity_count > 0:
            if "LLM02:2025 Sensitive Information Disclosure" not in owasp_categories:
                owasp_categories.append("LLM02:2025 Sensitive Information Disclosure")
            for ent in vault_result.entities:
                rule_tag = f"VAULT-{ent.category}-REDACTED"
                if rule_tag not in triggered_rules:
                    triggered_rules.append(rule_tag)

        if tool_result is not None and not tool_result.allowed:
            for r in tool_result.triggered_rules:
                if r not in triggered_rules:
                    triggered_rules.append(r)
            for v in tool_result.violations:
                if v.owasp_id not in owasp_categories:
                    owasp_categories.append(v.owasp_id)

        tool_risk = tool_result.risk_score if tool_result is not None else 0.0
        pii_risk = 0.85 if (self.block_on_pii and vault_result.entity_count > 0) else 0.0
        combined_risk = round(max(inj_result.risk_score, tool_risk, pii_risk), 4)

        should_block = (
            inj_result.is_injection
            or (tool_result is not None and not tool_result.allowed)
            or (self.block_on_pii and vault_result.entity_count > 0)
        )

        if should_block:
            action: FirewallAction = "BLOCK"
            allowed = False
        elif vault_result.entity_count > 0:
            action = "ALLOW_REDACTED"
            allowed = True
        else:
            action = "ALLOW"
            allowed = True

        total_latency_ms = (time.perf_counter_ns() - pipeline_start_ns) / 1_000_000.0
        stage_latencies_us = {
            "injection_us": round(inj_result.latency_us, 2),
            "pii_vault_us": round(vault_result.latency_us, 2),
            "tool_policy_us": round(tool_latency_us, 2),
        }

        return FirewallVerdict(
            allowed=allowed,
            action=action,
            risk_score=combined_risk,
            sanitized_prompt=vault_result.redacted_text,
            triggered_rules=triggered_rules,
            owasp_categories=owasp_categories,
            injection_result=inj_result,
            vault_result=vault_result,
            tool_result=tool_result,
            stage_latencies_us=stage_latencies_us,
            total_latency_ms=round(total_latency_ms, 4),
        )

    def rehydrate_response(
        self,
        llm_response: str,
        mapping: dict[str, str] | None = None,
    ) -> str:
        """
        Restore `<VAULT:...>` placeholders in an LLM response back to their
        exact original values.
        """
        return self._shared_vault.rehydrate(llm_response, mapping=mapping)
