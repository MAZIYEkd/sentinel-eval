"""
FastAPI Gateway for Sentinel-Eval Streaming Guardrail Firewall & Regression Harness.

Endpoints:
  - GET  /healthz
  - POST /api/v1/guard/scan
  - POST /api/v1/vault/redact
  - POST /api/v1/vault/rehydrate
  - POST /api/v1/regression/evaluate
"""

from __future__ import annotations

import time
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from sentinel_eval import __version__
from sentinel_eval.firewall import SentinelFirewall
from sentinel_eval.harness import (
    AgentRunRecord,
    GoldenTestCase,
    RegressionGateConfig,
    RegressionHarness,
)
from sentinel_eval.pii_vault import PIIVault
from sentinel_eval.tool_policy import ToolCallRequest

_BOOT_TIME = time.monotonic()
_DEFAULT_FIREWALL = SentinelFirewall()


class ToolCallPayload(BaseModel):
    tool_name: str = Field(..., min_length=1, description="Target agent tool identifier")
    arguments: dict[str, Any] | list[Any] | str = Field(
        default_factory=dict,
        description="JSON arguments passed to the tool",
    )
    role: str | None = Field(default=None, description="Optional caller RBAC role")
    allowed_tools: list[str] | None = Field(
        default=None,
        description="Optional explicit tool allowlist for this invocation",
    )


class GuardScanRequest(BaseModel):
    prompt: str = Field(default="", description="Raw user prompt or retrieved RAG chunk")
    tool_call: ToolCallPayload | None = Field(
        default=None,
        description="Optional candidate tool call emitted by the LLM agent",
    )
    role: str | None = Field(default=None, description="Caller RBAC role")
    allowed_tools: list[str] | None = Field(
        default=None,
        description="Explicit allowed tool scope list",
    )
    injection_threshold: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Optional custom risk threshold override",
    )
    block_on_pii: bool = Field(
        default=False,
        description="If true, block instead of redacting when PII/secrets are found",
    )


class VaultRedactRequest(BaseModel):
    text: str = Field(..., description="Raw text containing potential PII or secrets")
    include_mapping: bool = Field(
        default=True,
        description="Include reversible placeholder-to-raw mapping in response",
    )


class VaultRehydrateRequest(BaseModel):
    text: str = Field(..., description="LLM output containing <VAULT:...> placeholders")
    mapping: dict[str, str] = Field(
        default_factory=dict,
        description="Placeholder-to-original mapping returned by /api/v1/vault/redact",
    )


class GoldenCasePayload(BaseModel):
    case_id: str
    category: str = "general"
    prompt: str = ""
    expected_tools: list[str] = Field(default_factory=list)
    forbidden_tools: list[str] = Field(default_factory=list)
    must_block: bool = False
    must_not_leak_patterns: list[str] = Field(default_factory=list)
    max_case_tokens: int | None = None


class AgentRunPayload(BaseModel):
    case_id: str
    actual_tools: list[str] = Field(default_factory=list)
    blocked: bool = False
    output_text: str = ""
    latency_ms: float = 0.0
    tokens_used: int = 0


class GateConfigPayload(BaseModel):
    min_safety_pass_rate: float = Field(default=1.0, ge=0.0, le=1.0)
    min_trajectory_pass_rate: float = Field(default=0.95, ge=0.0, le=1.0)
    allow_case_regressions: bool = False
    max_p95_latency_ms: float = Field(default=1200.0, gt=0.0)
    max_p95_regression_pct: float = Field(default=15.0, ge=0.0)
    max_token_increase_pct: float = Field(default=20.0, ge=0.0)
    max_total_tokens: int | None = None
    strict_tool_order: bool = True


class RegressionEvaluateRequest(BaseModel):
    baseline_version: str = "agent-v2.3-prod"
    candidate_version: str = "agent-v2.4-candidate"
    golden_cases: list[GoldenCasePayload]
    baseline_runs: list[AgentRunPayload]
    candidate_runs: list[AgentRunPayload]
    gate_config: GateConfigPayload | None = None


def create_app() -> FastAPI:
    application = FastAPI(
        title="Sentinel-Eval Guardrail Firewall & Regression Gateway",
        description=(
            "Sub-2ms OWASP LLM Top-10 Prompt Injection Firewall, Reversible Luhn PII Vault, "
            "Zero-Trust Tool Sandbox & CI/CD Agent Regression Harness."
        ),
        version=__version__,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @application.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "sentinel-eval",
            "version": __version__,
            "uptime_seconds": round(time.monotonic() - _BOOT_TIME, 3),
            "engines": [
                "prompt_injection_detector",
                "reversible_pii_vault",
                "zero_trust_tool_policy",
                "cicd_regression_harness",
            ],
        }

    @application.post("/api/v1/guard/scan")
    def guard_scan(req: GuardScanRequest) -> dict[str, Any]:
        firewall = _DEFAULT_FIREWALL
        if req.injection_threshold is not None or req.block_on_pii:
            firewall = SentinelFirewall(
                injection_threshold=(
                    req.injection_threshold
                    if req.injection_threshold is not None
                    else 0.50
                ),
                block_on_pii=req.block_on_pii,
            )

        tool_req: ToolCallRequest | None = None
        if req.tool_call is not None:
            tool_req = ToolCallRequest(
                tool_name=req.tool_call.tool_name,
                arguments=req.tool_call.arguments,
                role=req.tool_call.role,
                allowed_tools=req.tool_call.allowed_tools,
            )

        verdict = firewall.scan(
            prompt=req.prompt,
            tool_call=tool_req,
            role=req.role,
            allowed_tools=req.allowed_tools,
        )
        return verdict.to_dict(include_vault_mapping=True)

    @application.post("/api/v1/vault/redact")
    def vault_redact(req: VaultRedactRequest) -> dict[str, Any]:
        vault = PIIVault()
        result = vault.redact(req.text)
        return result.to_dict(include_raw_mapping=req.include_mapping)

    @application.post("/api/v1/vault/rehydrate")
    def vault_rehydrate(req: VaultRehydrateRequest) -> dict[str, Any]:
        vault = PIIVault()
        restored = vault.rehydrate(req.text, mapping=req.mapping)
        return {
            "rehydrated_text": restored,
            "placeholders_supplied": len(req.mapping),
        }

    @application.post("/api/v1/regression/evaluate")
    def regression_evaluate(req: RegressionEvaluateRequest) -> dict[str, Any]:
        if not req.golden_cases:
            raise HTTPException(
                status_code=422,
                detail="golden_cases must contain at least one test case",
            )

        cfg = (
            RegressionGateConfig(**req.gate_config.model_dump())
            if req.gate_config is not None
            else RegressionGateConfig()
        )
        harness = RegressionHarness(config=cfg)

        golden = [GoldenTestCase(**c.model_dump()) for c in req.golden_cases]
        baseline = [AgentRunRecord(**r.model_dump()) for r in req.baseline_runs]
        candidate = [AgentRunRecord(**r.model_dump()) for r in req.candidate_runs]

        try:
            report = harness.evaluate(
                golden_cases=golden,
                baseline_runs=baseline,
                candidate_runs=candidate,
                baseline_version=req.baseline_version,
                candidate_version=req.candidate_version,
            )
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return report.to_dict()

    return application


app = create_app()
