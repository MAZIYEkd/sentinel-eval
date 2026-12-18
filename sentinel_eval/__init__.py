"""
Sentinel-Eval: Sub-2ms Streaming LLM Guardrail Firewall (OWASP LLM Top-10),
Reversible PII Vault & Agent CI/CD Regression Harness.
"""

from sentinel_eval.firewall import FirewallVerdict, SentinelFirewall
from sentinel_eval.harness import (
    AgentRunRecord,
    GoldenTestCase,
    RegressionGateConfig,
    RegressionHarness,
    RegressionSuiteReport,
)
from sentinel_eval.injection import (
    InjectionRuleMatch,
    InjectionScanResult,
    PromptInjectionDetector,
)
from sentinel_eval.pii_vault import (
    PIIEntity,
    PIIVault,
    VaultRedactionResult,
    validate_luhn,
)
from sentinel_eval.tool_policy import (
    RBACPolicy,
    ToolCallRequest,
    ToolPolicyEnforcer,
    ToolPolicyResult,
    ToolViolation,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "AgentRunRecord",
    "FirewallVerdict",
    "GoldenTestCase",
    "InjectionRuleMatch",
    "InjectionScanResult",
    "PIIEntity",
    "PIIVault",
    "PromptInjectionDetector",
    "RBACPolicy",
    "RegressionGateConfig",
    "RegressionHarness",
    "RegressionSuiteReport",
    "SentinelFirewall",
    "ToolCallRequest",
    "ToolPolicyEnforcer",
    "ToolPolicyResult",
    "ToolViolation",
    "VaultRedactionResult",
    "validate_luhn",
]
