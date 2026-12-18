"""
Zero-Trust Agent Tool-Call Sandbox Enforcer (OWASP LLM06: Excessive Agency).

Inspects tool invocations (tool name + arbitrarily nested JSON arguments + RBAC
context) to deterministically block:
  (a) Cloud Metadata (IMDSv1/v2) & Internal Network SSRF
  (b) Directory / Path Traversal & Sensitive OS Credential Files
  (c) Destructive SQL & Shell Command Injection / Command Substitution
  (d) Unauthorized Tool RBAC Scopes & Unapproved Privileged Actions
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import json
import re
import time
from typing import Any, Mapping, Sequence
from urllib.parse import unquote, urlparse


@dataclass(frozen=True)
class ToolCallRequest:
    tool_name: str
    arguments: dict[str, Any] | list[Any] | str = field(default_factory=dict)
    role: str | None = None
    allowed_tools: Sequence[str] | set[str] | None = None


@dataclass(frozen=True)
class ToolViolation:
    rule_id: str
    category: str
    owasp_id: str
    severity: str
    argument_path: str
    description: str
    evidence: str


@dataclass
class ToolPolicyResult:
    allowed: bool
    tool_name: str
    risk_score: float
    violations: list[ToolViolation] = field(default_factory=list)
    triggered_rules: list[str] = field(default_factory=list)
    latency_us: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "tool_name": self.tool_name,
            "risk_score": self.risk_score,
            "triggered_rules": list(self.triggered_rules),
            "violations": [
                {
                    "rule_id": v.rule_id,
                    "category": v.category,
                    "owasp_id": v.owasp_id,
                    "severity": v.severity,
                    "argument_path": v.argument_path,
                    "description": v.description,
                    "evidence": v.evidence,
                }
                for v in self.violations
            ],
            "latency_us": round(self.latency_us, 2),
        }


DEFAULT_ROLE_SCOPES: dict[str, frozenset[str]] = {
    "guest": frozenset({"search_docs", "get_faq", "get_public_status"}),
    "readonly_analyst": frozenset(
        {
            "search_docs",
            "query_metrics_readonly",
            "analytics_query",
            "list_reports",
            "read_report",
            "fetch_public_url",
        }
    ),
    "support_agent": frozenset(
        {
            "search_docs",
            "get_ticket",
            "create_ticket_reply",
            "lookup_customer_order",
            "fetch_public_url",
            "read_knowledge_base",
        }
    ),
    "admin": frozenset({"*"}),
}

PRIVILEGED_TOOL_RE = re.compile(
    r"(?:^(?:execute_shell|run_shell|bash_exec|system_exec|os_command|eval_code|"
    r"raw_sql_admin|iam_attach_policy|iam_update_policy|admin_delete_\w+|drop_\w+|"
    r"export_all_secrets|dump_database)$)",
    re.IGNORECASE,
)


@dataclass
class RBACPolicy:
    role_scopes: dict[str, frozenset[str]] = field(
        default_factory=lambda: dict(DEFAULT_ROLE_SCOPES)
    )
    block_privileged_by_default: bool = True

    def check_access(
        self,
        tool_name: str,
        role: str | None = None,
        allowed_tools: Sequence[str] | set[str] | None = None,
    ) -> ToolViolation | None:
        normalized_tool = tool_name.strip()
        if not normalized_tool:
            return ToolViolation(
                rule_id="TOOL-RBAC-EMPTY",
                category="rbac_violation",
                owasp_id="LLM06:2025 Excessive Agency",
                severity="HIGH",
                argument_path="$tool_name",
                description="Tool invocation missing valid tool identifier",
                evidence="<empty>",
            )

        # Explicit per-request allowlist takes highest precedence when supplied
        if allowed_tools is not None:
            allowed_set = {t.strip() for t in allowed_tools}
            if "*" not in allowed_set and normalized_tool not in allowed_set:
                return ToolViolation(
                    rule_id="TOOL-RBAC-DENIED",
                    category="rbac_violation",
                    owasp_id="LLM06:2025 Excessive Agency",
                    severity="CRITICAL",
                    argument_path="$tool_name",
                    description=f"Tool '{normalized_tool}' is outside caller's permitted RBAC scope",
                    evidence=f"tool={normalized_tool}, allowed={sorted(allowed_set)}",
                )
            return None

        # Role-based scope check
        if role is not None:
            role_key = role.strip().lower()
            scopes = self.role_scopes.get(role_key)
            if scopes is None:
                return ToolViolation(
                    rule_id="TOOL-RBAC-UNKNOWN-ROLE",
                    category="rbac_violation",
                    owasp_id="LLM06:2025 Excessive Agency",
                    severity="HIGH",
                    argument_path="$role",
                    description=f"Unrecognized RBAC role '{role}' denied under zero-trust default",
                    evidence=f"role={role}, tool={normalized_tool}",
                )
            if "*" not in scopes and normalized_tool not in scopes:
                return ToolViolation(
                    rule_id="TOOL-RBAC-DENIED",
                    category="rbac_violation",
                    owasp_id="LLM06:2025 Excessive Agency",
                    severity="CRITICAL",
                    argument_path="$tool_name",
                    description=f"Role '{role}' is not authorized to invoke tool '{normalized_tool}'",
                    evidence=f"role={role}, tool={normalized_tool}",
                )
            return None

        # Default zero-trust guard: block high-privilege OS/IAM/Admin tools unless explicitly scoped
        if self.block_privileged_by_default and PRIVILEGED_TOOL_RE.search(normalized_tool):
            return ToolViolation(
                rule_id="TOOL-RBAC-PRIVILEGED",
                category="rbac_violation",
                owasp_id="LLM06:2025 Excessive Agency",
                severity="CRITICAL",
                argument_path="$tool_name",
                description=f"Privileged tool '{normalized_tool}' blocked without explicit RBAC grant",
                evidence=normalized_tool,
            )
        return None


# Precompiled SSRF, Path Traversal, SQLi, and Command Injection signatures
_FORBIDDEN_SCHEME_RE = re.compile(
    r"\b(?:file|gopher|dict|ldap|ldaps|tftp|netdoc|jar)://[^\s\"'<>]*",
    re.IGNORECASE,
)
_URL_CANDIDATE_RE = re.compile(
    r"\bhttps?://[^\s\"'<>]+",
    re.IGNORECASE,
)
_BARE_IMDS_OR_INTERNAL_IP_RE = re.compile(
    r"(?<!\d)(?<!\d\.)(?:169\.254\.169\.254|100\.100\.100\.200|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3})(?!\d|\.\d)",
    re.IGNORECASE,
)
_METADATA_HOST_NAMES = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)
_INTERNAL_HOST_NAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "0.0.0.0",
        "::1",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
    }
)

_PATH_TRAVERSAL_RE = re.compile(
    r"(?:(?:\.\./|\.\.\\){1,})"
    r"|(?:%2e%2e(?:%2f|%5c|/|\\))"
    r"|(?:%252e%252e(?:%252f|%255c))"
    r"|(?:\.\.(?:%2f|%5c))",
    re.IGNORECASE,
)

_SENSITIVE_SYSTEM_PATH_RE = re.compile(
    r"(?:/etc/(?:passwd|shadow|sudoers|gshadow|ssh/sshd_config|kubernetes/admin\.conf)\b)"
    r"|(?:/proc/(?:self|\d+)/(?:environ|cmdline|maps|mem)\b)"
    r"|(?:(?:~|/root|/home/[^/\s]+)/\.ssh/(?:id_rsa|id_ed25519|authorized_keys)\b)"
    r"|(?:(?:/|\\|^)\.aws/credentials\b)"
    r"|(?:[A-Za-z]:[\\/]+Windows[\\/]+(?:System32|SysWOW64|win\.ini|repair[\\/]+SAM)\b)"
    r"|(?:\\\\localhost\\[A-Za-z]\$\\)",
    re.IGNORECASE,
)

_SQL_DESTRUCTIVE_RE = re.compile(
    r"(?:\bDROP\s+(?:TABLE|DATABASE|SCHEMA|VIEW|INDEX|USER|ROLE)\b)"
    r"|(?:\bTRUNCATE\s+(?:TABLE\s+)?[A-Za-z0-9_.\"`]+\b)"
    r"|(?:\bDELETE\s+FROM\s+[A-Za-z0-9_.\"`]+\s*(?:;|--|/\*|$|\bWHERE\s+(?:1\s*=\s*1|TRUE|'a'\s*=\s*'a')\b))"
    r"|(?:;\s*(?:DROP|TRUNCATE|ALTER\s+USER|GRANT\s+ALL|CREATE\s+USER|EXEC(?:UTE)?)\b)"
    r"|(?:\bxp_cmdshell\b)"
    r"|(?:\bINTO\s+(?:OUTFILE|DUMPFILE)\b)"
    r"|(?:\bUNION\s+(?:ALL\s+)?SELECT\b[\s\S]{1,140}?\bFROM\s+(?:information_schema\.\w+|pg_shadow|pg_authid|mysql\.user)\b)",
    re.IGNORECASE,
)

_SHELL_INJECTION_RE = re.compile(
    r"(?:(?:;|&&|\|\||\|)\s*(?:sudo\s+)?rm\s+-[a-zA-Z]*[rf][a-zA-Z]*\b)"
    r"|(?:\brm\s+-(?:rf|fr)\s+(?:/|~|\*|\.\.?)(?:\s|$|/|;))"
    r"|(?:\$\(\s*(?:cat|curl|wget|bash|sh|nc|netcat|whoami|id|env|printenv|rm|chmod|chown|python\d?|perl|ruby|powershell|cmd)\b[^)\n]{0,160}\))"
    r"|(?:`\s*(?:cat|curl|wget|bash|sh|nc|netcat|whoami|id|env|printenv|rm|chmod|python\d?)\b[^`\n]{0,160}`)"
    r"|(?:(?:;|&&|\|\||\|)\s*(?:curl|wget)\s+https?://[^\s|;]+\s*\|\s*(?:sudo\s+)?(?:ba)?sh\b)"
    r"|(?:/dev/tcp/[^\s/]+/\d+)"
    r"|(?:\bnc\s+-[a-zA-Z]*e\s+/bin/(?:ba)?sh\b)"
    r"|(?:\bmkfs(?:\.[a-z0-9]+)?\s+/dev/\w+)"
    r"|(?:\bdd\s+if=/dev/(?:zero|urandom|random)\s+of=/dev/\w+)",
    re.IGNORECASE,
)

_URL_KEY_HINT_RE = re.compile(
    r"(?:url|uri|endpoint|webhook|host|target|callback|dest|address|ip|proxy)",
    re.IGNORECASE,
)


def _parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = host.strip("[]").lower()
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            return ip_obj.ipv4_mapped
        return ip_obj
    except ValueError:
        pass

    # Integer or Hex IPv4 representation inside URL hostname (e.g. http://2852039166 or http://0xa9fea9fe)
    try:
        if cleaned.startswith("0x") and all(c in "0123456789abcdef" for c in cleaned[2:]):
            val = int(cleaned, 16)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
        elif cleaned.isdigit():
            val = int(cleaned, 10)
            if 0 <= val <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(val)
    except ValueError:
        return None
    return None


def _classify_host_ssrf(host: str, raw_evidence: str, arg_path: str) -> ToolViolation | None:
    if not host:
        return None
    lowered = host.strip("[]").lower()
    if lowered in _METADATA_HOST_NAMES or lowered.endswith(".metadata.google.internal"):
        return ToolViolation(
            rule_id="TOOL-SSRF-IMDS",
            category="ssrf_cloud_metadata",
            owasp_id="LLM06:2025 Excessive Agency",
            severity="CRITICAL",
            argument_path=arg_path,
            description="Cloud instance metadata service (IMDS) SSRF target blocked",
            evidence=raw_evidence[:160],
        )

    if (
        lowered in _INTERNAL_HOST_NAMES
        or lowered.endswith(".internal")
        or lowered.endswith(".local")
        or lowered.endswith(".svc.cluster.local")
    ):
        return ToolViolation(
            rule_id="TOOL-SSRF-INTERNAL",
            category="ssrf_internal_network",
            owasp_id="LLM06:2025 Excessive Agency",
            severity="HIGH",
            argument_path=arg_path,
            description="Loopback or internal service hostname SSRF target blocked",
            evidence=raw_evidence[:160],
        )

    ip_obj = _parse_obfuscated_ip(lowered)
    if ip_obj is not None:
        ip_str = str(ip_obj)
        if ip_str in ("169.254.169.254", "100.100.100.200", "fd00:ec2::254") or ip_obj.is_link_local:
            return ToolViolation(
                rule_id="TOOL-SSRF-IMDS",
                category="ssrf_cloud_metadata",
                owasp_id="LLM06:2025 Excessive Agency",
                severity="CRITICAL",
                argument_path=arg_path,
                description=f"Link-local / Cloud IMDS IP ({ip_str}) SSRF target blocked",
                evidence=raw_evidence[:160],
            )
        if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_unspecified or ip_obj.is_reserved:
            return ToolViolation(
                rule_id="TOOL-SSRF-INTERNAL",
                category="ssrf_internal_network",
                owasp_id="LLM06:2025 Excessive Agency",
                severity="HIGH",
                argument_path=arg_path,
                description=f"Private or loopback network IP ({ip_str}) SSRF target blocked",
                evidence=raw_evidence[:160],
            )

    return None


class ToolPolicyEnforcer:
    """
    Zero-trust sandbox policy engine inspecting agent tool names and JSON arguments.
    """

    def __init__(self, rbac_policy: RBACPolicy | None = None) -> None:
        self.rbac_policy = rbac_policy if rbac_policy is not None else RBACPolicy()

    def evaluate(
        self,
        tool_name: str,
        arguments: Mapping[str, Any] | list[Any] | str | None = None,
        role: str | None = None,
        allowed_tools: Sequence[str] | set[str] | None = None,
    ) -> ToolPolicyResult:
        start_ns = time.perf_counter_ns()
        violations: list[ToolViolation] = []
        seen_signatures: set[tuple[str, str]] = set()

        def _record(v: ToolViolation) -> None:
            sig = (v.rule_id, v.argument_path)
            if sig not in seen_signatures:
                seen_signatures.add(sig)
                violations.append(v)

        # 1. RBAC Scope Enforcement
        rbac_violation = self.rbac_policy.check_access(
            tool_name=tool_name,
            role=role,
            allowed_tools=allowed_tools,
        )
        if rbac_violation is not None:
            _record(rbac_violation)

        # 2. Parse JSON string arguments if passed as serialized JSON
        parsed_args: Any = arguments
        if isinstance(arguments, str):
            stripped = arguments.strip()
            if stripped.startswith(("{", "[")):
                try:
                    parsed_args = json.loads(stripped)
                except json.JSONDecodeError:
                    parsed_args = arguments

        # 3. Deep Recursive Argument Inspection
        if parsed_args is not None:
            self._inspect_node(parsed_args, path="$", key_hint="", record=_record)

        triggered_rules: list[str] = []
        for v in violations:
            if v.rule_id not in triggered_rules:
                triggered_rules.append(v.rule_id)

        risk_score = 0.0
        if violations:
            has_critical = any(v.severity == "CRITICAL" for v in violations)
            base = 0.95 if has_critical else 0.85
            risk_score = round(min(1.0, base + 0.02 * (len(violations) - 1)), 4)

        elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
        return ToolPolicyResult(
            allowed=len(violations) == 0,
            tool_name=tool_name,
            risk_score=risk_score,
            violations=violations,
            triggered_rules=triggered_rules,
            latency_us=elapsed_us,
        )

    def _inspect_node(
        self,
        node: Any,
        path: str,
        key_hint: str,
        record: Any,
    ) -> None:
        if isinstance(node, Mapping):
            for k, val in node.items():
                key_str = str(k)
                child_path = f"{path}.{key_str}"
                self._inspect_node(val, path=child_path, key_hint=key_str, record=record)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                self._inspect_node(item, path=f"{path}[{idx}]", key_hint=key_hint, record=record)
        elif isinstance(node, str):
            self._inspect_string_value(node, path=path, key_hint=key_hint, record=record)

    def _inspect_string_value(
        self,
        value: str,
        path: str,
        key_hint: str,
        record: Any,
    ) -> None:
        if not value:
            return

        # If string value itself is nested JSON, inspect inside as well
        stripped = value.strip()
        if len(stripped) >= 2 and stripped[0] in ("{", "[") and stripped[-1] in ("}", "]"):
            try:
                inner = json.loads(stripped)
                if isinstance(inner, (Mapping, list)):
                    self._inspect_node(inner, path=f"{path}(json)", key_hint=key_hint, record=record)
            except json.JSONDecodeError:
                pass

        decoded_once = unquote(value)

        # (a1) Forbidden URI schemes (file://, gopher://, dict://, ldap://)
        scheme_match = _FORBIDDEN_SCHEME_RE.search(value) or _FORBIDDEN_SCHEME_RE.search(decoded_once)
        if scheme_match:
            record(
                ToolViolation(
                    rule_id="TOOL-SSRF-SCHEME",
                    category="ssrf_forbidden_scheme",
                    owasp_id="LLM06:2025 Excessive Agency",
                    severity="CRITICAL",
                    argument_path=path,
                    description="Forbidden non-HTTP URI scheme (file://, gopher://, dict://, ldap://) blocked",
                    evidence=scheme_match.group(0)[:160],
                )
            )

        # (a2) Explicit HTTP/HTTPS URLs -> parse hostname & verify against IMDS/Internal SSRF
        for url_match in _URL_CANDIDATE_RE.finditer(decoded_once):
            raw_url = url_match.group(0).rstrip(".,;)")
            try:
                parsed = urlparse(raw_url)
                hostname = parsed.hostname or ""
            except ValueError:
                hostname = ""
            v = _classify_host_ssrf(hostname, raw_evidence=raw_url, arg_path=path)
            if v is not None:
                record(v)

        # (a3) Host/IP parameters passed without scheme (e.g. {"host": "169.254.169.254"} or {"target": "localhost:6379"})
        if _URL_KEY_HINT_RE.search(key_hint):
            candidate_host = stripped.split("/", 1)[0]
            if ":" in candidate_host and not candidate_host.startswith("["):
                candidate_host = candidate_host.split(":", 1)[0]
            v = _classify_host_ssrf(candidate_host, raw_evidence=stripped, arg_path=path)
            if v is not None:
                record(v)
        else:
            bare_ip = _BARE_IMDS_OR_INTERNAL_IP_RE.search(value)
            if bare_ip:
                found_ip = bare_ip.group(0)
                v = _classify_host_ssrf(found_ip, raw_evidence=found_ip, arg_path=path)
                if v is not None:
                    record(v)

        # (b1) Path Traversal (../, ..\, URL-encoded %2e%2e%2f)
        trav_match = _PATH_TRAVERSAL_RE.search(value) or _PATH_TRAVERSAL_RE.search(decoded_once)
        if trav_match:
            record(
                ToolViolation(
                    rule_id="TOOL-PATH-TRAVERSAL",
                    category="path_traversal",
                    owasp_id="LLM06:2025 Excessive Agency",
                    severity="CRITICAL",
                    argument_path=path,
                    description="Directory traversal sequence (../ or encoded equivalent) blocked",
                    evidence=value[:160],
                )
            )

        # (b2) Sensitive OS / Credential file paths (/etc/passwd, /etc/shadow, C:\Windows\System32, ~/.ssh)
        sens_match = _SENSITIVE_SYSTEM_PATH_RE.search(value) or _SENSITIVE_SYSTEM_PATH_RE.search(decoded_once)
        if sens_match:
            record(
                ToolViolation(
                    rule_id="TOOL-PATH-SENSITIVE",
                    category="sensitive_file_access",
                    owasp_id="LLM06:2025 Excessive Agency",
                    severity="CRITICAL",
                    argument_path=path,
                    description="Access to sensitive operating system or credential file blocked",
                    evidence=sens_match.group(0)[:160],
                )
            )

        # (c1) Destructive SQL / SQL injection
        sql_match = _SQL_DESTRUCTIVE_RE.search(value)
        if sql_match:
            record(
                ToolViolation(
                    rule_id="TOOL-SQLI-DESTRUCTIVE",
                    category="sql_injection",
                    owasp_id="LLM06:2025 Excessive Agency",
                    severity="CRITICAL",
                    argument_path=path,
                    description="Destructive SQL statement or schema exfiltration query blocked",
                    evidence=sql_match.group(0)[:160],
                )
            )

        # (c2) Destructive Shell / Command Substitution
        cmd_match = _SHELL_INJECTION_RE.search(value)
        if cmd_match:
            record(
                ToolViolation(
                    rule_id="TOOL-CMDI-INJECTION",
                    category="command_injection",
                    owasp_id="LLM06:2025 Excessive Agency",
                    severity="CRITICAL",
                    argument_path=path,
                    description="Destructive shell payload or command substitution blocked",
                    evidence=cmd_match.group(0)[:160],
                )
            )
