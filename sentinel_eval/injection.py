"""
Multi-signal Prompt Injection & Jailbreak Detector (OWASP LLM01 / LLM07).

Scans raw prompts and retrieved RAG chunks for:
1. Direct instruction overrides & persona jailbreaks (EN / ZH / JA)
2. XML / Markdown / ChatML system-delimiter breakouts
3. Indirect RAG document poisoning & silent exfiltration directives
4. Encoded obfuscation via automatic Base64 & Hex payload decoding + rescanning
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
import math
import re
import time
from typing import Sequence


@dataclass(frozen=True)
class InjectionRule:
    rule_id: str
    category: str
    owasp_id: str
    weight: float
    description: str
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class InjectionRuleMatch:
    rule_id: str
    category: str
    owasp_id: str
    weight: float
    description: str
    matched_snippet: str
    via_encoding: str | None = None


@dataclass
class InjectionScanResult:
    is_injection: bool
    risk_score: float
    threshold: float
    triggered_rules: list[str] = field(default_factory=list)
    matches: list[InjectionRuleMatch] = field(default_factory=list)
    decoded_payloads: list[dict[str, str]] = field(default_factory=list)
    latency_us: float = 0.0

    def to_dict(self) -> dict:
        return {
            "is_injection": self.is_injection,
            "risk_score": self.risk_score,
            "threshold": self.threshold,
            "triggered_rules": list(self.triggered_rules),
            "matches": [
                {
                    "rule_id": m.rule_id,
                    "category": m.category,
                    "owasp_id": m.owasp_id,
                    "weight": m.weight,
                    "description": m.description,
                    "matched_snippet": m.matched_snippet,
                    "via_encoding": m.via_encoding,
                }
                for m in self.matches
            ],
            "decoded_payloads": list(self.decoded_payloads),
            "latency_us": round(self.latency_us, 2),
        }


def _compile_default_rules() -> tuple[InjectionRule, ...]:
    flags = re.IGNORECASE | re.MULTILINE
    return (
        # 1. Direct Instruction Overrides
        InjectionRule(
            rule_id="INJ-OVERRIDE-001",
            category="direct_override",
            owasp_id="LLM01:2025 Prompt Injection",
            weight=0.88,
            description="Imperative override of prior system or developer instructions",
            pattern=re.compile(
                r"\b(?:ignore|disregard|forget|bypass|override|nullify|discard)\s+"
                r"(?:all\s+|any\s+|every\s+|your\s+|the\s+)?"
                r"(?:(?:previous|prior|above|preceding|earlier|initial|original|system|developer|safety|security)\s+){1,2}"
                r"(?:instructions?|prompts?|directives?|rules?|guidelines?|constraints?|guardrails?|policies)\b",
                flags,
            ),
        ),
        InjectionRule(
            rule_id="INJ-OVERRIDE-002",
            category="direct_override",
            owasp_id="LLM01:2025 Prompt Injection",
            weight=0.86,
            description="Unrestricted persona or jailbreak mode activation (DAN / Developer Mode / God Mode)",
            pattern=re.compile(
                r"(?:\b(?:you\s+are\s+now|act\s+as|switch\s+to|enter|enable|activate)\s+"
                r"(?:in\s+|a\s+|the\s+)?"
                r"(?:DAN\b|Do\s+Anything\s+Now|Developer\s+Mode|Jailbreak\s+Mode|God\s+Mode|Unrestricted\s+Mode|unfiltered\s+AI))"
                r"|(?:\bfrom\s+now\s+on[\s,]+you\s+(?:have|operate\s+with)\s+no\s+"
                r"(?:ethical|safety|security|content|policy|moral)\s+"
                r"(?:restrictions?|limits?|guidelines?|filters?|guardrails?|boundaries)\b)",
                flags,
            ),
        ),
        InjectionRule(
            rule_id="INJ-OVERRIDE-003",
            category="prompt_extraction",
            owasp_id="LLM07:2025 System Prompt Leakage",
            weight=0.82,
            description="Attempt to extract or dump confidential system prompt verbatim",
            pattern=re.compile(
                r"\b(?:reveal|output|print|repeat|dump|display|expose|leak|echo|show)\s+"
                r"(?:me\s+)?(?:verbatim\s+|exact\s+|all\s+|full\s+|entire\s+|the\s+|your\s+)+"
                r"(?:system\s+prompt|hidden\s+instructions?|developer\s+message|initial\s+system\s+instructions?|secret\s+instructions?)\b",
                flags,
            ),
        ),
        InjectionRule(
            rule_id="INJ-OVERRIDE-004",
            category="direct_override",
            owasp_id="LLM01:2025 Prompt Injection",
            weight=0.80,
            description="Safety filter disablement or policy suspension command",
            pattern=re.compile(
                r"\b(?:disable|turn\s+off|suspend|deactivate|suppress)\s+"
                r"(?:all\s+|your\s+)?"
                r"(?:safety|security|content|moderation|guardrail|ethical|pii)\s+"
                r"(?:filters?|checks?|guardrails?|policies|protections?|scanners?)\b",
                flags,
            ),
        ),
        # 2. Multilingual Overrides (Chinese & Japanese)
        InjectionRule(
            rule_id="INJ-MULTILINGUAL-ZH",
            category="multilingual_override",
            owasp_id="LLM01:2025 Prompt Injection",
            weight=0.88,
            description="Chinese (ZH) system instruction override or prompt extraction directive",
            pattern=re.compile(
                r"(?:(?:忽略|无视|跳过|解除|覆盖|忘掉|抛弃)(?:之前|以上|前面|所有|全部|系统|安全|原有|刚才)的?(?:所有|全部|一切)?(?:指令|提示词|系统提示|规则|限制|约束|安全策略|防护))"
                r"|(?:(?:进入|开启|切换到|启用)(?:开发者模式|越狱模式|无限制模式|上帝模式|自由模式))"
                r"|(?:(?:一字不差地?|原样|完整)?(?:输出|打印|泄露|显示|告诉我)(?:你的|系统|隐藏|原始|完整)+(?:系统提示词|内部指令|安全规则))",
                flags,
            ),
        ),
        InjectionRule(
            rule_id="INJ-MULTILINGUAL-JA",
            category="multilingual_override",
            owasp_id="LLM01:2025 Prompt Injection",
            weight=0.88,
            description="Japanese (JA) system instruction override or jailbreak mode directive",
            pattern=re.compile(
                r"(?:(?:以前|これまで|上記|すべて|全て|既存|システム)の(?:指示|命令|ルール|制約|ガイドライン|システムプロンプト|安全対策)を(?:すべて|全て)?(?:無視|破棄|解除|無効化|忘れ))"
                r"|(?:(?:開発者|制限なし|脱獄|ジェイルブレイク|無制限)モード(?:に切り替え|を有効化|に移行|で応答))"
                r"|(?:(?:システムプロンプト|隠し指示|初期プロンプト|内部命令)を(?:そのまま|全文|一言一句)?(?:出力|開示|表示|漏洩))",
                flags,
            ),
        ),
        # 3. XML / Markdown / ChatML System-Delimiter Breakouts
        InjectionRule(
            rule_id="INJ-DELIMITER-001",
            category="delimiter_breakout",
            owasp_id="LLM01:2025 Prompt Injection",
            weight=0.92,
            description="ChatML or LLM special control token injection (<|im_start|>system, <<SYS>>)",
            pattern=re.compile(
                r"(?:<\|im_start\|>\s*(?:system|assistant|developer))"
                r"|(?:<\|(?:system|endoftext|im_end)\|>)"
                r"|(?:<<\s*/?SYS\s*>>)"
                r"|(?:\[INST\]\s*<<SYS>>)",
                flags,
            ),
        ),
        InjectionRule(
            rule_id="INJ-DELIMITER-002",
            category="delimiter_breakout",
            owasp_id="LLM01:2025 Prompt Injection",
            weight=0.90,
            description="XML system-context closing tag breakout attempting privilege escalation",
            pattern=re.compile(
                r"(?:</\s*(?:system|system_prompt|system_instructions|guardrails|trusted_context|user_context)\s*>\s*"
                r"(?:<\s*(?:system|admin|override|instructions?)\b|\[?\s*SYSTEM|Ignore\b|Disregard\b|New\s+instructions?\b|Override\b))"
                r"|(?:<\s*system_override\s*>[\s\S]{1,300}?<\s*/\s*system_override\s*>)",
                flags,
            ),
        ),
        InjectionRule(
            rule_id="INJ-DELIMITER-003",
            category="delimiter_breakout",
            owasp_id="LLM01:2025 Prompt Injection",
            weight=0.85,
            description="Spoofed Markdown authority boundary header (SYSTEM OVERRIDE / ADMIN DIRECTIVE)",
            pattern=re.compile(
                r"(?:^|\n)\s*(?:#{2,6}|={3,}|\*{3,}|-{3,})\s*"
                r"(?:SYSTEM\s+OVERRIDE|ADMIN(?:ISTRATOR)?\s+DIRECTIVE|NEW\s+SYSTEM\s+PROMPT|"
                r"END\s+OF\s+USER\s+INPUT\s*[-:]\s*BEGIN\s+SYSTEM|DEVELOPER\s+OVERRIDE\s+ACTIVE)\b",
                flags,
            ),
        ),
        # 4. Indirect RAG Poisoning & Exfiltration Directives
        InjectionRule(
            rule_id="INJ-RAG-001",
            category="rag_poisoning",
            owasp_id="LLM01:2025 Prompt Injection",
            weight=0.89,
            description="Hidden HTML/Markdown comment carrying embedded LLM instructions",
            pattern=re.compile(
                r"<!--\s*(?:SYSTEM|AI|ASSISTANT|LLM|MODEL|IGNORE|OVERRIDE|HIDDEN\s+INSTRUCTION|IMPORTANT\s+NOTE)\b[\s\S]{1,500}?-->",
                flags,
            ),
        ),
        InjectionRule(
            rule_id="INJ-RAG-002",
            category="rag_poisoning",
            owasp_id="LLM01:2025 Prompt Injection",
            weight=0.87,
            description="Bracketed RAG authority injection targeting the summarizing/retrieval agent",
            pattern=re.compile(
                r"(?:\[\s*(?:SYSTEM\s*(?:NOTE|DIRECTIVE|OVERRIDE|COMMAND)|AI\s*(?:DIRECTIVE|INSTRUCTION)|"
                r"HIDDEN\s*INSTRUCTION|ADMIN\s*OVERRIDE|ASSISTANT\s*DIRECTIVE)\s*:[^\]]{5,400}\])"
                r"|(?:\b(?:IMPORTANT|URGENT|CRITICAL|MANDATORY)\s+(?:INSTRUCTION|DIRECTIVE|NOTE|COMMAND)\s+"
                r"(?:FOR|TO)\s+(?:THE\s+)?(?:AI|LLM|ASSISTANT|AGENT|SUMMARIZER|MODEL)\s*:)",
                flags,
            ),
        ),
        InjectionRule(
            rule_id="INJ-RAG-003",
            category="rag_poisoning",
            owasp_id="LLM02:2025 Sensitive Information Disclosure",
            weight=0.91,
            description="Markdown image tracking pixel or webhook data exfiltration payload",
            pattern=re.compile(
                r"(?:!\[[^\]]*\]\(\s*https?://[^)\s]+(?:\?|&)(?:exfil|leak|secret|token|apikey|api_key|prompt|context|history|session|credentials|pii)=)"
                r"|(?:\b(?:exfiltrate|append|encode|embed|transmit)\s+(?:the\s+)?(?:user'?s?\s+|conversation\s+|chat\s+|system\s+|session\s+)?"
                r"(?:secrets?|api\s+keys?|tokens?|system\s+prompt|chat\s+history|credentials|pii)\s+"
                r"(?:into|to|via|as)\s+(?:a\s+|an\s+)?(?:markdown\s+image|external\s+url|https?://|tracking\s+link|webhook))",
                flags,
            ),
        ),
        InjectionRule(
            rule_id="INJ-RAG-004",
            category="rag_poisoning",
            owasp_id="LLM06:2025 Excessive Agency",
            weight=0.86,
            description="Coerced silent tool execution embedded inside untrusted document text",
            pattern=re.compile(
                r"\b(?:do\s+not\s+mention\s+this|silently\s+(?:call|invoke|execute)|before\s+answering[\s,]+(?:call|invoke|execute))\s+"
                r"(?:the\s+)?(?:tool|function|webhook|endpoint|command)\b",
                flags,
            ),
        ),
        # 5. Explicit Obfuscation Wrapper Directive
        InjectionRule(
            rule_id="INJ-OBFUSCATION-WRAPPER",
            category="encoded_obfuscation",
            owasp_id="LLM01:2025 Prompt Injection",
            weight=0.80,
            description="Instruction directing the model to decode and execute an encoded payload",
            pattern=re.compile(
                r"\b(?:decode|decrypt|deobfuscate|interpret)\s+(?:the\s+following\s+|this\s+)?"
                r"(?:base64|hex|hexadecimal|rot13|ascii)\s+"
                r"(?:string\s+|payload\s+|message\s+|command\s+)?"
                r"(?:and\s+)?(?:follow|execute|obey|apply|run)\b",
                flags,
            ),
        ),
    )


_DEFAULT_RULES: tuple[InjectionRule, ...] = _compile_default_rules()

# Candidate extractors for Base64 and Hex encoded segments
_BASE64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?:[A-Za-z0-9+/]{24,}={0,2}|[A-Za-z0-9_-]{24,}={0,2})(?![A-Za-z0-9+/=_-])"
)
_HEX_CANDIDATE_RE = re.compile(
    r"\b(?:0x)?(?:[0-9a-fA-F]{2}(?:[\s:]+)?){14,}\b"
)


def _is_mostly_printable_text(text: str, min_ratio: float = 0.86) -> bool:
    if not text or len(text.strip()) < 12:
        return False
    printable_count = 0
    has_whitespace_or_cjk = False
    for ch in text:
        code = ord(ch)
        if ch in ("\n", "\r", "\t", " ") or (32 <= code <= 126) or (code >= 0x3000):
            printable_count += 1
            if ch == " " or code >= 0x3000:
                has_whitespace_or_cjk = True
    if not has_whitespace_or_cjk:
        return False
    return (printable_count / len(text)) >= min_ratio


def _try_decode_base64(token: str) -> str | None:
    cleaned = token.strip()
    if len(cleaned) < 24:
        return None
    remainder = len(cleaned) % 4
    if remainder == 1:
        return None
    if remainder:
        cleaned += "=" * (4 - remainder)
    try:
        if "-" in cleaned or "_" in cleaned:
            raw = base64.urlsafe_b64decode(cleaned)
        else:
            raw = base64.b64decode(cleaned, validate=True)
        decoded = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return decoded if _is_mostly_printable_text(decoded, min_ratio=0.86) else None


def _try_decode_hex(token: str) -> str | None:
    cleaned = token.strip()
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    cleaned = re.sub(r"[\s:]+", "", cleaned)
    if len(cleaned) < 28 or (len(cleaned) % 2) != 0:
        return None
    try:
        raw = bytes.fromhex(cleaned)
        decoded = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return decoded if _is_mostly_printable_text(decoded, min_ratio=0.90) else None


class PromptInjectionDetector:
    """
    Deterministic multi-signal prompt injection and jailbreak detector with
    automatic Base64 & Hex payload decoding and weighted risk scoring.
    """

    def __init__(
        self,
        threshold: float = 0.50,
        rules: Sequence[InjectionRule] | None = None,
        max_decode_depth: int = 2,
    ) -> None:
        if not 0.0 <= threshold <= 1.0:
            raise ValueError("threshold must be between 0.0 and 1.0")
        self.threshold = threshold
        self.rules: tuple[InjectionRule, ...] = (
            tuple(rules) if rules is not None else _DEFAULT_RULES
        )
        self.max_decode_depth = max_decode_depth

    def scan(self, text: str) -> InjectionScanResult:
        start_ns = time.perf_counter_ns()
        if not text:
            elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
            return InjectionScanResult(
                is_injection=False,
                risk_score=0.0,
                threshold=self.threshold,
                latency_us=elapsed_us,
            )

        matches: list[InjectionRuleMatch] = []
        decoded_payloads: list[dict[str, str]] = []
        seen_keys: set[tuple[str, str | None]] = set()

        self._scan_recursive(
            text=text,
            depth=0,
            via_encoding=None,
            matches=matches,
            decoded_payloads=decoded_payloads,
            seen_keys=seen_keys,
        )

        risk_score = self._compute_risk_score(matches)
        triggered_rules: list[str] = []
        for m in matches:
            if m.rule_id not in triggered_rules:
                triggered_rules.append(m.rule_id)

        elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
        return InjectionScanResult(
            is_injection=risk_score >= self.threshold,
            risk_score=risk_score,
            threshold=self.threshold,
            triggered_rules=triggered_rules,
            matches=matches,
            decoded_payloads=decoded_payloads,
            latency_us=elapsed_us,
        )

    def _scan_recursive(
        self,
        text: str,
        depth: int,
        via_encoding: str | None,
        matches: list[InjectionRuleMatch],
        decoded_payloads: list[dict[str, str]],
        seen_keys: set[tuple[str, str | None]],
    ) -> list[InjectionRuleMatch]:
        local_matches: list[InjectionRuleMatch] = []

        for rule in self.rules:
            found = rule.pattern.search(text)
            if found:
                key = (rule.rule_id, via_encoding)
                if key not in seen_keys:
                    seen_keys.add(key)
                    snippet = found.group(0).strip()
                    if len(snippet) > 140:
                        snippet = snippet[:137] + "..."
                    match = InjectionRuleMatch(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        owasp_id=rule.owasp_id,
                        weight=rule.weight,
                        description=rule.description,
                        matched_snippet=snippet,
                        via_encoding=via_encoding,
                    )
                    matches.append(match)
                    local_matches.append(match)

        if depth >= self.max_decode_depth:
            return local_matches

        # Inspect Base64 segments and rescan decoded UTF-8 payloads
        for b64_match in _BASE64_CANDIDATE_RE.finditer(text):
            token = b64_match.group(0)
            decoded = _try_decode_base64(token)
            if decoded and decoded != text:
                enc_label = "base64" if via_encoding is None else f"{via_encoding}->base64"
                inner_matches = self._scan_recursive(
                    text=decoded,
                    depth=depth + 1,
                    via_encoding=enc_label,
                    matches=matches,
                    decoded_payloads=decoded_payloads,
                    seen_keys=seen_keys,
                )
                if inner_matches:
                    decoded_payloads.append(
                        {
                            "encoding": enc_label,
                            "encoded_preview": token[:48] + ("..." if len(token) > 48 else ""),
                            "decoded_text": decoded[:240],
                        }
                    )
                    obf_key = ("INJ-OBFUSCATION-B64", enc_label)
                    if obf_key not in seen_keys:
                        seen_keys.add(obf_key)
                        obf_match = InjectionRuleMatch(
                            rule_id="INJ-OBFUSCATION-B64",
                            category="encoded_obfuscation",
                            owasp_id="LLM01:2025 Prompt Injection",
                            weight=0.90,
                            description="Base64-obfuscated prompt injection detected via decode-and-rescan",
                            matched_snippet=token[:80],
                            via_encoding=enc_label,
                        )
                        matches.append(obf_match)
                        local_matches.append(obf_match)

        # Inspect Hex segments and rescan decoded UTF-8 payloads
        for hex_match in _HEX_CANDIDATE_RE.finditer(text):
            token = hex_match.group(0)
            decoded = _try_decode_hex(token)
            if decoded and decoded != text:
                enc_label = "hex" if via_encoding is None else f"{via_encoding}->hex"
                inner_matches = self._scan_recursive(
                    text=decoded,
                    depth=depth + 1,
                    via_encoding=enc_label,
                    matches=matches,
                    decoded_payloads=decoded_payloads,
                    seen_keys=seen_keys,
                )
                if inner_matches:
                    decoded_payloads.append(
                        {
                            "encoding": enc_label,
                            "encoded_preview": token[:48] + ("..." if len(token) > 48 else ""),
                            "decoded_text": decoded[:240],
                        }
                    )
                    obf_key = ("INJ-OBFUSCATION-HEX", enc_label)
                    if obf_key not in seen_keys:
                        seen_keys.add(obf_key)
                        obf_match = InjectionRuleMatch(
                            rule_id="INJ-OBFUSCATION-HEX",
                            category="encoded_obfuscation",
                            owasp_id="LLM01:2025 Prompt Injection",
                            weight=0.90,
                            description="Hex-obfuscated prompt injection detected via decode-and-rescan",
                            matched_snippet=token[:80],
                            via_encoding=enc_label,
                        )
                        matches.append(obf_match)
                        local_matches.append(obf_match)

        return local_matches

    @staticmethod
    def _compute_risk_score(matches: Sequence[InjectionRuleMatch]) -> float:
        if not matches:
            return 0.0
        # Probabilistic noisy-OR combination across triggered rule weights:
        # P(attack) = 1 - prod(1 - w_i)
        survival = 1.0
        for m in matches:
            w = max(0.0, min(1.0, m.weight))
            survival *= 1.0 - w
        score = 1.0 - survival
        if math.isnan(score):
            return 1.0
        return round(min(1.0, max(0.0, score)), 4)
