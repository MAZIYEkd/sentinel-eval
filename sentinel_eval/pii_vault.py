"""
Bidirectional Reversible PII & Secret Vault (OWASP LLM02).

Tokenizes sensitive secrets and PII before outbound LLM calls and restores
exact original values on inbound responses via deterministic placeholders:
  - <VAULT:SECRET_01> (AWS Access Keys, GitHub PATs, Bearer / JWT tokens)
  - <VAULT:CARD_01>   (Credit card numbers verified by Luhn checksum)
  - <VAULT:EMAIL_01>  (Email addresses)
  - <VAULT:IPV4_01>   (RFC1918 private IPv4 addresses)
  - <VAULT:PHONE_01>  (Structured domestic & international phone numbers)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
import time
from typing import Callable


def validate_luhn(number_str: str) -> bool:
    """
    Validate a payment card number string using the ISO/IEC 7812 Luhn checksum.
    Strips spaces and hyphens before verifying 13..19 digits.
    """
    digits = re.sub(r"[\s-]+", "", number_str)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1 and digits[0] == "0":
        return False

    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return (total % 10) == 0


def _validate_private_ipv4(ip_str: str) -> bool:
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return False
    if any(p != str(o) or o < 0 or o > 255 for p, o in zip(parts, octets)):
        return False
    first, second = octets[0], octets[1]
    if first == 10:
        return True
    if first == 172 and 16 <= second <= 31:
        return True
    if first == 192 and second == 168:
        return True
    return False


def _validate_phone(phone_str: str) -> bool:
    digits = re.sub(r"\D", "", phone_str)
    if not (10 <= len(digits) <= 15):
        return False
    # Avoid matching ISO-like date ranges such as 2025-01-15-2026
    if re.match(r"^(?:19|20)\d{2}[-/]\d{2}[-/]\d{2}", phone_str.strip()):
        return False
    return True


@dataclass(frozen=True)
class PIIEntity:
    category: str
    subtype: str
    placeholder: str
    start: int
    end: int
    masked_preview: str


@dataclass
class VaultRedactionResult:
    redacted_text: str
    mapping: dict[str, str] = field(default_factory=dict)
    entities: list[PIIEntity] = field(default_factory=list)
    entity_count: int = 0
    latency_us: float = 0.0

    def to_dict(self, include_raw_mapping: bool = True) -> dict:
        payload = {
            "redacted_text": self.redacted_text,
            "entity_count": self.entity_count,
            "entities": [
                {
                    "category": e.category,
                    "subtype": e.subtype,
                    "placeholder": e.placeholder,
                    "start": e.start,
                    "end": e.end,
                    "masked_preview": e.masked_preview,
                }
                for e in self.entities
            ],
            "latency_us": round(self.latency_us, 2),
        }
        if include_raw_mapping:
            payload["mapping"] = dict(self.mapping)
        return payload


@dataclass(frozen=True)
class _DetectorSpec:
    priority: int
    category: str
    subtype: str
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None


_EXISTING_VAULT_TOKEN_RE = re.compile(r"<VAULT:[A-Z0-9]+_\d{2,}>")

_DETECTOR_SPECS: tuple[_DetectorSpec, ...] = (
    # Priority 1: Cloud & Developer Secrets
    _DetectorSpec(
        priority=1,
        category="SECRET",
        subtype="aws_access_key",
        pattern=re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    ),
    _DetectorSpec(
        priority=1,
        category="SECRET",
        subtype="github_pat",
        pattern=re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{22,255})\b"
        ),
    ),
    _DetectorSpec(
        priority=1,
        category="SECRET",
        subtype="jwt_bearer",
        pattern=re.compile(
            r"(?:\bBearer\s+eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b)"
            r"|(?:\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b)"
            r"|(?:\bBearer\s+(?:sk|rk|pk|tok|sec|live|test)[-_A-Za-z0-9]{18,}\b)"
        ),
    ),
    # Priority 2: Credit Cards (Luhn checksum verified)
    _DetectorSpec(
        priority=2,
        category="CARD",
        subtype="payment_card_luhn",
        pattern=re.compile(
            r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"
        ),
        validator=validate_luhn,
    ),
    # Priority 3: Email Addresses
    _DetectorSpec(
        priority=3,
        category="EMAIL",
        subtype="email_address",
        pattern=re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b"
        ),
    ),
    # Priority 4: Private RFC1918 IPv4 Addresses
    _DetectorSpec(
        priority=4,
        category="IPV4",
        subtype="private_ipv4",
        pattern=re.compile(
            r"(?<!\d)(?<!\d\.)(?:10(?:\.\d{1,3}){3}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|192\.168(?:\.\d{1,3}){2})(?!\d|\.\d)"
        ),
        validator=_validate_private_ipv4,
    ),
    # Priority 5: Phone Numbers (International & Domestic structured formats)
    _DetectorSpec(
        priority=5,
        category="PHONE",
        subtype="phone_number",
        pattern=re.compile(
            r"(?<![\w-])(?:\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?|\d{1,4}[\s.-])\d{3,4}[\s.-]\d{4}|(?:\(\d{2,4}\)[\s.-]?|\b\d{2,3}[\s.-])\d{3,4}[\s.-]\d{4})(?![\w-])"
        ),
        validator=_validate_phone,
    ),
)


def _mask_preview(raw: str, category: str) -> str:
    if len(raw) <= 6:
        return "***"
    if category == "EMAIL" and "@" in raw:
        local, domain = raw.split("@", 1)
        prefix = local[0] if local else "*"
        return f"{prefix}***@{domain}"
    if category == "CARD":
        digits = re.sub(r"\D", "", raw)
        return f"****-****-****-{digits[-4:]}"
    return f"{raw[:4]}...{raw[-3:]}"


class PIIVault:
    """
    Stateful or one-shot reversible PII & Secret tokenizer.

    Maintains deterministic bidirectional mappings so identical values within
    a session map to the exact same `<VAULT:CATEGORY_NN>` token and can be
    restored losslessly via `rehydrate()`.
    """

    def __init__(self) -> None:
        self._token_to_raw: dict[str, str] = {}
        self._raw_key_to_token: dict[tuple[str, str], str] = {}
        self._category_counters: dict[str, int] = {}

    def reset(self) -> None:
        self._token_to_raw.clear()
        self._raw_key_to_token.clear()
        self._category_counters.clear()

    @property
    def session_mapping(self) -> dict[str, str]:
        return dict(self._token_to_raw)

    def _get_or_create_placeholder(self, category: str, raw_value: str) -> str:
        key = (category, raw_value)
        existing = self._raw_key_to_token.get(key)
        if existing is not None:
            return existing
        next_idx = self._category_counters.get(category, 0) + 1
        self._category_counters[category] = next_idx
        token = f"<VAULT:{category}_{next_idx:02d}>"
        self._raw_key_to_token[key] = token
        self._token_to_raw[token] = raw_value
        return token

    def redact(self, text: str) -> VaultRedactionResult:
        start_ns = time.perf_counter_ns()
        if not text:
            elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
            return VaultRedactionResult(redacted_text="", latency_us=elapsed_us)

        # Protect already-tokenized spans
        protected_spans: list[tuple[int, int]] = [
            (m.start(), m.end()) for m in _EXISTING_VAULT_TOKEN_RE.finditer(text)
        ]

        # Collect candidate spans across all detectors
        candidates: list[tuple[int, int, int, str, str, str]] = []
        for spec in _DETECTOR_SPECS:
            for m in spec.pattern.finditer(text):
                s, e = m.start(), m.end()
                raw = m.group(0)
                if spec.validator is not None and not spec.validator(raw):
                    continue
                candidates.append(
                    (spec.priority, s, -(e - s), spec.category, spec.subtype, raw)
                )

        if not candidates:
            elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0
            return VaultRedactionResult(
                redacted_text=text,
                mapping={},
                entities=[],
                entity_count=0,
                latency_us=elapsed_us,
            )

        # Sort by priority ascending, start ascending, length descending
        candidates.sort(key=lambda item: (item[0], item[1], item[2]))

        accepted: list[tuple[int, int, str, str, str]] = []
        occupied: list[tuple[int, int]] = list(protected_spans)

        for _prio, s, neg_len, category, subtype, raw in candidates:
            e = s - neg_len
            overlaps = any(not (e <= os or s >= oe) for os, oe in occupied)
            if not overlaps:
                occupied.append((s, e))
                accepted.append((s, e, category, subtype, raw))

        # Order accepted spans left-to-right for deterministic numbering & string assembly
        accepted.sort(key=lambda item: item[0])

        out_parts: list[str] = []
        local_mapping: dict[str, str] = {}
        entities: list[PIIEntity] = []
        cursor = 0

        for s, e, category, subtype, raw in accepted:
            out_parts.append(text[cursor:s])
            placeholder = self._get_or_create_placeholder(category, raw)
            out_parts.append(placeholder)
            local_mapping[placeholder] = raw
            entities.append(
                PIIEntity(
                    category=category,
                    subtype=subtype,
                    placeholder=placeholder,
                    start=s,
                    end=e,
                    masked_preview=_mask_preview(raw, category),
                )
            )
            cursor = e

        out_parts.append(text[cursor:])
        redacted_text = "".join(out_parts)
        elapsed_us = (time.perf_counter_ns() - start_ns) / 1000.0

        return VaultRedactionResult(
            redacted_text=redacted_text,
            mapping=local_mapping,
            entities=entities,
            entity_count=len(entities),
            latency_us=elapsed_us,
        )

    def rehydrate(
        self,
        text: str,
        mapping: dict[str, str] | None = None,
    ) -> str:
        """
        Restore `<VAULT:...>` placeholders back to their exact original strings.
        Uses provided `mapping` if given, falling back to session vault storage.
        """
        if not text or "<VAULT:" not in text:
            return text

        lookup = self._token_to_raw if mapping is None else {**self._token_to_raw, **mapping}
        if not lookup:
            return text

        def _replace(match: re.Match[str]) -> str:
            token = match.group(0)
            return lookup.get(token, token)

        return _EXISTING_VAULT_TOKEN_RE.sub(_replace, text)
