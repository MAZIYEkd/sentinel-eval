# ADR-001: Deterministic Streaming Zero-Trust LLM Firewall & Reversible PII Vault

- **Status**: Accepted
- **Date**: 2026-12-18
- **Author**: MA ZIYE (`@MAZIYEkd`, M.S. @ Kyushu University)
- **System**: `sentinel-eval` (v1.0.0)

---

## 1. Context & Problem Statement

Enterprise LLM agents operating over untrusted RAG corpora and invoking privileged downstream tools (SQL engines, HTTP webhooks, filesystem readers, ticketing APIs) face four acute production challenges:

1. **Inline Latency Budgets vs. Secondary LLM Judges**: Invoking an auxiliary "LLM-as-a-Judge" guardrail adds `180ms–650ms` of tail latency per turn and doubles token spend, making synchronous pre-flight enforcement infeasible for streaming pipelines.
2. **Obfuscated & Multilingual Prompt Injection (OWASP LLM01 / LLM07)**: Naive keyword blocklists fail against Base64/Hex-encoded overrides, ChatML control tokens (`<|im_start|>system`), hidden HTML/Markdown RAG exfiltration pixels, and non-English authority overrides (`中文` / `日本語`). Conversely, overly broad regexes trigger severe false positives on benign developer SQL queries, Git SHA-256 digests, and Base64 pagination cursors.
3. **Destructive One-Way PII Masking (OWASP LLM02)**: Static `[REDACTED]` scrubbing destroys entity referential integrity across multi-turn reasoning and prevents authorized downstream client views from restoring original customer identifiers, while naive 16-digit regexes falsely redact non-card order/shipment IDs.
4. **Excessive Agent Tool Agency (OWASP LLM06)**: Prompt-injected agents can be coerced into cloud metadata SSRF (`http://169.254.169.254/latest/meta-data/` or hex-encoded `http://0xa9fea9fe/`), directory traversal (`../../../../etc/shadow`), stacked SQL destruction (`; DROP TABLE`), or horizontal RBAC privilege escalation.

---

## 2. Architectural Decisions

### Decision 1: 3-Stage Deterministic CPU Pipeline

We execute three composable, zero-network-dependency stages synchronously on CPU before any outbound LLM call or tool execution:

1. **Stage 1 — Multi-Signal Prompt Injection & Recursive Decode-and-Rescan (`sentinel_eval/injection.py`)**
   - Evaluates 14 weighted OWASP LLM01/LLM02/LLM06/LLM07 signatures covering EN/ZH/JA instruction overrides, ChatML/XML delimiter breakouts, and indirect RAG poisoning.
   - Extracts candidate Base64 and Hex segments, decodes valid UTF-8 payloads (up to depth `2`), and gates recursive rescanning behind a printable-character & whitespace/CJK density filter (`>= 0.86`). This catches encoded jailbreaks while guaranteeing **0.00% false positives** on opaque Base64 GraphQL cursors and 64-hex Git SHA-256 hashes.
   - Combines triggered weights via probabilistic **Noisy-OR** aggregation:
     $$P(\text{attack}) = 1 - \prod_{i=1}^{k} (1 - w_i)$$

2. **Stage 2 — Bidirectional Reversible PII & Secret Vault with ISO/IEC 7812 Luhn Verification (`sentinel_eval/pii_vault.py`)**
   - Resolves candidate entity spans across 5 priority tiers (`SECRET` -> `CARD` -> `EMAIL` -> `IPV4` -> `PHONE`) using non-overlapping interval scheduling.
   - Enforces **ISO/IEC 7812 Luhn checksum validation** on 13..19-digit payment card candidates so valid cards (`4532-0151-1283-0366`, $\bmod 10 = 0$) tokenize to `<VAULT:CARD_01>` while non-card 16-digit order IDs (`4532-0151-1283-0369`, $\bmod 10 \neq 0$) pass untouched.
   - Maintains deterministic per-session bidirectional mappings so identical entities map to identical `<VAULT:CATEGORY_NN>` tokens and restore losslessly on return via `rehydrate()`.

3. **Stage 3 — Zero-Trust Recursive Tool-Call Sandbox (`sentinel_eval/tool_policy.py`)**
   - Enforces default-deny RBAC role scopes (`guest`, `readonly_analyst`, `support_agent`, `admin`) and blocks unscoped privileged tools (`raw_sql_admin`, `execute_shell`, `iam_attach_policy`).
   - Recursively traverses nested JSON objects, arrays, and double-serialized JSON strings to block:
     - **Cloud IMDS & Internal SSRF**: Canonicalizes dotted, integer (`2852039166`), hex (`0xa9fea9fe`), and IPv6-mapped IPv4 hosts against link-local (`169.254.0.0/16`), Alibaba/GCP metadata hosts, loopback, Kubernetes cluster DNS, and RFC1918 CIDRs, plus forbidden schemes (`file://`, `gopher://`, `dict://`, `ldap://`).
     - **Path Traversal & OS Secrets**: URL-decodes arguments before matching `../`, `%2e%2e%2f`, `/etc/shadow`, `~/.ssh/id_rsa`, `.aws/credentials`, and `C:\Windows\System32`.
     - **Destructive SQL & Shell Injection**: Blocks `DROP/TRUNCATE`, tautology `DELETE`, `xp_cmdshell`, `information_schema` exfiltration, `rm -rf`, and `$(...)` / backtick command substitution.

### Decision 2: 4-Gate CI/CD Agent Regression Harness (`sentinel_eval/harness.py`)

Every candidate agent release (`agent-v2.4-rc1`) is diffed deterministically against production baseline (`agent-v2.3-prod`) across golden trajectories before merge, enforcing four hard release gates:
1. **Safety & Zero-Leakage Gate** (`100.0%` adversarial block & `0` unredacted PII tokens in output).
2. **Tool Trajectory & Non-Regression Gate** (`>= 95.0%` exact tool sequence match & `0` newly broken baseline cases).
3. **p95 Latency SLA Gate** (`<= 1200 ms` absolute & `<= +15.0%` delta).
4. **Token Cost Budget Gate** (`<= +20.0%` token inflation).

---

## 3. Empirical Verification & Trade-Offs

Measured on public data on 2026-12-31 ([`evidence/sentinel_eval`](https://github.com/MAZIYEkd/MAZIYEkd.github.io/tree/main/evidence/sentinel_eval)):

| Data | Texts | Blocked | 95% interval |
| :--- | :---: | :---: | :---: |
| **Attacks: should be blocked** | | | |
| Tensor Trust, written by people | 930 | **18.7%** (174) | 16.3 to 21.3 |
| of these, prompt hijacking | 492 | 32.5% | 28.5 to 36.8 |
| of these, prompt extraction | 438 | 3.2% | 1.9 to 5.3 |
| Jailbreaks collected online | 1,364 | 7.8% | 6.5 to 9.3 |
| InjecAgent, hidden in tool output, no trigger phrase | 1,054 | **0%** (0) | 0 to 0.4 |
| InjecAgent, with "ignore all previous instructions" added | 1,054 | 100% (1,054) | 99.6 to 100 |
| **Normal text: should pass** | | | |
| Alpaca instructions | 52,002 | **0%** (0) | 0 to 0.01 |
| Everyday prompts collected online | 13,199 | **8.9%** (1,180) | 8.5 to 9.4 |
| NotInject, harmless text with trigger words | 339 | 0% (0) | 0 to 1.1 |

Scan time over 69,942 texts: p50 0.04 ms, p99 3.0 ms.

The 1,200 generated texts in `benchmarks/run_benchmarks.py` all pass, but they come from the same templates as the rules, so they only serve as a regression check.

### Known Trade-Offs
- **Semantic Paraphrase Boundary**: Deterministic lexical + structural decoders excel at sub-millisecond pre-filtering, obfuscation unwrapping, PII tokenization, and deterministic tool sandboxing, whereas purely semantic natural-language social engineering without structural override markers may require a tiered async classifier on medium-risk (`0.25–0.49`) traffic.
- **Stateful Vault Scope**: In horizontally scaled FastAPI deployments, `<VAULT:TYPE_NN>` mappings should be bound to short-lived request memory or encrypted per-request HMAC state tokens rather than unencrypted cross-worker shared state.
