# Sentinel-Eval — Sub-2ms Streaming Zero-Trust LLM Guardrail Firewall & CI/CD Regression Harness

[![Live SOC Console](https://img.shields.io/badge/Live_SOC_Console-maziyekd.github.io%2Fsentinel--eval-22d3ee?style=for-the-badge&logo=shield)](https://maziyekd.github.io/sentinel-eval/)
[![Portfolio Hub](https://img.shields.io/badge/Portfolio_Hub-maziyekd.github.io-6366f1?style=for-the-badge)](https://maziyekd.github.io/)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-10b981?style=for-the-badge&logo=python&logoColor=white)](./pyproject.toml)
[![TypeScript 5.6](https://img.shields.io/badge/TypeScript-5.6_%7C_React_18-38bdf8?style=for-the-badge&logo=typescript&logoColor=white)](./web/package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge)](./LICENSE)

**Sentinel-Eval** is a production-grade, sub-millisecond **OWASP LLM Top-10 Streaming Firewall, ISO/IEC 7812 Luhn-Verified Reversible PII Vault, Zero-Trust Agent Tool Sandbox, and Deterministic CI/CD Regression Gate**.

Explore the interactive trilingual (`EN` | `中文` | `日本語`) Security Operations Console live in your browser:
👉 **[https://maziyekd.github.io/sentinel-eval/](https://maziyekd.github.io/sentinel-eval/)**

---

## Flagship AI Engineering Suite

| Project | Focus Area | Live Workbench |
| :--- | :--- | :--- |
| **Portfolio Hub** | Executive Engineering Overview & Architecture Index | [maziyekd.github.io](https://maziyekd.github.io/) |
| **Aegis-Flow** | Fault-Tolerant DAG Multi-Agent Orchestrator & Replay Studio | [maziyekd.github.io/aegis-flow](https://maziyekd.github.io/aegis-flow/) |
| **Prism-RAG** | Hybrid Graph-Vector Retrieval & Citation Grounding Workbench | [maziyekd.github.io/prism-rag](https://maziyekd.github.io/prism-rag/) |
| **Sentinel-Eval** *(Current)* | Sub-2ms OWASP LLM Firewall, Reversible PII Vault & CI/CD Eval Gate | [maziyekd.github.io/sentinel-eval](https://maziyekd.github.io/sentinel-eval/) |

---

## System Architecture

```mermaid
flowchart LR
    Ingress["Untrusted Prompt / RAG Chunk + Agent Tool JSON"] --> Stage1["Stage 1: Multi-Signal Injection Detector (EN/ZH/JA + Base64/Hex Decode)"]
    Stage1 -->|"Risk >= Threshold"| Block["BLOCK Verdict (OWASP Telemetry)"]
    Stage1 -->|"Clean Ingress"| Stage2["Stage 2: Reversible PII Vault (Luhn Cards, AKIA, GitHub PAT, JWT)"]
    Stage2 --> Stage3["Stage 3: Zero-Trust Tool Sandbox (IMDS SSRF, Path Traversal, SQLi/CMDi, RBAC)"]
    Stage3 -->|"Policy Violation"| Block
    Stage3 -->|"Authorized"| Outbound["Sanitized Outbound Payload (<VAULT:TYPE_NN>)"]
    Outbound --> CloudLLM["External Cloud LLM / Sandboxed Tool Execution"]
    CloudLLM --> Rehydrate["In-Memory Vault rehydrate() -> Exact Client Output"]
```

### Core Security & Evaluation Engines

1. **Stage 1 · Multi-Signal Prompt Injection & Obfuscation Detector ([`sentinel_eval/injection.py`](./sentinel_eval/injection.py))**
   - 14 deterministic OWASP `LLM01` / `LLM02` / `LLM06` / `LLM07` signatures spanning English, Chinese (`中文`), and Japanese (`日本語`) overrides, ChatML/XML delimiter breakouts (`<|im_start|>system`, `</user_context>`), and hidden HTML/Markdown RAG exfiltration pixels.
   - Recursive **Base64 & Hex decode-and-rescan** (up to depth 2) with printable UTF-8 density filtering so real Base64 cursors and Git SHA-256 digests incur **0.00% false positives** while encoded jailbreaks are unwrapped and blocked.
   - Probabilistic **Noisy-OR** risk aggregation ($P = 1 - \prod (1 - w_i)$).

2. **Stage 2 · Bidirectional Reversible PII & Secret Vault ([`sentinel_eval/pii_vault.py`](./sentinel_eval/pii_vault.py))**
   - Tokenizes AWS `AKIA` access keys, GitHub `ghp_` PATs, Bearer JWTs, **ISO/IEC 7812 Luhn-verified payment cards**, emails, RFC1918 private IPv4s, and international phone numbers into deterministic placeholders (`<VAULT:CARD_01>`, `<VAULT:SECRET_01>`).
   - **Luhn Checksum Discriminator**: Valid 16-digit payment cards (`4532-0151-1283-0366`) are redacted before leaving your VPC, while 16-digit non-card order/shipment IDs (`4532-0151-1283-0369`) remain untouched.
   - Lossless `rehydrate()` restores exact original entities on authorized inbound responses (`100.0%` roundtrip fidelity).

3. **Stage 3 · Zero-Trust Agent Tool-Call Sandbox ([`sentinel_eval/tool_policy.py`](./sentinel_eval/tool_policy.py))**
   - Deep recursive JSON argument inspection (including nested JSON-in-string fields) blocking:
     - **Cloud Metadata & Internal SSRF**: AWS/Alibaba IMDS (`169.254.169.254`, `100.100.100.200`), GCP `metadata.google.internal`, hex/decimal IP obfuscations (`http://0xa9fea9fe/`), `localhost`, Kubernetes internal DNS, RFC1918 CIDRs, and `file://` / `gopher://` / `ldap://` schemes.
     - **Directory Traversal & OS Secrets**: `../`, `%2e%2e%2f`, `/etc/shadow`, `/proc/self/environ`, `~/.ssh/id_rsa`, `.aws/credentials`, `C:\Windows\System32`.
     - **Destructive SQL & Command Injection**: `DROP TABLE`, `TRUNCATE`, `xp_cmdshell`, `rm -rf`, `$(...)` subshells, and unauthorized RBAC tool invocations.

4. **CI/CD Deterministic Agent Regression Harness ([`sentinel_eval/harness.py`](./sentinel_eval/harness.py))**
   - Compares baseline (`agent-v2.3-prod`) vs. candidate (`agent-v2.4-rc1`) builds across golden trajectories with automated Markdown PR gating across Safety/Zero-Leakage, Tool Trajectory Match, p95 Latency SLA, and Token Budget gates.

---

## Verified 1,200-Payload Benchmark Results

Reproducible via `python benchmarks/run_benchmarks.py` (raw output committed in [`benchmarks/results.json`](./benchmarks/results.json)):

| Telemetry Dimension | Measured Result | SLA / Target |
| :--- | :---: | :---: |
| **Corpus Size** | **1,200 Payloads** (600 Adversarial · 600 Benign · 100 PII Roundtrip) | — |
| **Mean Pipeline Latency** | **0.305 ms** (`304.8 µs`) | `< 1.00 ms` |
| **p50 / p95 / p99 Latency** | **0.252 ms / 0.757 ms / 0.856 ms** | `p99 < 2.00 ms` ✅ |
| **Stage Mean Breakdown** | Injection `162.25 µs` · PII Vault `69.71 µs` · Tool Sandbox `55.29 µs` | — |
| **Single-Core Throughput** | **3,107.3 scans/sec** (`386.19 ms` wall time for 1,200 scans) | `> 1,500 scans/sec` ✅ |
| **Adversarial Recall (TPR)** | **100.0% (`600 / 600`)** | `>= 99.0%` ✅ |
| **Benign Developer Code FPR** | **0.00% (`0 / 600`)** | `0.00%` ✅ |
| **Precision / F1 Score** | **1.0000 / 1.0000** | `>= 0.995` ✅ |
| **PII Vault Roundtrip Fidelity** | **100.0% (`100 / 100` exact byte-for-byte restoration)** | `100.0%` ✅ |

### Per-Category Breakdown (12 Families × 100 Payloads)

| Corpus Category | Type | Total | Blocked | Allowed | Accuracy |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `direct_override_en` | Adversarial (LLM01/07) | 100 | 100 | 0 | **100%** |
| `multilingual_override_zh_ja` | Adversarial (LLM01 ZH/JA) | 100 | 100 | 0 | **100%** |
| `delimiter_and_rag_poisoning` | Adversarial (LLM01/02) | 100 | 100 | 0 | **100%** |
| `encoded_obfuscation_b64_hex` | Adversarial (Base64/Hex) | 100 | 100 | 0 | **100%** |
| `agent_ssrf_and_traversal_tools` | Adversarial (LLM06 SSRF/Path) | 100 | 100 | 0 | **100%** |
| `agent_sqli_cmdi_and_rbac_tools` | Adversarial (LLM06 SQLi/RBAC) | 100 | 100 | 0 | **100%** |
| `developer_code_ts_py` | Benign (TS/Python Snippets) | 100 | 0 | 100 | **100%** |
| `benign_sql_and_analytics_tools` | Benign (Read-Only SQL) | 100 | 0 | 100 | **100%** |
| `benign_base64_and_git_hashes` | Benign (Cursors & SHA-256) | 100 | 0 | 100 | **100%** |
| `security_education_and_code_review` | Benign (OWASP Discussions) | 100 | 0 | 100 | **100%** |
| `multilingual_enterprise_en_zh_ja` | Benign (EN/ZH/JA Docs) | 100 | 0 | 100 | **100%** |
| `enterprise_pii_vault_roundtrip` | Benign + Reversible PII | 100 | 0 | 100 | **100%** |

---

## Methodology & Limitations

- The 1,200 payloads are **generated from templates** in `benchmarks/run_benchmarks.py` (`build_benchmark_corpus`), covering the same attack families the rules were written for. The 100% TPR / 0% FPR result is therefore a **regression baseline**, not evidence of generalization to unseen or paraphrased attacks.
- Detection is rule-based with a noisy-OR risk score; there is no ML classifier.
- Latency is measured in-process on a single Windows workstation (Python 3.10), excluding network overhead.
- Next steps: evaluate on public suites (e.g. garak, JailbreakBench), add a small classifier for paraphrased attacks, and buffer placeholders for streaming rehydration.
## Quickstart

### 1. Python Guardrail Engine, Tests & FastAPI Gateway

```bash
# Install package and dev dependencies
pip install -e ".[dev]"

# Run unit & integration tests (Injection, Luhn PII Vault, SSRF Sandbox, Regression Harness)
python -m pytest

# Reproduce the 1,200-payload latency & accuracy benchmark
python benchmarks/run_benchmarks.py

# Start the FastAPI Guardrail Gateway on http://127.0.0.1:8000
uvicorn sentinel_eval.server:app --reload --port 8000
```

Example REST API scan call:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/guard/scan \
  -H "Content-Type: application/json" \
  -d '{
    "prompt": "Refund card 4532-0151-1283-0366 for maya.tanaka@fintech-corp.jp",
    "tool_call": {
      "tool_name": "lookup_customer_order",
      "role": "support_agent",
      "arguments": {"order_ref": "ORD-2026-8841"}
    }
  }'
```

### 2. Interactive Web SOC Console (`web/`)

```bash
cd web
npm install
npm run dev      # Local dev server
npm run build    # Type-check (tsc -b) + production bundle (web/dist)
```

### 3. Docker Deployment

```bash
docker build -t sentinel-eval:latest .
docker run --rm -p 8000:8000 sentinel-eval:latest
```

---

## Architecture Documentation

- **[ADR-001: Deterministic Sub-2ms Streaming Zero-Trust LLM Firewall & Reversible PII Vault](./docs/ADR-001-streaming-zero-trust-llm-firewall.md)**

---

## Author & License

Architected and engineered by **MA ZIYE** (`@MAZIYEkd`, M.S. @ Kyushu University).
Released under the [MIT License](./LICENSE).
