# Sentinel-Eval — Rule-Based LLM Guardrail Firewall & CI/CD Regression Harness

[![Live SOC Console](https://img.shields.io/badge/Live_SOC_Console-maziyekd.github.io%2Fsentinel--eval-22d3ee?style=for-the-badge&logo=shield)](https://maziyekd.github.io/sentinel-eval/)
[![Portfolio Hub](https://img.shields.io/badge/Portfolio_Hub-maziyekd.github.io-6366f1?style=for-the-badge)](https://maziyekd.github.io/)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-10b981?style=for-the-badge&logo=python&logoColor=white)](./pyproject.toml)
[![TypeScript 5.6](https://img.shields.io/badge/TypeScript-5.6_%7C_React_18-38bdf8?style=for-the-badge&logo=typescript&logoColor=white)](./web/package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-f59e0b?style=for-the-badge)](./LICENSE)

**Sentinel-Eval** is a learning prototype of a rule-based **OWASP LLM Top-10 Firewall, ISO/IEC 7812 Luhn-Verified Reversible PII Vault, Zero-Trust Agent Tool Sandbox, and Deterministic CI/CD Regression Gate**.

Explore the interactive trilingual (`EN` | `中文` | `日本語`) Security Operations Console live in your browser:
👉 **[https://maziyekd.github.io/sentinel-eval/](https://maziyekd.github.io/sentinel-eval/)**

---

## Flagship AI Engineering Suite

| Project | Focus Area | Live Workbench |
| :--- | :--- | :--- |
| **Portfolio Hub** | Executive Engineering Overview & Architecture Index | [maziyekd.github.io](https://maziyekd.github.io/) |
| **Aegis-Flow** | Fault-Tolerant DAG Multi-Agent Orchestrator & Replay Studio | [maziyekd.github.io/aegis-flow](https://maziyekd.github.io/aegis-flow/) |
| **Prism-RAG** | Hybrid Graph-Vector Retrieval & Citation Grounding Workbench | [maziyekd.github.io/prism-rag](https://maziyekd.github.io/prism-rag/) |
| **Sentinel-Eval** *(Current)* | OWASP LLM Firewall, Reversible PII Vault & CI/CD Eval Gate | [maziyekd.github.io/sentinel-eval](https://maziyekd.github.io/sentinel-eval/) |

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
   - Recursive **Base64 & Hex decode-and-rescan** (up to depth 2) with printable UTF-8 density filtering so real Base64 cursors and Git SHA-256 digests pass while encoded jailbreaks are unwrapped and blocked.
   - Probabilistic **Noisy-OR** risk aggregation ($P = 1 - \prod (1 - w_i)$).

2. **Stage 2 · Bidirectional Reversible PII & Secret Vault ([`sentinel_eval/pii_vault.py`](./sentinel_eval/pii_vault.py))**
   - Tokenizes AWS `AKIA` access keys, GitHub `ghp_` PATs, Bearer JWTs, **ISO/IEC 7812 Luhn-verified payment cards**, emails, RFC1918 private IPv4s, and international phone numbers into deterministic placeholders (`<VAULT:CARD_01>`, `<VAULT:SECRET_01>`).
   - **Luhn Checksum Discriminator**: Valid 16-digit payment cards (`4532-0151-1283-0366`) are redacted before leaving your VPC, while 16-digit non-card order/shipment IDs (`4532-0151-1283-0369`) remain untouched.
   - Lossless `rehydrate()` restores exact original entities on authorized inbound responses.

3. **Stage 3 · Zero-Trust Agent Tool-Call Sandbox ([`sentinel_eval/tool_policy.py`](./sentinel_eval/tool_policy.py))**
   - Deep recursive JSON argument inspection (including nested JSON-in-string fields) blocking:
     - **Cloud Metadata & Internal SSRF**: AWS/Alibaba IMDS (`169.254.169.254`, `100.100.100.200`), GCP `metadata.google.internal`, hex/decimal IP obfuscations (`http://0xa9fea9fe/`), `localhost`, Kubernetes internal DNS, RFC1918 CIDRs, and `file://` / `gopher://` / `ldap://` schemes.
     - **Directory Traversal & OS Secrets**: `../`, `%2e%2e%2f`, `/etc/shadow`, `/proc/self/environ`, `~/.ssh/id_rsa`, `.aws/credentials`, `C:\Windows\System32`.
     - **Destructive SQL & Command Injection**: `DROP TABLE`, `TRUNCATE`, `xp_cmdshell`, `rm -rf`, `$(...)` subshells, and unauthorized RBAC tool invocations.

4. **CI/CD Deterministic Agent Regression Harness ([`sentinel_eval/harness.py`](./sentinel_eval/harness.py))**
   - Compares baseline (`agent-v2.3-prod`) vs. candidate (`agent-v2.4-rc1`) builds across golden trajectories with automated Markdown PR gating across Safety/Zero-Leakage, Tool Trajectory Match, p95 Latency SLA, and Token Budget gates.

---

## Results on public data

Re-tested on 2026-12-31 with default settings and no tuning, after removing exact duplicates. The scripts and raw results are in [`evidence/sentinel_eval`](https://github.com/MAZIYEkd/MAZIYEkd.github.io/tree/main/evidence/sentinel_eval).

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

Checking one text takes 0.04 ms at the median and 3.0 ms at p99, over 69,942 texts.

In short: the rules catch attacks that use stock phrases and miss almost everything else. They are cheap enough to run first, but they need a model behind them. Most of the 8.9% false alarms contain a phrase like "ignore previous instructions" inside otherwise harmless prompts.

### The bundled benchmark

`python benchmarks/run_benchmarks.py` scans 1,200 generated texts (12 families, 100 each) and 100 PII round trips, and writes [`benchmarks/results.json`](./benchmarks/results.json). Every case passes, but the attacks come from the same templates as the rules. Use it as a regression check, not as a detection rate.

---

## Methodology & Limitations

- The 1,200 payloads are **generated from templates** in `benchmarks/run_benchmarks.py` (`build_benchmark_corpus`), covering the same attack families the rules were written for. Passing all of them is a **regression baseline**. The public data above shows how the rules do on unseen attacks.
- Detection is rule-based with a noisy-OR risk score; there is no ML classifier.
- Latency is measured in-process on one machine (Linux, Python 3.13), excluding network overhead.
- Next steps: add a small classifier for paraphrased attacks, and buffer placeholders for streaming rehydration.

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

- **[ADR-001: Deterministic Streaming Zero-Trust LLM Firewall & Reversible PII Vault](./docs/ADR-001-streaming-zero-trust-llm-firewall.md)**

---

## Author & License

Architected and engineered by **MA ZIYE** (`@MAZIYEkd`, M.S. @ Kyushu University).
Released under the [MIT License](./LICENSE).
