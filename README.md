# `agent-boundary-audit` — Zero-Dependency MCP & Agent Security Scanner + Eval Noise-Floor Calibrator

**Zero-dependency static security auditing for Model Context Protocol (MCP) configs, tool schemas, agent sandboxes, and empirical LLM evaluation test-retest variance.**

Authored by **Alexander Constanza** (*Forward-Deployed Engineer & Anthropic Vetted Security Researcher — Cyber Verification Program*).

---

## Why This Exists

Enterprise agent deployments fail security review or regress silently in production for two repeatable reasons:
1. **Uncontained Tool & Sandbox Boundaries:** MCP manifests exposing ambient host environment secrets, writable root bind mounts, containers missing `no-new-privileges` / `cap_drop: ALL`, tool descriptions susceptible to indirect prompt poisoning, or LLM call paths lacking deterministic fail-open/fail-closed timeout fallbacks.
2. **Uncalibrated Evaluation Noise Floors:** Teams promote prompt or model changes on a `+4 pt` judge gain without measuring their rubric's test-retest variance (which frequently sits at `11–16 pts` across controlled re-evaluations).

`agent-boundary-audit` runs cleanly in air-gapped CI pipelines with **zero third-party runtime dependencies** (pure Python standard library) and also runs natively as an **MCP stdio server**.

---

## Quickstart

```bash
# Scan an agent repository, MCP config, or Docker Compose stack
python3 -m agent_boundary_audit.cli scan ./my-agent-repo --format markdown

# Calibrate empirical test-retest noise floor & Minimum Detectable Effect (MDE) from eval runs
python3 -m agent_boundary_audit.cli calibrate-evals ./eval_retests.jsonl

# Run as a Model Context Protocol (MCP) stdio server
python3 -m agent_boundary_audit.cli mcp-stdio
```

## Security Ruleset (`ABA-001` to `ABA-008`)

| Rule ID | Severity | Vector Audited |
|---|---|---|
| `ABA-001` | **CRITICAL** | Hardcoded API key, bearer secret, or private token in agent/MCP config |
| `ABA-002` | **HIGH** | Tool-description prompt-poisoning directive (`ignore previous`, hidden system override) |
| `ABA-003` | **HIGH** | Host root or sensitive credential directory (`~/.ssh`, `~/.aws`, `.env`) writable mount |
| `ABA-004` | **HIGH** | Container service missing `no-new-privileges:true` or `cap_drop: [ALL]` |
| `ABA-005` | **HIGH** | Unbounded shell/code execution (`shell=True`, `eval(`, `exec(`) in tool handler |
| `ABA-006` | **MEDIUM** | Ambient `os.environ` pass-through into child MCP server without allowlist |
| `ABA-007` | **MEDIUM** | Outbound LLM/HTTP call without explicit `timeout=` / fail-open deterministic fallback |
| `ABA-008` | **MEDIUM** | Unvalidated user-controlled URL fetch (SSRF / unrestricted internal network egress) |

---

## 2026 Empirical Public MCP Ecosystem Audit (`N = 111` Repos)

Read-only static analysis of **525 high-signal source and container files** across **111 distinct public GitHub MCP server repositories** (median `1,259` stars, max `93,115` stars; strictly anonymized — zero individual unpatched repos named):

- **`61/111` (`55.0%`)** triggered ≥1 boundary finding (`ABA-001`–`ABA-008`).
- **`50/111` (`45.0%`)** triggered ≥1 **HIGH/CRITICAL** finding — led by **`ABA-004` (`41.4%`)** containers missing non-root `USER` / `no-new-privileges`, **`ABA-007` (`5.4%`)** missing HTTP timeouts, **`ABA-008` (`5.4%`)** unvalidated URL fetch/SSRF sinks, **`ABA-006` (`4.5%`)** ambient env pass-through, **`ABA-005` (`2.7%`)** `shell=True`/`child_process.exec`, and **`ABA-002` (`0.9%`)** prompt-override directive.

Full anonymized JSON dataset and report: [`benchmarks/REPORT.md`](benchmarks/REPORT.md) · [`benchmarks/mcp_ecosystem_audit_2026.json`](benchmarks/mcp_ecosystem_audit_2026.json).

---

## Production Architecture & Hardening Advisory

Need an embedded **2-Week AI Security, Guardrail & Evaluation Architecture Sprint** or **Forward-Deployed Engineering Mandate**?
- **Interactive Portfolio, 128 Verified Case Studies & 30-Second Readiness Diagnostic:** https://alexanderconstanza.com
- **Companion Field Kit (MIT, 5 stdlib Python packages / 84 tests / 7 templates):** https://github.com/alexander-constanza/fde-field-kit
- **Book (*The Forward-Looking Guide for FDEs*, First Edition):** https://alexanderconstanza.com/book
