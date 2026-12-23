# Empirical Static Security Audit of 111 Public Model Context Protocol (MCP) Servers (2026)

*Generated 2026-12-23T11:21:51Z via `agent-boundary-audit v1.0.0` (read-only static analysis; strictly anonymized — zero individual unpatched repos named).*  
**Sample:** `111` distinct public GitHub MCP server repositories (`525` high-signal source/config files scanned) · Median stars: `1259` · Max stars: `93115`.

- **Repositories with ≥1 boundary finding (`ABA-001`–`ABA-008`):** **`61/111` (`55.0%`)**
- **Repositories with ≥1 HIGH/CRITICAL finding:** **`50/111` (`45.0%`)**

## Per-Rule Prevalence

| Rule ID | Severity | Boundary Gap | Repos Affected | % of Sample |
|---|---|---|---:|---:|
| `ABA-001` | **CRITICAL** | Hardcoded API key or bearer credential | 0 | 0.0% |
| `ABA-002` | **HIGH** | Prompt-poisoning / hidden tool-description override | 1 | 0.9% |
| `ABA-003` | **HIGH** | Sensitive host path / docker.sock mount without :ro | 0 | 0.0% |
| `ABA-004` | **HIGH** | Container missing non-root USER or no-new-privileges | 46 | 41.4% |
| `ABA-005` | **HIGH** | Dynamic shell=True / child_process.exec surface | 3 | 2.7% |
| `ABA-006` | **MEDIUM** | Ambient full environment pass-through | 5 | 4.5% |
| `ABA-007` | **MEDIUM** | Outbound HTTP/API call missing explicit timeout | 6 | 5.4% |
| `ABA-008` | **MEDIUM** | Unvalidated URL fetch sink (SSRF surface) | 6 | 5.4% |

## Methodology & Disclosure Ethics
- Passive read-only inspection of up to 5 primary server/config files per repository (`Dockerfile`, `docker-compose.yml`, `smithery.yaml`, `package.json`/`pyproject.toml`, primary server entrypoints; excluding tests/examples/docs).
- Zero untrusted code executed; zero active probing of live services.
- High-severity candidates are routed exclusively through private coordinated disclosure (GitHub Security Advisories).
