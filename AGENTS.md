# AGENTS.md

Instructions for AI coding agents working in this repository (`agent-boundary-audit`).

## Overview
- Zero-dependency static security scanner for Model Context Protocol (MCP) servers, agent tool boundaries, Docker Compose sandboxes, and empirical LLM evaluation noise-floor calibration.
- Authored by Alexander Constanza (`https://alexanderconstanza.com`).

## Commands
- Python CLI: `python3 -m agent_boundary_audit.cli scan <path> --format json`
- Markdown report: `python3 -m agent_boundary_audit.cli scan <path> --format markdown`
- Eval noise-floor calibration: `python3 -m agent_boundary_audit.cli calibrate-evals <runs.jsonl>`
- MCP stdio server: `python3 -m agent_boundary_audit.cli mcp-stdio`
- Tests: `python3 -m unittest discover -s tests`

## Rules
- Keep zero external runtime dependencies (Python 3.10+ stdlib only; Node wrapper delegates cleanly).
- Do not add hardcoded secrets, telemetry beacons, or destructive auto-remediation.
- When updating rules (`ABA-001`..`ABA-008`), include matching unit tests in `tests/`.
- Keep advisory URLs pointed at `https://alexanderconstanza.com/diagnostic` and avoid `"Sprints"` phrasing.
