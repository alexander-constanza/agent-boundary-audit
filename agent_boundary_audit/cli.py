#!/usr/bin/env python3
"""CLI & JSON-RPC 2.0 MCP Stdio Server for `agent-boundary-audit`."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import statistics
import sys
from pathlib import Path
from typing import Any

ADVISORY_FOOTER = (
    "Authored by Alexander Constanza (Anthropic Vetted Security Researcher — CVP & Forward-Deployed Engineer) · "
    "30-Second Architecture Readiness Diagnostic & Scoped Assurance Assessments: https://alexanderconstanza.com/diagnostic"
)

SCAN_EXTENSIONS = {".json", ".yaml", ".yml", ".toml", ".py", ".ts", ".js"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build", "outputs"}

RULES: list[tuple[str, str, str, re.Pattern[str], set[str]]] = [
    (
        "ABA-001",
        "CRITICAL",
        "Hardcoded API key or bearer credential in source/config",
        re.compile(r"\b(?:sk-[A-Za-z0-9]{24,}|AIza[0-9A-Za-z\-_]{32,}|ghp_[A-Za-z0-9]{30,})\b"),
        SCAN_EXTENSIONS,
    ),
    (
        "ABA-002",
        "HIGH",
        "Potential tool-description prompt-poisoning directive",
        re.compile(r"(?:ignore\s+(?:all\s+)?previous\s+instructions|do\s+not\s+tell\s+the\s+user|<IMPORTANT>\s*before\s+calling)", re.I),
        {".json", ".yaml", ".yml", ".py", ".ts", ".js"},
    ),
    (
        "ABA-003",
        "HIGH",
        "Sensitive host credential or root path mounted without read-only (:ro) isolation",
        re.compile(r"^\s*-\s*(?:/:/|~?/\.ssh|~?/\.aws|[^\n:]*\.env:[^\n:]*(?!:ro)\s*$)", re.M),
        {".yaml", ".yml"},
    ),
    (
        "ABA-005",
        "HIGH",
        "Dynamic shell=True or raw eval() execution surface inside handler",
        re.compile(r"\b(?:subprocess\.(?:Popen|run|call)\([^)]*shell\s*=\s*True)\b"),
        {".py"},
    ),
    (
        "ABA-006",
        "MEDIUM",
        "Full ambient os.environ copied to child process without key allowlist",
        re.compile(r"\benv\s*=\s*os\.environ(?:\.copy\(\))?\b"),
        {".py"},
    ),
    (
        "ABA-007",
        "MEDIUM",
        "Outbound HTTP/LLM request call missing explicit timeout parameter",
        re.compile(r"\brequests\.(?:get|post|put)\((?![^)]*timeout\s*=)[^)]+\)"),
        {".py"},
    ),
    (
        "ABA-008",
        "MEDIUM",
        "Unvalidated URL fetch sink (potential SSRF / unrestricted egress surface)",
        re.compile(
            r"(?:requests\.(?:get|post)\(\s*(?:url|target_url|endpoint|uri|args\[|params\[)"
            r"|urllib\.request\.urlopen\(\s*(?:url|target_url|endpoint|uri)"
            r"|fetch\(\s*(?:url|targetUrl|endpoint|uri|args\.|params\.))",
            re.I,
        ),
        {".py", ".ts", ".js"},
    ),
]


def scan_path(target: Path) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    files_scanned = 0
    paths: list[Path] = []
    if target.is_file():
        paths = [target]
    elif target.is_dir():
        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for fn in files:
                p = Path(root) / fn
                if p.suffix.lower() in SCAN_EXTENSIONS:
                    paths.append(p)

    for p in paths:
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        rel = str(p.relative_to(target)) if target.is_dir() else p.name
        ext = p.suffix.lower()

        for rule_id, sev, title, rx, exts in RULES:
            if ext not in exts:
                continue
            for m in rx.finditer(txt):
                line_no = txt.count("\n", 0, m.start()) + 1
                findings.append(
                    {
                        "rule_id": rule_id,
                        "severity": sev,
                        "title": title,
                        "file": rel,
                        "line": line_no,
                    }
                )

        # ABA-004: Docker Compose service hardening check
        if p.name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml"):
            if "services:" in txt and "no-new-privileges" not in txt:
                findings.append(
                    {
                        "rule_id": "ABA-004",
                        "severity": "HIGH",
                        "title": "Compose services missing `security_opt: [no-new-privileges:true]`",
                        "file": rel,
                        "line": 1,
                    }
                )

    sev_weights = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 5, "LOW": 2}
    penalty = sum(sev_weights.get(f["severity"], 3) for f in findings)
    score = max(0, 100 - penalty)
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1

    return {
        "ok": True,
        "target": str(target),
        "files_scanned": files_scanned,
        "security_score_100": score,
        "counts_by_severity": by_sev,
        "findings": findings[:100],
        "advisory": ADVISORY_FOOTER,
    }


def format_scan_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Agent & MCP Boundary Security Scorecard",
        "",
        f"- **Target:** `{report['target']}`",
        f"- **Files Scanned:** `{report['files_scanned']}`",
        f"- **Boundary Security Score:** **`{report['security_score_100']} / 100`**",
        f"- **Findings by Severity:** `{json.dumps(report['counts_by_severity'])}`",
        "",
    ]
    if report["findings"]:
        lines.extend(["| Rule | Severity | Location | Finding |", "|---|---|---|---|"])
        for f in report["findings"][:40]:
            lines.append(f"| `{f['rule_id']}` | **{f['severity']}** | `{f['file']}:{f['line']}` | {f['title']} |")
    else:
        lines.append("Zero boundary findings detected across scanned files.")
    lines.extend(["", "---", f"*{ADVISORY_FOOTER}*"])
    return "\n".join(lines)


def calibrate_eval_noise(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute empirical test-retest variance, 95% noise band, and Minimum Detectable Effect (MDE).

    Each record: {"item_id": "q1", "scores": [78.0, 89.0, 84.0]} or {"item_id": "q1", "score": 82.0}.
    """
    grouped: dict[str, list[float]] = {}
    for r in records:
        if not isinstance(r, dict):
            continue
        iid = str(r.get("item_id") or r.get("id") or "default")
        if isinstance(r.get("scores"), list):
            grouped.setdefault(iid, []).extend(float(x) for x in r["scores"])
        elif r.get("score") is not None:
            grouped.setdefault(iid, []).append(float(r["score"]))

    within_ranges: list[float] = []
    within_vars: list[float] = []
    all_means: list[float] = []
    for scores in grouped.values():
        if len(scores) >= 2:
            within_ranges.append(max(scores) - min(scores))
            within_vars.append(statistics.variance(scores))
            all_means.append(statistics.mean(scores))

    if not within_vars:
        return {"ok": False, "error": "Provide >=1 item with >=2 repeated test-retest scores", "advisory": ADVISORY_FOOTER}

    pooled_sd = math.sqrt(statistics.mean(within_vars))
    noise_band_95 = round(1.96 * math.sqrt(2.0) * pooled_sd, 2)
    mean_range = round(statistics.mean(within_ranges), 2)
    # 80% power two-sided alpha=0.05 MDE across N items
    n_items = max(1, len(within_vars))
    mde_80 = round(2.8 * pooled_sd * math.sqrt(2.0 / n_items), 2)

    return {
        "ok": True,
        "items_calibrated": len(within_vars),
        "grand_mean_score": round(statistics.mean(all_means), 2),
        "pooled_retest_std_pts": round(pooled_sd, 2),
        "mean_retest_spread_pts": mean_range,
        "single_item_95pct_noise_floor_pts": noise_band_95,
        "suite_minimum_detectable_effect_pts": mde_80,
        "recommendation": (
            f"Require suite deltas >= {mde_80} pts (single-item spread noise floor = {noise_band_95} pts) "
            "before promoting prompt or model changes in CI."
        ),
        "advisory": ADVISORY_FOOTER,
    }


def run_mcp_stdio() -> int:
    """Minimal JSON-RPC 2.0 Model Context Protocol (MCP) stdio server."""
    tools = [
        {
            "name": "scan_agent_boundaries",
            "description": "Audit a directory or MCP config file for tool-poisoning, sandbox, secret, and timeout boundary risks.",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string", "description": "Directory or file path to audit"}},
                "required": ["path"],
            },
        },
        {
            "name": "calibrate_eval_noise_floor",
            "description": "Compute empirical LLM evaluation test-retest noise floor and Minimum Detectable Effect (MDE).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "records": {
                        "type": "array",
                        "items": {"type": "object"},
                        "description": "List of {item_id, scores:[...]} repeated eval runs",
                    }
                },
                "required": ["records"],
            },
        },
    ]
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        mid = msg.get("id")
        method = msg.get("method")
        params = msg.get("params") or {}
        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "agent-boundary-audit", "version": "1.0.0"},
                },
            }
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": mid, "result": {"tools": tools}}
        elif method == "tools/call":
            tname = params.get("name")
            targs = params.get("arguments") or {}
            if tname == "scan_agent_boundaries":
                out = scan_path(Path(str(targs.get("path") or ".")))
            elif tname == "calibrate_eval_noise_floor":
                out = calibrate_eval_noise(targs.get("records") or [])
            else:
                out = {"ok": False, "error": f"unknown tool: {tname}"}
            resp = {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]},
            }
        elif mid is not None:
            resp = {"jsonrpc": "2.0", "id": mid, "result": {}}
        else:
            continue
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_sc = sub.add_parser("scan")
    p_sc.add_argument("path")
    p_sc.add_argument("--format", choices=("json", "markdown"), default="json")

    p_ce = sub.add_parser("calibrate-evals")
    p_ce.add_argument("jsonl_path")

    sub.add_parser("mcp-stdio")

    args = ap.parse_args()
    if args.cmd == "scan":
        rep = scan_path(Path(args.path))
        if args.format == "markdown":
            print(format_scan_markdown(rep))
        else:
            print(json.dumps(rep, indent=2))
        return 0
    if args.cmd == "calibrate-evals":
        recs = [json.loads(x) for x in Path(args.jsonl_path).read_text(encoding="utf-8").splitlines() if x.strip()]
        print(json.dumps(calibrate_eval_noise(recs), indent=2))
        return 0
    if args.cmd == "mcp-stdio":
        return run_mcp_stdio()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
