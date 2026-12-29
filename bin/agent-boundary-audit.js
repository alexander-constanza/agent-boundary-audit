#!/usr/bin/env node
"use strict";
const { spawnSync } = require("child_process");
const path = require("path");

const pkgDir = path.resolve(__dirname, "..");
const env = Object.assign({}, process.env, {
  PYTHONPATH: process.env.PYTHONPATH ? pkgDir + path.delimiter + process.env.PYTHONPATH : pkgDir
});

const py = process.platform === "win32" ? "python" : "python3";
const res = spawnSync(py, ["-m", "agent_boundary_audit.cli", ...process.argv.slice(2)], {
  stdio: "inherit",
  env
});

if (res.error) {
  console.error("agent-boundary-audit requires Python 3.10+ on PATH:", res.error.message);
  process.exit(1);
}
process.exit(res.status === null ? 1 : res.status);
