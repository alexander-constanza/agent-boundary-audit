"use strict";

const { spawnSync } = require("child_process");
const path = require("path");

const pkgDir = __dirname;
const py = process.platform === "win32" ? "python" : "python3";

function runCli(args) {
  const env = Object.assign({}, process.env, {
    PYTHONPATH: process.env.PYTHONPATH
      ? pkgDir + path.delimiter + process.env.PYTHONPATH
      : pkgDir,
  });
  const res = spawnSync(py, ["-m", "agent_boundary_audit.cli", ...args], {
    encoding: "utf8",
    env,
  });
  if (res.error) {
    throw new Error(
      "agent-boundary-audit requires Python 3.10+ on PATH: " + res.error.message
    );
  }
  if (res.status !== 0) {
    throw new Error((res.stderr || res.stdout || "agent-boundary-audit failed").trim());
  }
  return res.stdout;
}

function scanPath(targetPath) {
  return JSON.parse(runCli(["scan", String(targetPath || "."), "--format", "json"]));
}

function scanMarkdown(targetPath) {
  return runCli(["scan", String(targetPath || "."), "--format", "markdown"]);
}

function calibrateEvals(jsonlPath) {
  return JSON.parse(runCli(["calibrate-evals", String(jsonlPath)]));
}

module.exports = {
  scanPath,
  scanMarkdown,
  calibrateEvals,
};
