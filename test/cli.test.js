import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fakeScannerEnv, maliciousOutput } from "./helpers/fake-osv-scanner.js";

const CLI = path.join(import.meta.dirname, "..", "dist", "cli.js");
const PACKAGE_VERSION = JSON.parse(
  readFileSync(path.join(import.meta.dirname, "..", "package.json"), "utf8"),
).version;

function runCli(args, osvOutput, scannerOptions) {
  return spawnSync(process.execPath, [CLI, "--offline", ...args], {
    encoding: "utf8",
    env: { ...process.env, ...fakeScannerEnv(osvOutput, scannerOptions) },
  });
}

function rootWithOverride() {
  const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
  writeFileSync(
    path.join(rootDir, "malicious-package-scanner.config.json"),
    JSON.stringify({
      overrides: [
        {
          advisoryId: "MAL-2026-6486",
          reason: "Reviewed",
          expiresAt: new Date(Date.now() + 86_400_000)
            .toISOString()
            .slice(0, 10),
        },
      ],
    }),
  );
  return rootDir;
}

test("cli: an override suppresses its advisory", () => {
  const rootDir = rootWithOverride();
  const result = runCli(["--root", rootDir], maliciousOutput(rootDir));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /✔ No known-malicious packages found\./);
  assert.match(result.stdout, /1 suppressed by override:/);
});

test("cli: --no-overrides ignores the config's overrides", () => {
  const rootDir = rootWithOverride();
  const result = runCli(
    ["--root", rootDir, "--no-overrides"],
    maliciousOutput(rootDir),
  );
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /✖ 1 known-malicious package found/);
  assert.equal(result.stdout.includes("suppressed by override"), false);
});

test("cli: --max-db-age-hours fails the scan when the advisory database is older", () => {
  const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
  const result = runCli(
    ["--root", rootDir, "--max-db-age-hours", "12"],
    maliciousOutput(rootDir),
    { databaseAgeHours: 13 },
  );
  assert.equal(result.status, 2);
  assert.match(result.stderr, /advisory database is 13 hours old/);
});

for (const flag of ["--max-db-age-hours", "--cache-ttl-hours"]) {
  for (const value of ["0", "-1", "Infinity", "abc"]) {
    test(`cli: ${flag} ${value} is rejected`, () => {
      const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
      const result = runCli(
        ["--root", rootDir, flag, value],
        maliciousOutput(rootDir),
      );
      assert.equal(result.status, 2);
      assert.match(result.stderr, new RegExp(`Invalid ${flag} value`));
    });
  }
}

test("cli: default output is a human-readable summary on stdout", () => {
  const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
  const result = runCli(["--root", rootDir], maliciousOutput(rootDir));
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /✖ 1 known-malicious package found/);
  assert.match(result.stdout, /What to do now:/);
  assert.equal(result.stdout.trimStart().startsWith("{"), false);
});

test("cli: --format json still prints the machine-readable report", () => {
  const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
  const result = runCli(
    ["--root", rootDir, "--format", "json"],
    maliciousOutput(rootDir),
  );
  const report = JSON.parse(result.stdout);
  assert.equal(report.findings.length, 1);
  assert.equal(report.toolVersion, PACKAGE_VERSION);
});

test("cli: --version prints the package version", () => {
  for (const flag of ["--version", "-v"]) {
    const result = spawnSync(process.execPath, [CLI, flag], {
      encoding: "utf8",
    });
    assert.equal(result.status, 0);
    assert.equal(result.stdout, `${PACKAGE_VERSION}\n`);
  }
});

test("cli: exit code 3 when no osv-scanner binary is available", () => {
  const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
  const emptyDir = mkdtempSync(path.join(tmpdir(), "no-osv-"));
  const result = spawnSync(
    process.execPath,
    [CLI, "--offline", "--root", rootDir],
    {
      encoding: "utf8",
      env: { ...process.env, PATH: emptyDir, HOME: emptyDir },
    },
  );
  assert.equal(result.status, 3, result.stderr);
  assert.match(result.stderr, /osv-scanner was not found/);
});

test("cli: --help documents the exit codes", () => {
  const result = spawnSync(process.execPath, [CLI, "--help"], {
    encoding: "utf8",
  });
  assert.match(
    result.stdout,
    /Exit codes:\n {2}0 {2}no known-malicious packages\n {2}1 {2}known-malicious packages found\n {2}2 {2}usage, config or scan error\n {2}3 {2}osv-scanner binary unavailable/,
  );
});

test("cli: --output creates missing directories", () => {
  const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
  const base = path.join(rootDir, "reports", "nested", "scan");
  const result = runCli(
    ["--root", rootDir, "--format", "json", "--output", base],
    maliciousOutput(rootDir),
  );
  assert.equal(result.status, 1, result.stderr);
  assert.equal(
    JSON.parse(readFileSync(`${base}.json`, "utf8")).findings.length,
    1,
  );
});
