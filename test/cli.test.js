import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fakeScannerEnv, maliciousOutput } from "./helpers/fake-osv-scanner.js";

const CLI = path.join(import.meta.dirname, "..", "dist", "cli.js");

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
  assert.match(
    result.stderr,
    /0 known-malicious package\(s\) found, 1 suppressed/,
  );
});

test("cli: --no-overrides ignores the config's overrides", () => {
  const rootDir = rootWithOverride();
  const result = runCli(
    ["--root", rootDir, "--no-overrides"],
    maliciousOutput(rootDir),
  );
  assert.equal(result.status, 1, result.stderr);
  assert.match(
    result.stderr,
    /1 known-malicious package\(s\) found, 0 suppressed/,
  );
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
