import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import {
  fakeOsvScannerDir,
  maliciousOutput,
  pathWith,
} from "./helpers/fake-osv-scanner.js";

const CLI = path.join(import.meta.dirname, "..", "dist", "cli.js");

function runCli(args, osvOutput) {
  return spawnSync(process.execPath, [CLI, "--offline", ...args], {
    encoding: "utf8",
    env: { ...process.env, PATH: pathWith(fakeOsvScannerDir(osvOutput)) },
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
