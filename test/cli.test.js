import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import {
  fakeCacheDir,
  fakeScannerEnv,
  maliciousOutput,
  POSIX_ONLY,
} from "./helpers/fake-osv-scanner.js";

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

test("cli: an override suppresses its advisory", POSIX_ONLY, () => {
  const rootDir = rootWithOverride();
  const result = runCli(["--root", rootDir], maliciousOutput(rootDir));
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /✔ No known-malicious packages found\./);
  assert.match(result.stdout, /1 suppressed by override:/);
});

test("cli: --no-overrides ignores the config's overrides", POSIX_ONLY, () => {
  const rootDir = rootWithOverride();
  const result = runCli(
    ["--root", rootDir, "--no-overrides"],
    maliciousOutput(rootDir),
  );
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /✖ 1 known-malicious package found/);
  assert.equal(result.stdout.includes("suppressed by override"), false);
});

test(
  "cli: --max-db-age-hours fails the scan when the advisory database is older",
  POSIX_ONLY,
  () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
    const result = runCli(
      ["--root", rootDir, "--max-db-age-hours", "12"],
      maliciousOutput(rootDir),
      { databaseAgeHours: 13 },
    );
    assert.equal(result.status, 2);
    assert.match(result.stderr, /advisory database is 13 hours old/);
  },
);

for (const flag of ["--max-db-age-hours", "--cache-ttl-hours"]) {
  for (const value of ["0", "-1", "Infinity", "abc"]) {
    test(`cli: ${flag} ${value} is rejected`, POSIX_ONLY, () => {
      const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
      const result = runCli(
        // "=" so "-1" reaches the hours check instead of reading as an option.
        ["--root", rootDir, `${flag}=${value}`],
        maliciousOutput(rootDir),
      );
      assert.equal(result.status, 2);
      assert.match(result.stderr, new RegExp(`Invalid ${flag} value`));
    });
  }
}

test(
  "cli: default output is a human-readable summary on stdout",
  POSIX_ONLY,
  () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
    const result = runCli(["--root", rootDir], maliciousOutput(rootDir));
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stdout, /✖ 1 known-malicious package found/);
    assert.match(result.stdout, /What to do now:/);
    assert.equal(result.stdout.trimStart().startsWith("{"), false);
  },
);

test(
  "cli: --format json still prints the machine-readable report",
  POSIX_ONLY,
  () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
    const result = runCli(
      ["--root", rootDir, "--format", "json"],
      maliciousOutput(rootDir),
    );
    const report = JSON.parse(result.stdout);
    assert.equal(report.findings.length, 1);
    assert.equal(report.toolVersion, PACKAGE_VERSION);
  },
);

test("cli: --version prints the package version", () => {
  for (const flag of ["--version", "-v"]) {
    const result = spawnSync(process.execPath, [CLI, flag], {
      encoding: "utf8",
    });
    assert.equal(result.status, 0);
    assert.equal(result.stdout, `${PACKAGE_VERSION}\n`);
  }
});

/** Environment with no osv-scanner anywhere: no OSV_SCANNER_PATH and an empty cache. */
function envWithoutScanner(extra = {}) {
  const env = { ...process.env, MPS_CACHE_DIR: fakeCacheDir(), ...extra };
  delete env.OSV_SCANNER_PATH;
  delete env.MPS_NO_DOWNLOAD;
  return env;
}

for (const [description, args, expected] of [
  ["--offline never downloads", ["--offline"], /offline mode is on/],
  [
    "--no-download never downloads",
    ["--no-download"],
    /downloading is turned off/,
  ],
]) {
  test(`cli: exit code 3 when no osv-scanner is available and ${description}`, () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
    // A dead mirror: any download attempt would fail with a different message.
    const env = envWithoutScanner({ MPS_OSV_MIRROR: "http://127.0.0.1:9" });
    const result = spawnSync(
      process.execPath,
      [CLI, ...args, "--root", rootDir],
      {
        encoding: "utf8",
        env,
      },
    );
    assert.equal(result.status, 3, result.stderr);
    assert.match(result.stderr, expected);
    assert.match(result.stderr, /OSV_SCANNER_PATH/);
  });
}

test(
  "cli: reports which osv-scanner ran and how it was verified",
  POSIX_ONLY,
  () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
    const text = runCli(["--root", rootDir], maliciousOutput(rootDir));
    assert.match(
      text.stdout,
      /osv-scanner 2\.6\.0 \(from OSV_SCANNER_PATH, not hash-verified\)/,
    );
    const json = runCli(
      ["--root", rootDir, "--format", "json"],
      maliciousOutput(rootDir),
    );
    assert.deepEqual(JSON.parse(json.stdout).osvScanner, {
      version: "2.6.0",
      source: "OSV_SCANNER_PATH",
    });
  },
);

test("cli: --help lists the environment variables", () => {
  const result = spawnSync(process.execPath, [CLI, "--help"], {
    encoding: "utf8",
  });
  for (const name of [
    "OSV_SCANNER_PATH",
    "MPS_CACHE_DIR",
    "MPS_OSV_MIRROR",
    "MPS_NO_DOWNLOAD",
    "NODE_USE_ENV_PROXY",
  ]) {
    assert.match(result.stdout, new RegExp(name));
  }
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

test("cli: --output creates missing directories", POSIX_ONLY, () => {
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

test(
  "cli: every report file and stdout end with exactly one newline",
  POSIX_ONLY,
  () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
    const base = path.join(rootDir, "scan");
    const written = runCli(
      ["--root", rootDir, "--format", "all", "--output", base],
      maliciousOutput(rootDir),
    );
    assert.equal(written.status, 1, written.stderr);
    for (const ext of ["txt", "json", "md", "html"]) {
      const content = readFileSync(`${base}.${ext}`, "utf8");
      assert.ok(content.endsWith("\n") && !content.endsWith("\n\n"), ext);
    }
    const printed = runCli(["--root", rootDir], maliciousOutput(rootDir));
    assert.ok(
      printed.stdout.endsWith("\n") && !printed.stdout.endsWith("\n\n"),
    );
  },
);

test(
  "cli: osv-scanner's own log stays out of the terminal; a database update is announced",
  POSIX_ONLY,
  () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), "cli-root-"));
    // Older than the 4-hour refresh interval, so an online scan updates the database.
    const env = fakeScannerEnv(maliciousOutput(rootDir), {
      databaseAgeHours: 5,
    });
    const online = spawnSync(process.execPath, [CLI, "--root", rootDir], {
      encoding: "utf8",
      env: { ...process.env, ...env },
    });
    assert.equal(online.status, 1, online.stderr);
    assert.doesNotMatch(online.stderr, /osv-scanner log/);
    assert.match(online.stderr, /Updating the OSV advisory database/);

    const offline = runCli(["--root", rootDir], maliciousOutput(rootDir));
    assert.doesNotMatch(offline.stderr, /osv-scanner log|Updating/);
  },
);

for (const [description, args, expected] of [
  ["an unknown option", ["--bogus"], /--bogus/],
  ["a missing option value", ["--root"], /--root/],
  ["an option where a value belongs", ["--root", "--offline"], /--root/],
]) {
  test(`cli: ${description} is a usage error (exit 2)`, () => {
    const result = spawnSync(process.execPath, [CLI, ...args], {
      encoding: "utf8",
    });
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stderr, expected);
    assert.match(result.stderr, /--help/);
  });
}
