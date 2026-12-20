import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { runScan } from "../dist/scan.js";
import { POSIX_ONLY, withFakeOsvScanner } from "./helpers/fake-osv-scanner.js";

const CONFIG = {
  packageManagers: ["npm", "yarn", "pnpm"],
  overrides: [],
  cacheTtlHours: 4,
  maxDatabaseAgeHours: 72,
  offline: true,
};

function scanWith(output, exitCode) {
  const rootDir = mkdtempSync(path.join(tmpdir(), "run-osv-"));
  return withFakeOsvScanner(
    output,
    () => runScan({ rootDir, config: CONFIG }),
    { exitCode },
  );
}

test(
  "osv-scanner exit 128 (no packages found) gives a clear message, decided by exit code",
  POSIX_ONLY,
  async () => {
    await assert.rejects(
      scanWith("", 128),
      /osv-scanner found no lockfile with packages under .*\(exit 128\)/,
    );
  },
);

test(
  "any other osv-scanner failure reports its exit code and its own error output",
  POSIX_ONLY,
  async () => {
    await assert.rejects(
      scanWith("", 127),
      /osv-scanner failed \(exit 127\): Scanning dir \(osv-scanner log\)/,
    );
  },
);

test(
  "output without a results list is rejected instead of read as a clean scan",
  POSIX_ONLY,
  async () => {
    await assert.rejects(
      scanWith({ unexpected: true }, 0),
      /Unexpected osv-scanner output: no "results" list/,
    );
  },
);

test("output that isn't JSON is rejected", POSIX_ONLY, async () => {
  await assert.rejects(
    scanWith("not json", 0),
    /Unexpected osv-scanner output/,
  );
});
