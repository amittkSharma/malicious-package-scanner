import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";

/** Downloads the real pinned osv-scanner (~55 MB) and the advisory database into a fresh cache and
 * scans a lockfile containing OSV's malware test package. Opt-in, so ordinary test runs stay fast
 * and offline: set MPS_E2E=1 (CI does). */
const E2E = {
  skip: process.env.MPS_E2E !== "1" && "set MPS_E2E=1 to run",
  timeout: 10 * 60 * 1000,
};

const CLI = path.join(import.meta.dirname, "..", "dist", "cli.js");

test(
  "e2e: first run downloads and verifies the pinned osv-scanner, then detects real malware",
  E2E,
  () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), "e2e-root-"));
    const dependencies = { "unsafe-malicious-package": "1.0.2" };
    writeFileSync(
      path.join(rootDir, "package.json"),
      JSON.stringify({ name: "e2e-fixture", version: "1.0.0", dependencies }),
    );
    writeFileSync(
      path.join(rootDir, "package-lock.json"),
      JSON.stringify({
        name: "e2e-fixture",
        version: "1.0.0",
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": { name: "e2e-fixture", version: "1.0.0", dependencies },
          "node_modules/unsafe-malicious-package": {
            version: "1.0.2",
            resolved:
              "https://registry.npmjs.org/unsafe-malicious-package/-/unsafe-malicious-package-1.0.2.tgz",
          },
        },
      }),
    );
    const env = {
      ...process.env,
      MPS_CACHE_DIR: mkdtempSync(path.join(tmpdir(), "e2e-cache-")),
    };
    delete env.OSV_SCANNER_PATH;
    delete env.MPS_NO_DOWNLOAD;

    const result = spawnSync(process.execPath, [CLI, "--root", rootDir], {
      encoding: "utf8",
      env,
    });
    assert.equal(result.status, 1, result.stderr);
    assert.match(
      result.stdout,
      /osv-scanner 2\.6\.0 \(pinned, SHA-256 verified\)/,
    );
    assert.match(
      result.stdout,
      /unsafe-malicious-package@1\.0\.2 {2}MAL-2026-6486/,
    );
    assert.match(result.stdout, /type: direct/);
  },
);
