import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { detectPackageManager, runScan, toFindings } from "../dist/scan.js";

test("detectPackageManager maps known lockfile filenames", () => {
  assert.equal(detectPackageManager("/repo/package-lock.json"), "npm");
  assert.equal(detectPackageManager("/repo/packages/api/yarn.lock"), "yarn");
  assert.equal(detectPackageManager("/repo/pnpm-lock.yaml"), "pnpm");
  assert.equal(detectPackageManager("/repo/composer.lock"), undefined);
});

const MATCH = {
  advisoryId: "MAL-2026-6486",
  reason: "Malicious code",
  advisoryUrl: "https://osv.dev/vulnerability/MAL-2026-6486",
  dependency: "unsafe-malicious-package",
  version: "1.0.2",
  lockfilePath: "/repo/packages/api/package-lock.json",
};

test("toFindings: graph hit fills in dependencyType/depth/path/license and derives workspace", () => {
  const projectGraphs = new Map([
    [
      ".",
      new Map([
        [
          "unsafe-malicious-package@1.0.2",
          {
            dependencyType: "transitive",
            depth: 2,
            path: ["a", "unsafe-malicious-package"],
            license: "MIT",
          },
        ],
      ]),
    ],
  ]);
  const findings = toFindings(MATCH, "npm", "/repo", projectGraphs);
  assert.equal(findings.length, 1);
  const [finding] = findings;
  assert.equal(finding.dependencyType, "transitive");
  assert.equal(finding.depth, 2);
  assert.deepEqual(finding.path, ["a", "unsafe-malicious-package"]);
  assert.equal(finding.license, "MIT");
  assert.equal(finding.workspace, "packages/api");
  assert.equal(finding.packageManager, "npm");
});

test('toFindings: lockfile at rootDir itself reports workspace as "."', () => {
  const findings = toFindings(
    { ...MATCH, lockfilePath: "/repo/package-lock.json" },
    "npm",
    "/repo",
    new Map(),
  );
  assert.equal(findings.length, 1);
  assert.equal(findings[0].workspace, ".");
});

test('toFindings: graph miss reports dependencyType "unknown" rather than guessing direct or transitive', () => {
  const findings = toFindings(MATCH, "npm", "/repo", new Map());
  assert.equal(findings.length, 1);
  const [finding] = findings;
  assert.equal(finding.dependencyType, "unknown");
  assert.equal(finding.depth, undefined);
  assert.equal(finding.path, undefined);
  assert.equal(finding.license, undefined);
});

test("toFindings: dependency shared by two workspace projects fans out into one finding per project", () => {
  const sharedEntry = {
    dependencyType: "direct",
    depth: undefined,
    path: ["unsafe-malicious-package"],
    license: undefined,
  };
  const projectGraphs = new Map([
    [
      "packages/foo",
      new Map([["unsafe-malicious-package@1.0.2", sharedEntry]]),
    ],
    [
      "packages/bar",
      new Map([["unsafe-malicious-package@1.0.2", sharedEntry]]),
    ],
  ]);
  const findings = toFindings(
    { ...MATCH, lockfilePath: "/repo/package-lock.json" },
    "npm",
    "/repo",
    projectGraphs,
  );
  assert.equal(findings.length, 2);
  assert.deepEqual(findings.map((f) => f.workspace).sort(), [
    "packages/bar",
    "packages/foo",
  ]);
});

/** Stands in for osv-scanner on PATH. Like the real v2.6.0 binary, it only lists every scanned
 * package when called with --all-packages; without it a clean scan prints no results at all. */
function withFakeOsvScanner(osvOutput, fn) {
  const binDir = mkdtempSync(path.join(tmpdir(), "fake-osv-"));
  const outputFile = path.join(binDir, "output.json");
  writeFileSync(outputFile, JSON.stringify(osvOutput));
  const script = path.join(binDir, "osv-scanner");
  writeFileSync(
    script,
    `#!/bin/sh\ncase " $* " in *" --all-packages "*) cat "${outputFile}";; *) echo '{"results":[]}';; esac\n`,
  );
  chmodSync(script, 0o755);
  const originalPath = process.env.PATH;
  process.env.PATH = `${binDir}${path.delimiter}${originalPath}`;
  return fn().finally(() => {
    process.env.PATH = originalPath;
  });
}

const OFFLINE_CONFIG = {
  packageManagers: ["npm", "yarn", "pnpm"],
  overrides: [],
  cacheTtlHours: 24,
  offline: true,
};

function osvResult(lockfilePath, packages) {
  return { source: { path: lockfilePath, type: "lockfile" }, packages };
}

test("runScan: a MAL- match from a lockfile type without a graph parser is reported, not dropped", async () => {
  const rootDir = mkdtempSync(path.join(tmpdir(), "scan-root-"));
  const output = {
    results: [
      osvResult(path.join(rootDir, "npm-shrinkwrap.json"), [
        {
          package: { name: "unsafe-malicious-package", version: "1.0.2" },
          vulnerabilities: [{ id: "MAL-2026-6486", summary: "Malicious" }],
        },
      ]),
    ],
  };
  await withFakeOsvScanner(output, async () => {
    const report = await runScan({ rootDir, config: OFFLINE_CONFIG });
    assert.equal(report.findings.length, 1);
    assert.equal(report.findings[0].dependency, "unsafe-malicious-package");
    assert.equal(report.findings[0].packageManager, "unknown");
    assert.equal(report.findings[0].dependencyType, "unknown");
  });
});

test("runScan: report records which lockfiles were scanned and how many packages each held", async () => {
  const rootDir = mkdtempSync(path.join(tmpdir(), "scan-root-"));
  const output = {
    results: [
      osvResult(path.join(rootDir, "package-lock.json"), [
        { package: { name: "a", version: "1.0.0" } },
        { package: { name: "b", version: "2.0.0" } },
      ]),
    ],
  };
  await withFakeOsvScanner(output, async () => {
    const report = await runScan({ rootDir, config: OFFLINE_CONFIG });
    assert.deepEqual(report.coverage, {
      packageCount: 2,
      lockfiles: [{ path: "package-lock.json", packageCount: 2 }],
    });
  });
});

test("runScan: zero scanned packages fails instead of reporting a clean result", async () => {
  const rootDir = mkdtempSync(path.join(tmpdir(), "scan-root-"));
  const output = {
    results: [osvResult(path.join(rootDir, "package-lock.json"), [])],
  };
  await withFakeOsvScanner(output, async () => {
    await assert.rejects(
      runScan({ rootDir, config: OFFLINE_CONFIG }),
      /0 packages/,
    );
  });
});
