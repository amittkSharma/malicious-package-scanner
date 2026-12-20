import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { detectPackageManager, runScan, toFindings } from "../dist/scan.js";
import {
  maliciousOutput,
  osvResult,
  POSIX_ONLY,
  withFakeOsvScanner,
} from "./helpers/fake-osv-scanner.js";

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

test("toFindings: graph hit fills in dependencyType/depth/path and derives workspace", () => {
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
});

test("toFindings: dependency shared by two workspace projects fans out into one finding per project", () => {
  const sharedEntry = {
    dependencyType: "direct",
    depth: undefined,
    path: ["unsafe-malicious-package"],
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

const OFFLINE_CONFIG = {
  packageManagers: ["npm", "yarn", "pnpm"],
  overrides: [],
  cacheTtlHours: 4,
  maxDatabaseAgeHours: 72,
  offline: true,
};

test(
  "runScan: a MAL- match from a lockfile type without a graph parser is reported, not dropped",
  POSIX_ONLY,
  async () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), "scan-root-"));
    await withFakeOsvScanner(maliciousOutput(rootDir), async () => {
      const report = await runScan({ rootDir, config: OFFLINE_CONFIG });
      assert.equal(report.findings.length, 1);
      assert.equal(report.findings[0].dependency, "unsafe-malicious-package");
      assert.equal(report.findings[0].packageManager, "unknown");
      assert.equal(report.findings[0].dependencyType, "unknown");
    });
  },
);

test(
  "runScan: report records which lockfiles were scanned and how many packages each held",
  POSIX_ONLY,
  async () => {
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
      const { databaseUpdatedAt, ...counts } = report.coverage;
      assert.deepEqual(counts, {
        packageCount: 2,
        lockfiles: [{ path: "package-lock.json", packageCount: 2 }],
      });
      const ageMs = Date.now() - Date.parse(databaseUpdatedAt);
      assert.ok(ageMs >= 0 && ageMs < 60_000, databaseUpdatedAt);
    });
  },
);

test(
  "runScan: zero scanned packages fails instead of reporting a clean result",
  POSIX_ONLY,
  async () => {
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
  },
);

test(
  "runScan: an advisory database older than maxDatabaseAgeHours fails the scan",
  POSIX_ONLY,
  async () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), "scan-root-"));
    await withFakeOsvScanner(
      maliciousOutput(rootDir),
      async () => {
        await assert.rejects(
          runScan({ rootDir, config: OFFLINE_CONFIG }),
          /advisory database is 100 hours old .* older than the 72-hour limit/,
        );
      },
      { databaseAgeHours: 100 },
    );
  },
);

test(
  "runScan: a missing advisory database fails the scan instead of passing unverified",
  POSIX_ONLY,
  async () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), "scan-root-"));
    await withFakeOsvScanner(
      maliciousOutput(rootDir),
      async () => {
        await assert.rejects(
          runScan({ rootDir, config: OFFLINE_CONFIG }),
          /No OSV advisory database found/,
        );
      },
      { databaseAgeHours: null },
    );
  },
);

test("runScan: a nonexistent root fails fast, before any osv-scanner work", async () => {
  await assert.rejects(
    runScan({
      rootDir: path.join(
        tmpdir(),
        "malicious-package-scanner-nonexistent-root",
      ),
      config: OFFLINE_CONFIG,
    }),
    /Directory not found: .*malicious-package-scanner-nonexistent-root/,
  );
});

test(
  "runScan: a Yarn 2+ monorepo finding is placed in every project that uses it",
  POSIX_ONLY,
  async () => {
    const rootDir = mkdtempSync(path.join(tmpdir(), "scan-root-"));
    const lockfilePath = path.join(rootDir, "yarn.lock");
    copyFileSync(
      path.join(import.meta.dirname, "fixtures", "yarn-berry-workspaces.lock"),
      lockfilePath,
    );
    const output = {
      results: [
        osvResult(lockfilePath, [
          {
            package: { name: "brace-expansion", version: "1.1.22" },
            vulnerabilities: [{ id: "MAL-2026-0001", summary: "Malicious" }],
          },
        ]),
      ],
    };
    await withFakeOsvScanner(output, async () => {
      const report = await runScan({ rootDir, config: OFFLINE_CONFIG });
      assert.deepEqual(
        report.findings.map((f) => [f.workspace, f.dependencyType, f.path]),
        [
          ["packages/a", "direct", ["brace-expansion"]],
          ["packages/b", "transitive", ["a", "brace-expansion"]],
        ],
      );
      assert.ok(report.findings.every((f) => f.packageManager === "yarn"));
    });
  },
);
