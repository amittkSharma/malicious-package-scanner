import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

/** Creates a directory holding a stand-in for osv-scanner. Like the real v2.6.0 binary, it only
 * lists every scanned package when called with --all-packages; without it a clean scan prints no
 * results at all. Returns the directory, to be put first on PATH. */
export function fakeOsvScannerDir(osvOutput) {
  const binDir = mkdtempSync(path.join(tmpdir(), "fake-osv-"));
  const outputFile = path.join(binDir, "output.json");
  writeFileSync(outputFile, JSON.stringify(osvOutput));
  const script = path.join(binDir, "osv-scanner");
  writeFileSync(
    script,
    `#!/bin/sh\ncase " $* " in *" --all-packages "*) cat "${outputFile}";; *) echo '{"results":[]}';; esac\n`,
  );
  chmodSync(script, 0o755);
  return binDir;
}

/** Environment for a scan against the fake osv-scanner, with HOME pointed at a temp directory so
 * the advisory-database cache never touches the real one. `databaseAgeHours` sets how old the
 * cached database looks; null means there is no cached database at all. */
export function fakeScannerEnv(osvOutput, { databaseAgeHours = 0 } = {}) {
  const home = mkdtempSync(path.join(tmpdir(), "fake-home-"));
  if (databaseAgeHours !== null) {
    const dbDir = path.join(
      home,
      ".cache",
      "malicious-package-scanner",
      "osv-db",
      "osv-scalibr",
      "npm",
    );
    mkdirSync(dbDir, { recursive: true });
    const dbFile = path.join(dbDir, "all.zip");
    writeFileSync(dbFile, "");
    const updatedAt = new Date(Date.now() - databaseAgeHours * 3_600_000);
    utimesSync(dbFile, updatedAt, updatedAt);
  }
  const binDir = fakeOsvScannerDir(osvOutput);
  return { PATH: `${binDir}${path.delimiter}${process.env.PATH}`, HOME: home };
}

/** Runs fn with fakeScannerEnv applied to this process. */
export async function withFakeOsvScanner(osvOutput, fn, options) {
  const original = { PATH: process.env.PATH, HOME: process.env.HOME };
  Object.assign(process.env, fakeScannerEnv(osvOutput, options));
  try {
    return await fn();
  } finally {
    Object.assign(process.env, original);
  }
}

export function osvResult(lockfilePath, packages) {
  return { source: { path: lockfilePath, type: "lockfile" }, packages };
}

/** One lockfile holding one package flagged by advisoryId. npm-shrinkwrap.json has no graph
 * parser, so no lockfile needs to exist on disk. */
export function maliciousOutput(rootDir, advisoryId = "MAL-2026-6486") {
  return {
    results: [
      osvResult(path.join(rootDir, "npm-shrinkwrap.json"), [
        {
          package: { name: "unsafe-malicious-package", version: "1.0.2" },
          vulnerabilities: [{ id: advisoryId, summary: "Malicious code" }],
        },
      ]),
    ],
  };
}
