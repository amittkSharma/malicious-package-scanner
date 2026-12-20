import { chmodSync, mkdtempSync, writeFileSync } from "node:fs";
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

export function pathWith(binDir) {
  return `${binDir}${path.delimiter}${process.env.PATH}`;
}

/** Runs fn with the fake osv-scanner first on this process's PATH. */
export async function withFakeOsvScanner(osvOutput, fn) {
  const originalPath = process.env.PATH;
  process.env.PATH = pathWith(fakeOsvScannerDir(osvOutput));
  try {
    return await fn();
  } finally {
    process.env.PATH = originalPath;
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
