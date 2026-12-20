import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

/** The fake osv-scanner is a /bin/sh script, and Node won't run .cmd/.bat files without a shell,
 * so tests using it are skipped on Windows. Windows is covered by the resolver/download unit tests
 * and the real end-to-end test instead. */
export const POSIX_ONLY = {
  skip:
    process.platform === "win32" && "the fake osv-scanner is a POSIX script",
};

/** Writes a stand-in for osv-scanner and returns its absolute path. Like the real v2.6.0 binary,
 * it only lists every scanned package when called with --all-packages; without it a clean scan
 * prints no results at all. Like the real one, it logs progress to stderr. `output` may be an object (written as JSON) or a raw string. */
export function fakeOsvScanner({
  output = { results: [] },
  exitCode = 0,
  version = "2.6.0",
} = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), "fake-osv-"));
  const outputFile = path.join(dir, "output.json");
  writeFileSync(
    outputFile,
    typeof output === "string" ? output : JSON.stringify(output),
  );
  const script = path.join(dir, "osv-scanner");
  writeFileSync(
    script,
    `#!/bin/sh
case " $* " in
  *" --version "*) echo "osv-scanner version: ${version}" ;;
  *" --all-packages "*) echo "Scanning dir (osv-scanner log)" >&2; cat "${outputFile}"; exit ${exitCode} ;;
  *) echo '{"results":[]}' ;;
esac
`,
  );
  chmodSync(script, 0o755);
  return script;
}

/** A temporary cache directory, optionally holding an advisory database of the given age (null
 * means no database at all). */
export function fakeCacheDir({ databaseAgeHours = 0 } = {}) {
  const cacheDir = mkdtempSync(path.join(tmpdir(), "fake-cache-"));
  if (databaseAgeHours !== null) {
    const dbDir = path.join(cacheDir, "osv-db", "osv-scalibr", "npm");
    mkdirSync(dbDir, { recursive: true });
    const dbFile = path.join(dbDir, "all.zip");
    writeFileSync(dbFile, "");
    const updatedAt = new Date(Date.now() - databaseAgeHours * 3_600_000);
    utimesSync(dbFile, updatedAt, updatedAt);
  }
  return cacheDir;
}

/** Environment for a scan against the fake osv-scanner and a temporary cache, so tests never
 * touch the real cache or download anything. */
export function fakeScannerEnv(
  osvOutput,
  { databaseAgeHours = 0, exitCode, version } = {},
) {
  return {
    OSV_SCANNER_PATH: fakeOsvScanner({ output: osvOutput, exitCode, version }),
    MPS_CACHE_DIR: fakeCacheDir({ databaseAgeHours }),
  };
}

/** Runs fn with the given variables set on process.env (undefined deletes), then restores them. */
async function withEnv(vars, fn) {
  const original = Object.fromEntries(
    Object.keys(vars).map((key) => [key, process.env[key]]),
  );
  const apply = (values) => {
    for (const [key, value] of Object.entries(values)) {
      if (value === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = value;
      }
    }
  };
  apply(vars);
  try {
    return await fn();
  } finally {
    apply(original);
  }
}

/** The default config, offline so no test touches the network. */
export const OFFLINE_CONFIG = {
  overrides: [],
  cacheTtlHours: 4,
  maxDatabaseAgeHours: 72,
  offline: true,
};

export function withFakeOsvScanner(osvOutput, fn, options) {
  return withEnv(fakeScannerEnv(osvOutput, options), fn);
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
