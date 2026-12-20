import { execFileSync } from "node:child_process";
import {
  databaseUpdatedAt,
  isCacheStale,
  resolveCacheDir,
} from "./osv-cache.js";
import { type OsvScanResult, parseOsvOutput } from "./parse-osv-output.js";

export type RunOsvScanResult = OsvScanResult & {
  /** When the advisory database used for this scan was last downloaded; undefined if missing. */
  databaseUpdatedAt?: Date;
};

export type RunOsvScanOptions = {
  rootDir: string;
  /** Absolute path of an already-verified osv-scanner (see resolveOsvScanner). */
  scannerPath: string;
  cacheTtlHours: number;
  offline: boolean;
};

export function runOsvScan(options: RunOsvScanOptions): RunOsvScanResult {
  const cacheDir = resolveCacheDir();
  const stale = isCacheStale(cacheDir, options.cacheTtlHours);
  const args = [
    "scan",
    "source",
    "-r",
    options.rootDir,
    "--data-source",
    "native",
    "--format",
    "json",
    "--offline-vulnerabilities",
    // Without this, a clean scan's JSON has no results at all — indistinguishable from a scan
    // that found nothing to check. Listing every package is what makes coverage provable.
    "--all-packages",
  ];
  if (stale && !options.offline) {
    args.push("--download-offline-databases");
    process.stderr.write(
      "Updating the OSV advisory database (about 200 MB)...\n",
    );
  }

  const stdout = runAllowingFindingsExit(
    options.scannerPath,
    args,
    cacheDir,
    options.rootDir,
  );
  return {
    ...parseOsvOutput(stdout),
    databaseUpdatedAt: databaseUpdatedAt(cacheDir),
  };
}

/** osv-scanner's documented exit codes (confirmed on v2.6.0): 0 nothing found, 1 vulnerabilities
 * found (stdout still carries the full report), 128 no packages found, 127 any other error.
 * execFileSync throws on any non-zero exit, so every case but 0 arrives as a caught error. */
function runAllowingFindingsExit(
  command: string,
  args: string[],
  cacheDir: string,
  rootDir: string,
): string {
  try {
    return execFileSync(command, args, {
      encoding: "utf8",
      // Capture stderr instead of passing osv-scanner's progress log through to the terminal;
      // it is still included in the error below if the scan fails.
      stdio: ["ignore", "pipe", "pipe"],
      // execFileSync's default 1MB maxBuffer is easily exceeded by real monorepo scans (a
      // few thousand packages already produces several MB of JSON) — 200MB comfortably covers
      // even very large dependency trees without risking unbounded memory growth.
      maxBuffer: 200 * 1024 * 1024,
      env: { ...process.env, OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: cacheDir },
    });
  } catch (error) {
    const execError = error as {
      status?: number;
      stdout?: string;
      stderr?: string;
    };
    if (execError.status === 1 && execError.stdout) {
      return execError.stdout;
    }
    if (execError.status === 128) {
      throw new Error(
        `osv-scanner found no lockfile with packages under ${rootDir} (exit 128). Run this from your project or monorepo root, and make sure the lockfile lists your dependencies.`,
      );
    }
    throw new Error(
      `osv-scanner failed (exit ${execError.status ?? "unknown"}): ${execError.stderr?.trim() || String(error)}`,
    );
  }
}
