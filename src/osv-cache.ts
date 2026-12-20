import { statSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";

/** npm, yarn and pnpm all install from the npm registry, so one OSV "npm" database covers them. */
const OSV_ECOSYSTEM = "npm";

/** Everything this tool caches (the verified osv-scanner binary and the advisory database) lives
 * under one directory: MPS_CACHE_DIR if set, otherwise the platform's per-user cache location. */
export function cacheRoot(env: NodeJS.ProcessEnv = process.env): string {
  if (env.MPS_CACHE_DIR) {
    return path.resolve(env.MPS_CACHE_DIR);
  }
  const base =
    process.platform === "win32"
      ? (env.LOCALAPPDATA ?? path.join(homedir(), "AppData", "Local"))
      : (env.XDG_CACHE_HOME ?? path.join(homedir(), ".cache"));
  return path.join(base, "malicious-package-scanner");
}

/** Where osv-scanner is told to keep its database (OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY), so the
 * freshness check knows exactly which file to look at. */
export function resolveCacheDir(): string {
  return path.join(cacheRoot(), "osv-db");
}

export const HOUR_MS = 60 * 60 * 1000;

/** osv-scanner 2.x stores the database under "osv-scalibr/<ecosystem>/" inside that directory. */
export function databasePath(cacheDir: string): string {
  return path.join(cacheDir, "osv-scalibr", OSV_ECOSYSTEM, "all.zip");
}

/** When the advisory database was last downloaded, or undefined if there is none. */
export function databaseUpdatedAt(cacheDir: string): Date | undefined {
  try {
    return statSync(databasePath(cacheDir)).mtime;
  } catch {
    return undefined;
  }
}

/** osv-scanner never refreshes its database on its own, so this tool decides when it is stale. */
export function isCacheStale(cacheDir: string, ttlHours: number): boolean {
  const updatedAt = databaseUpdatedAt(cacheDir);
  return !updatedAt || Date.now() - updatedAt.getTime() > ttlHours * HOUR_MS;
}
