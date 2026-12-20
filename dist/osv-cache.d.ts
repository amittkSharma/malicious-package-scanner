/** Everything this tool caches (the verified osv-scanner binary and the advisory database) lives
 * under one directory: MPS_CACHE_DIR if set, otherwise the platform's per-user cache location. */
export declare function cacheRoot(env?: NodeJS.ProcessEnv): string;
/** We pin osv-scanner's database location ourselves (via OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY)
 * instead of relying on its own default-resolution logic (a Go os.UserCacheDir()/TempDir()
 * fallback chain) — reimplementing that resolution here just to find the same file would be
 * fragile, platform-specific duplication for no benefit. Pinning it means our TTL check always
 * knows exactly where to look. */
export declare function resolveCacheDir(): string;
export declare const HOUR_MS: number;
/** Verified against a real osv-scanner v2.6.0 run — it nests its own internal "osv-scalibr"
 * component name under whatever directory we hand it, so the real path is one level deeper than
 * the directory we pass in. */
export declare function databasePath(cacheDir: string): string;
/** When the advisory database was last downloaded, or undefined if there is none. */
export declare function databaseUpdatedAt(cacheDir: string): Date | undefined;
/** osv-scanner has no built-in TTL/freshness concept — it downloads once, on request, and
 * otherwise trusts whatever's cached. Freshness is a policy this tool owns, not something
 * osv-scanner tracks for us. */
export declare function isCacheStale(cacheDir: string, ttlHours: number): boolean;
