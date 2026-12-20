import { type OsvScannerPin } from "./osv-pins.js";
import type { ScanReport } from "./types.js";
/** Distinct from other failures so the CLI can exit with its own code (3): the scan never ran,
 * which callers may want to handle differently from a scan error. */
export declare class ScannerUnavailableError extends Error {
}
export type OsvScanner = ScanReport["osvScanner"] & {
    path: string;
};
export type ResolveOsvScannerOptions = {
    allowDownload: boolean;
    /** Completes "It can't be downloaded because …" when allowDownload is false. */
    noDownloadReason?: string;
    /** The rest default to the real environment and pins; tests substitute them. */
    env?: NodeJS.ProcessEnv;
    platformKey?: string;
    version?: string;
    pins?: Readonly<Record<string, OsvScannerPin>>;
};
/** Decides which osv-scanner binary runs. Only two kinds of binary are ever executed, both by
 * absolute path:
 *   1. OSV_SCANNER_PATH — the user's explicit choice, version-checked (not hash-checked: the user
 *      vouches for it, and reports say so).
 *   2. This tool's own copy of the pinned release, whose SHA-256 is checked against the hash pinned
 *      in osv-pins.ts on every run, and which is downloaded (and checked) on first use.
 * An osv-scanner on PATH is deliberately ignored: which binary that is depends on the machine
 * (and on Windows can be one planted in the scanned directory). */
export declare function resolveOsvScanner(options: ResolveOsvScannerOptions): Promise<OsvScanner>;
/** Downloads url and installs it at destination only if its SHA-256 equals expectedSha256.
 * Written to a temporary file in the same directory and renamed into place, so destination is
 * either absent or complete — never a partial binary. */
export declare function downloadVerified(url: string, expectedSha256: string, destination: string): Promise<void>;
