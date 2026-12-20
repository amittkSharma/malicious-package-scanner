import { type OsvScanResult } from "./parse-osv-output.js";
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
export declare function runOsvScan(options: RunOsvScanOptions): RunOsvScanResult;
