import type { ScanReport } from "./types.js";
/** "203 packages in 1 lockfile": what was actually checked, so a clean result can be told
 * apart from a scan that covered nothing. */
export declare function formatCoverage(report: ScanReport): string;
/** Default CLI output: a short summary a person can act on, with the same facts as the other
 * formats. */
export declare function renderText(report: ScanReport): string;
/** JSON is the source of truth other tooling (CI gates, dashboards) consumes — render the
 * report as-is, no reshaping. */
export declare function renderJson(report: ScanReport): string;
export declare function renderMarkdown(report: ScanReport): string;
export declare function renderHtml(report: ScanReport): string;
