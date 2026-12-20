import type { RawMaliciousMatch, ScannedLockfile } from "./types.js";
export type OsvScanResult = {
    matches: RawMaliciousMatch[];
    /** Every source osv-scanner checked, with its absolute path as osv-scanner reported it. Only
     * complete when osv-scanner ran with --all-packages; otherwise clean sources are omitted. */
    lockfiles: ScannedLockfile[];
};
/** osv-scanner reports every advisory type (CVE/GHSA/RUSTSEC/MAL-) undifferentiated in the same
 * `vulnerabilities` array — it does not flag known-malicious packages distinctly. This rule only
 * cares about the MAL- ones; anything else is a regular vulnerability finding, out of scope
 * here. */
export declare function parseOsvOutput(rawJson: string): OsvScanResult;
