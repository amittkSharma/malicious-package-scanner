import type { RawMaliciousMatch, ScannedLockfile } from "./types.js";

const MALICIOUS_ID_PREFIX = "MAL-";

/** osv-scanner's `scan source --format json` shape (fields we actually read — the real output
 * carries much more per vulnerability, e.g. full `affected` ranges/evidence, that this rule has
 * no use for). Verified against a real `osv-scanner` v2.6.0 run, not guessed from docs. */
type OsvScanOutput = {
  results: {
    source?: { path?: string };
    packages?: {
      package?: { name?: string; version?: string };
      vulnerabilities?: {
        id?: string;
        summary?: string;
      }[];
    }[];
  }[];
};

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
export function parseOsvOutput(rawJson: string): OsvScanResult {
  const parsed = parseScanOutput(rawJson);
  const matches: RawMaliciousMatch[] = [];
  const lockfiles: ScannedLockfile[] = [];

  for (const result of parsed.results) {
    const lockfilePath = result.source?.path ?? "";
    lockfiles.push({
      path: lockfilePath,
      packageCount: result.packages?.length ?? 0,
    });
    for (const pkg of result.packages ?? []) {
      const dependency = pkg.package?.name;
      const version = pkg.package?.version;
      if (!dependency || !version) {
        continue;
      }
      for (const vuln of pkg.vulnerabilities ?? []) {
        if (!vuln.id?.startsWith(MALICIOUS_ID_PREFIX)) {
          continue;
        }
        matches.push({
          advisoryId: vuln.id,
          reason:
            vuln.summary ?? "Known-malicious package (no summary provided)",
          advisoryUrl: `https://osv.dev/vulnerability/${vuln.id}`,
          dependency,
          version,
          lockfilePath,
        });
      }
    }
  }

  return { matches, lockfiles };
}

/** A format this tool doesn't understand must never be read as "no findings". */
function parseScanOutput(rawJson: string): OsvScanOutput {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error(
      `Unexpected osv-scanner output: not JSON (starts with ${JSON.stringify(rawJson.slice(0, 80))}).`,
    );
  }
  if (!Array.isArray((parsed as Partial<OsvScanOutput> | null)?.results)) {
    throw new Error(
      `Unexpected osv-scanner output: no "results" list. Is this a supported osv-scanner version?`,
    );
  }
  return parsed as OsvScanOutput;
}
