export type PackageManager = "npm" | "yarn" | "pnpm";
/** One package flagged as matching an OSV.dev MAL- (known-malicious) advisory. Depth/path are
 * unbounded — the whole point of walking transitive dependencies is catching compromises buried
 * deep in the tree, so nothing here truncates by depth. */
export type MaliciousFinding = {
    /** OSV advisory id, e.g. "MAL-2026-6486". */
    advisoryId: string;
    /** OSV advisory summary — the human-readable reason this was flagged. */
    reason: string;
    advisoryUrl: string;
    dependency: string;
    version: string;
    /** "unknown" when no lockfile graph resolved this package (e.g. a lockfile type with no graph
     * parser), rather than guessing and pointing triage at the wrong place. */
    dependencyType: "direct" | "transitive" | "unknown";
    /** Present only when dependencyType is "transitive". Number of hops from a direct dependency. */
    depth?: number;
    /** Full chain of package names from the direct dependency down to this one, inclusive. */
    path?: string[];
    /** "unknown" for a lockfile osv-scanner understands but this tool has no graph parser for —
     * the finding is still reported, just without graph details. */
    packageManager: PackageManager | "unknown";
    /** Path (relative to repo root) of the workspace/project this was found in. */
    workspace: string;
};
/** A finding that matched an advisory but was suppressed by a config override. Kept distinct
 * from MaliciousFinding (rather than a "suppressed: boolean" field on it) so reporters can't
 * accidentally render a suppressed match as an active violation by forgetting to check a flag. */
export type SuppressedFinding = {
    finding: MaliciousFinding;
    override: MaliciousPackageOverride;
};
export type ScanReport = {
    generatedAt: string;
    /** Version of this tool that produced the report. */
    toolVersion: string;
    /** The osv-scanner that ran. "pinned": this tool's own download, SHA-256 verified against the
     * hash pinned in the package on every run. "OSV_SCANNER_PATH": the user's binary, checked for
     * a supported version only. */
    osvScanner: {
        version: string;
        source: "pinned" | "OSV_SCANNER_PATH";
    };
    /** Scanned repo's name — from its root package.json "name" field, or the directory's own
     * name if that's missing. Lets a report be identified on its own, without needing the
     * --root path it was generated from. */
    repository: string;
    /** Each project's own package.json "version", keyed by workspace path ("." for the repo
     * root). Only covers the root plus whatever workspace a finding/suppression actually landed
     * in — not every discoverable workspace project. Omits an entry rather than guessing when a
     * project has no version field. */
    projectVersions: Record<string, string>;
    /** What osv-scanner actually checked. Without this, a scan that covered nothing would look
     * identical to a clean one. */
    coverage: ScanCoverage;
    findings: MaliciousFinding[];
    suppressed: SuppressedFinding[];
};
export type ScannedLockfile = {
    /** Relative to the scanned root, so reports don't leak absolute local paths. */
    path: string;
    packageCount: number;
};
export type ScanCoverage = {
    packageCount: number;
    /** ISO timestamp of the OSV advisory database the packages were checked against. */
    databaseUpdatedAt: string;
    lockfiles: ScannedLockfile[];
};
/** Suppresses one reviewed advisory. Keyed by advisory id, not package name, so accepting one
 * advisory never hides a later, unrelated advisory for the same package. `reason` and
 * `expiresAt` are required so every accepted risk is explained and gets revisited. */
export type MaliciousPackageOverride = {
    /** OSV advisory id, e.g. "MAL-2026-6486". */
    advisoryId: string;
    reason: string;
    /** YYYY-MM-DD, at most 180 days ahead. Once passed, the finding reappears. */
    expiresAt: string;
};
/** What the OSV integration produces: a MAL- match with no graph info yet. The lockfile graph
 * walker (npm/yarn/pnpm-specific) fills in dependencyType/depth/path afterwards — osv-
 * scanner's own output has no notion of "direct vs transitive" for these ecosystems. */
export type RawMaliciousMatch = {
    advisoryId: string;
    reason: string;
    advisoryUrl: string;
    dependency: string;
    version: string;
    /** Path to the lockfile osv-scanner matched this against, as reported in its own output. */
    lockfilePath: string;
};
/** Everything a lockfile graph walker knows about one resolved package install, keyed by
 * `${name}@${version}` in a DependencyGraph. Mirrors the matching fields on MaliciousFinding —
 * the CLI enrichment step just copies these over once osv-scanner's flat match list is joined
 * against the graph. */
export type DependencyGraphEntry = {
    dependencyType: "direct" | "transitive";
    /** Present only when dependencyType is "transitive". */
    depth?: number;
    /** Full chain of package names from the direct dependency down to this one, inclusive. */
    path: string[];
};
/** Keyed by `${name}@${version}` — the same package name can appear multiple times in a tree at
 * different versions (dependency conflicts), each with its own depth/path, so name alone can't
 * be the key. */
export type DependencyGraph = Map<string, DependencyGraphEntry>;
export type ScannerConfig = {
    packageManagers?: PackageManager[];
    overrides?: MaliciousPackageOverride[];
    /** Hours before the local OSV database cache is considered stale and refreshed. */
    cacheTtlHours?: number;
    /** Fail the scan when the advisory database is older than this (e.g. with offline). */
    maxDatabaseAgeHours?: number;
    /** Never attempt a network refresh — scan against whatever is already cached. */
    offline?: boolean;
};
