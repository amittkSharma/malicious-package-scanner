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
  osvScanner: { version: string; source: "pinned" | "OSV_SCANNER_PATH" };
  /** Root package.json "name", or the directory name if there is none. */
  repository: string;
  /** package.json "version" of the root (".") and of each project with a finding or
   * suppression, keyed by workspace path. Projects without a version are left out. */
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

/** A MAL- match as osv-scanner reports it. osv-scanner doesn't say whether a package is direct
 * or transitive, so the lockfile graph adds that afterwards. */
export type RawMaliciousMatch = {
  advisoryId: string;
  reason: string;
  advisoryUrl: string;
  dependency: string;
  version: string;
  /** Path to the lockfile osv-scanner matched this against, as reported in its own output. */
  lockfilePath: string;
};

/** How one installed package is reached from a project; copied onto its MaliciousFinding. */
export type DependencyGraphEntry = {
  dependencyType: "direct" | "transitive";
  /** Present only when dependencyType is "transitive". */
  depth?: number;
  /** Full chain of package names from the direct dependency down to this one, inclusive. */
  path: string[];
};

/** Keyed by `${name}@${version}`: one package can be installed at several versions, each with
 * its own depth and path. */
export type DependencyGraph = Map<string, DependencyGraphEntry>;

export type ScannerConfig = {
  overrides?: MaliciousPackageOverride[];
  /** Hours before the local OSV database cache is considered stale and refreshed. */
  cacheTtlHours?: number;
  /** Fail the scan when the advisory database is older than this (e.g. with offline). */
  maxDatabaseAgeHours?: number;
  /** Never attempt a network refresh — scan against whatever is already cached. */
  offline?: boolean;
};
