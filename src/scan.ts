import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { applyOverrides } from "./apply-overrides.js";
import { discoverWorkspaceProjects } from "./discover-workspaces.js";
import { resolveOsvScanner } from "./osv-binary.js";
import { databasePath, HOUR_MS, resolveCacheDir } from "./osv-cache.js";
import { parseNpmLockfileGraph } from "./parse-npm-lockfile.js";
import { parsePnpmLockfileGraph } from "./parse-pnpm-lockfile.js";
import {
  isYarnBerryLockfile,
  parseYarnBerryLockfileGraph,
  parseYarnLockfileGraph,
} from "./parse-yarn-lockfile.js";
import { runOsvScan } from "./run-osv-scan.js";
import type {
  DependencyGraph,
  DependencyGraphEntry,
  MaliciousFinding,
  PackageManager,
  RawMaliciousMatch,
  ScanCoverage,
  ScannedLockfile,
  ScannerConfig,
  ScanReport,
} from "./types.js";
import { TOOL_VERSION } from "./version.js";

const LOCKFILE_PACKAGE_MANAGERS: Record<string, PackageManager> = {
  "package-lock.json": "npm",
  "yarn.lock": "yarn",
  "pnpm-lock.yaml": "pnpm",
};

export function detectPackageManager(
  lockfilePath: string,
): PackageManager | undefined {
  return LOCKFILE_PACKAGE_MANAGERS[path.basename(lockfilePath)];
}

/** Keyed by workspace project path relative to the lockfile's own directory ("." for the root
 * project). A single-package repo always comes back as a one-entry map — a monorepo is simply
 * whatever has more than one, so nothing upstream needs to detect "is this a monorepo" as a
 * separate step. */
function loadGraph(
  lockfilePath: string,
  packageManager: PackageManager,
): Map<string, DependencyGraph> {
  const content = readFileSync(lockfilePath, "utf8");
  if (packageManager === "npm") {
    return parseNpmLockfileGraph(content);
  }
  if (packageManager === "pnpm") {
    return parsePnpmLockfileGraph(content);
  }
  if (isYarnBerryLockfile(content)) {
    return parseYarnBerryLockfileGraph(content);
  }
  const projects = discoverWorkspaceProjects(path.dirname(lockfilePath));
  return parseYarnLockfileGraph(content, projects);
}

export type RunScanOptions = {
  rootDir: string;
  config: Required<ScannerConfig>;
  /** Download the pinned osv-scanner on first use if it isn't cached (default true). Never
   * happens in offline mode, or when MPS_NO_DOWNLOAD=1 is set. */
  allowDownload?: boolean;
};

function readPackageJsonField(
  dir: string,
  field: "name" | "version",
): string | undefined {
  try {
    const parsed = JSON.parse(
      readFileSync(path.join(dir, "package.json"), "utf8"),
    ) as Record<string, string | undefined>;
    return parsed[field];
  } catch {
    return undefined;
  }
}

/** Prefers the root package.json's own "name" field (works for both a single package and a
 * monorepo's root manifest); falls back to the directory name if there's no package.json or it
 * has no "name" field, rather than failing the whole scan over a cosmetic detail. */
function resolveRepositoryName(rootDir: string): string {
  return readPackageJsonField(rootDir, "name") ?? path.basename(rootDir);
}

/** One version lookup per workspace actually referenced by a finding/suppression, plus the root
 * ("."), so both a monorepo's per-project sections and a single-package repo's own header can
 * show "what version of this did we scan" without a separate workspace-discovery pass. Omits an
 * entry rather than guessing when a project has no version field. */
function resolveProjectVersions(
  rootDir: string,
  workspaces: Iterable<string>,
): Record<string, string> {
  const versions: Record<string, string> = {};
  for (const workspace of new Set([".", ...workspaces])) {
    const dir = workspace === "." ? rootDir : path.join(rootDir, workspace);
    const version = readPackageJsonField(dir, "version");
    if (version) {
      versions[workspace] = version;
    }
  }
  return versions;
}

/** A clean result is only as good as the advisory data behind it: refuse to vouch for a scan
 * against a missing or outdated database instead of passing it silently. */
function requireFreshDatabase(
  updatedAt: Date | undefined,
  maxAgeHours: number,
): Date {
  if (!updatedAt) {
    throw new Error(
      `No OSV advisory database found at ${databasePath(resolveCacheDir())}, so the scan can't be trusted. Run once without --offline to download it.`,
    );
  }
  const ageMs = Date.now() - updatedAt.getTime();
  if (ageMs > maxAgeHours * HOUR_MS) {
    throw new Error(
      `The OSV advisory database is ${Math.floor(ageMs / HOUR_MS)} hours old (last updated ${updatedAt.toISOString()}), older than the ${maxAgeHours}-hour limit. Run without --offline to refresh it, or raise --max-db-age-hours.`,
    );
  }
  return updatedAt;
}

function toCoverage(
  rootDir: string,
  lockfiles: readonly ScannedLockfile[],
  databaseUpdatedAt: Date,
): ScanCoverage {
  return {
    packageCount: lockfiles.reduce((sum, l) => sum + l.packageCount, 0),
    databaseUpdatedAt: databaseUpdatedAt.toISOString(),
    lockfiles: lockfiles.map((l) => ({
      path: path.relative(rootDir, l.path),
      packageCount: l.packageCount,
    })),
  };
}

/** One osv-scanner pass over the whole rootDir, then per-lockfile graph enrichment
 * (direct/transitive/depth/path), then override filtering. Graphs are built once per
 * lockfile and reused across all matches found in it. */
export async function runScan(options: RunScanOptions): Promise<ScanReport> {
  const { config } = options;
  if (!existsSync(options.rootDir)) {
    throw new Error(`Directory not found: ${options.rootDir}`);
  }
  const scanner = await resolveOsvScanner(
    config.offline
      ? {
          allowDownload: false,
          noDownloadReason:
            'offline mode is on (--offline or "offline": true in the config)',
        }
      : { allowDownload: options.allowDownload ?? true },
  );
  const { matches, lockfiles, databaseUpdatedAt } = runOsvScan({
    rootDir: options.rootDir,
    scannerPath: scanner.path,
    // Refresh early enough that an online scan never trips its own age limit.
    cacheTtlHours: Math.min(config.cacheTtlHours, config.maxDatabaseAgeHours),
    offline: config.offline,
  });

  const coverage = toCoverage(
    options.rootDir,
    lockfiles,
    requireFreshDatabase(databaseUpdatedAt, config.maxDatabaseAgeHours),
  );
  if (coverage.packageCount === 0) {
    throw new Error(
      `osv-scanner checked 0 packages under ${options.rootDir}, so this can't be reported as a clean result. Make sure your lockfile is present and lists your dependencies.`,
    );
  }

  const graphCache = new Map<string, Map<string, DependencyGraph>>();
  const findings: MaliciousFinding[] = [];

  for (const match of matches) {
    const packageManager = detectPackageManager(match.lockfilePath);
    // Only an explicitly excluded manager may skip a match. A lockfile type without a graph
    // parser is still reported (without graph details) — never silently dropped.
    if (packageManager && !config.packageManagers.includes(packageManager)) {
      continue;
    }

    let projectGraphs = graphCache.get(match.lockfilePath);
    if (!projectGraphs) {
      projectGraphs = packageManager
        ? loadGraph(match.lockfilePath, packageManager)
        : new Map();
      graphCache.set(match.lockfilePath, projectGraphs);
    }

    findings.push(
      ...toFindings(
        match,
        packageManager ?? "unknown",
        options.rootDir,
        projectGraphs,
      ),
    );
  }

  const { active, suppressed } = applyOverrides(findings, config.overrides);

  const referencedWorkspaces = [
    ...active.map((f) => f.workspace),
    ...suppressed.map((s) => s.finding.workspace),
  ];
  return {
    generatedAt: new Date().toISOString(),
    toolVersion: TOOL_VERSION,
    osvScanner: { version: scanner.version, source: scanner.source },
    repository: resolveRepositoryName(options.rootDir),
    projectVersions: resolveProjectVersions(
      options.rootDir,
      referencedWorkspaces,
    ),
    coverage,
    findings: active,
    suppressed,
  };
}

/** A malicious dependency can be used by several workspace projects at once — each is an
 * independently actionable finding (project A's team needs to know just as much as project B's),
 * so one match fans out into one MaliciousFinding per project whose graph actually uses it. If no
 * project's graph resolved the edge (e.g. an optional/peer-only edge our resolver doesn't walk),
 * it's still reported once, as dependencyType "unknown", rather than silently dropped. */
export function toFindings(
  match: RawMaliciousMatch,
  packageManager: MaliciousFinding["packageManager"],
  rootDir: string,
  projectGraphs: Map<string, DependencyGraph>,
): MaliciousFinding[] {
  const lockfileWorkspace =
    path.relative(rootDir, path.dirname(match.lockfilePath)) || ".";
  const key = `${match.dependency}@${match.version}`;

  const hits: MaliciousFinding[] = [];
  for (const [projectPath, graph] of projectGraphs) {
    const entry = graph.get(key);
    if (entry) {
      hits.push(
        buildFinding(
          match,
          packageManager,
          joinWorkspace(lockfileWorkspace, projectPath),
          entry,
        ),
      );
    }
  }
  if (hits.length > 0) {
    return hits;
  }
  return [buildFinding(match, packageManager, lockfileWorkspace, undefined)];
}

function joinWorkspace(lockfileWorkspace: string, projectPath: string): string {
  if (projectPath === ".") {
    return lockfileWorkspace;
  }
  return lockfileWorkspace === "."
    ? projectPath
    : path.join(lockfileWorkspace, projectPath);
}

function buildFinding(
  match: RawMaliciousMatch,
  packageManager: MaliciousFinding["packageManager"],
  workspace: string,
  graphEntry: DependencyGraphEntry | undefined,
): MaliciousFinding {
  return {
    advisoryId: match.advisoryId,
    reason: match.reason,
    advisoryUrl: match.advisoryUrl,
    dependency: match.dependency,
    version: match.version,
    dependencyType: graphEntry?.dependencyType ?? "unknown",
    depth: graphEntry?.depth,
    path: graphEntry?.path,
    packageManager,
    workspace,
  };
}
