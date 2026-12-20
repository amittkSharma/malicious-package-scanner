import {
  buildDependencyGraph,
  projectDependencies,
  toSpecs,
} from "./dependency-graph.js";
import type { DependencyGraph } from "./types.js";

type NpmPackageEntry = {
  name?: string;
  version?: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
};

type NpmLockfileV3 = {
  packages?: Record<string, NpmPackageEntry>;
};

/** npm's resolution rule: the nearest node_modules wins. Starting at the requiring package's
 * own node_modules, walk up one level at a time to the project root. Hoisting means physical
 * nesting doesn't match logical depth, so the walk has to be replayed. */
function resolveNearest(
  packages: Record<string, NpmPackageEntry>,
  fromKey: string,
  name: string,
): string | undefined {
  let prefix = fromKey;
  for (;;) {
    const candidate =
      prefix === "" ? `node_modules/${name}` : `${prefix}/node_modules/${name}`;
    if (packages[candidate]) {
      return candidate;
    }
    if (prefix === "") {
      return undefined;
    }
    const idx = prefix.lastIndexOf("/node_modules/");
    prefix = idx === -1 ? "" : prefix.slice(0, idx);
  }
}

/** Workspace projects are the `packages` keys outside node_modules (e.g. "packages/foo"); the
 * root project's key is "". */
function listProjectKeys(packages: Record<string, NpmPackageEntry>): string[] {
  return [
    "",
    ...Object.keys(packages).filter(
      (key) => key !== "" && !key.startsWith("node_modules/"),
    ),
  ];
}

export function parseNpmLockfileGraph(
  lockfileJson: string,
): Map<string, DependencyGraph> {
  const data = JSON.parse(lockfileJson) as NpmLockfileV3;
  const packages = data.packages ?? {};

  const graphs = new Map<string, DependencyGraph>();
  for (const projectKey of listProjectKeys(packages)) {
    const graph = buildDependencyGraph({
      rootDependencies: () =>
        toSpecs(projectDependencies(packages[projectKey] ?? {})),
      // npm's nearest-node_modules-wins physical layout already guarantees the copy found is the
      // one satisfying this specific edge, so the requested range itself is unused here. A root
      // fromKey ("") always means "start from this project", not necessarily the repo root.
      resolve: (fromKey, name) =>
        resolveNearest(packages, fromKey === "" ? projectKey : fromKey, name),
      getNode: (key) => {
        const pkg = packages[key];
        if (!pkg) {
          return undefined;
        }
        const name =
          pkg.name ??
          key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length);
        return {
          name,
          version: pkg.version ?? "",
          dependencies: toSpecs({
            ...pkg.dependencies,
            ...pkg.optionalDependencies,
          }),
        };
      },
    });
    graphs.set(projectKey === "" ? "." : projectKey, graph);
  }
  return graphs;
}
