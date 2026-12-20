import type { DependencyGraph } from "./types.js";

export type DependencySpec = { name: string; range: string };

export type DependencyFields<T> = {
  dependencies?: Record<string, T>;
  devDependencies?: Record<string, T>;
  optionalDependencies?: Record<string, T>;
};

/** A project's own direct dependencies: regular, dev and optional. */
export function projectDependencies<T>(
  project: DependencyFields<T>,
): Record<string, T> {
  return {
    ...project.dependencies,
    ...project.devDependencies,
    ...project.optionalDependencies,
  };
}

export function toSpecs(
  dependencies: Record<string, string> = {},
): DependencySpec[] {
  return Object.entries(dependencies).map(([name, range]) => ({ name, range }));
}

/** Splits a lockfile key of the form "name@rest" (a yarn descriptor "name@range", or a pnpm
 * snapshot key "name@version(...)") into its name and everything after the separator. Scoped
 * package names ("@scope/name") contain their own leading "@", so the separator is the *second*
 * "@" for those, not the first. */
export function splitAtNameSeparator(key: string): {
  name: string;
  rest: string;
} {
  const separator = key.startsWith("@")
    ? key.indexOf("@", 1)
    : key.indexOf("@");
  return { name: key.slice(0, separator), rest: key.slice(separator + 1) };
}

/** Package-manager-specific adapter over a parsed lockfile. `resolve` must implement that
 * manager's own module-resolution rule — the BFS in buildDependencyGraph is otherwise identical
 * for npm, yarn, and pnpm. `range` is passed through for managers (yarn, pnpm) whose lockfile has
 * no physical node_modules layout to disambiguate conflicting versions by; npm's adapter ignores
 * it since nearest-node_modules-wins already encodes that. */
export type LockfileAdapter = {
  rootDependencies(): DependencySpec[];
  /** `fromKey` is "" for the root project itself. Returns the adapter's internal key for the
   * resolved install, or undefined if `name` isn't installed (e.g. an unmet optional peer). */
  resolve(fromKey: string, name: string, range: string): string | undefined;
  getNode(key: string):
    | {
        name: string;
        version: string;
        dependencies: DependencySpec[];
      }
    | undefined;
};

/** BFS from the root's direct dependencies outward. BFS (not DFS) guarantees the first time we
 * reach a given install location is via its shortest path — so depth/path always reflect the
 * shallowest route, which is the one worth reporting.
 *
 * `visitedKeys` (not visited names) is what prevents infinite loops on circular dependencies:
 * each physical install location is only ever expanded once, regardless of how many times it's
 * required. The output is keyed by name@version instead, since the same package can be
 * installed at multiple versions/locations in one tree and each is a distinct finding. */
export function buildDependencyGraph(
  adapter: LockfileAdapter,
): DependencyGraph {
  const visitedKeys = new Set<string>();
  const result: DependencyGraph = new Map();
  const queue: Array<{ key: string; depth: number; path: string[] }> = [];

  for (const { name, range } of adapter.rootDependencies()) {
    const key = adapter.resolve("", name, range);
    if (!key || visitedKeys.has(key)) {
      continue;
    }
    visitedKeys.add(key);
    queue.push({ key, depth: 1, path: [name] });
  }

  let cursor = 0;
  while (cursor < queue.length) {
    const entry = queue[cursor++];
    const node = adapter.getNode(entry.key);
    if (!node) {
      continue;
    }

    const dependencyType = entry.depth === 1 ? "direct" : "transitive";
    const id = `${node.name}@${node.version}`;
    if (!result.has(id)) {
      result.set(id, {
        dependencyType,
        depth: dependencyType === "transitive" ? entry.depth : undefined,
        path: entry.path,
      });
    }

    for (const dep of node.dependencies) {
      const childKey = adapter.resolve(entry.key, dep.name, dep.range);
      if (!childKey || visitedKeys.has(childKey)) {
        continue;
      }
      visitedKeys.add(childKey);
      queue.push({
        key: childKey,
        depth: entry.depth + 1,
        path: [...entry.path, dep.name],
      });
    }
  }

  return result;
}
