import { parse as parseYaml } from "yaml";
import {
  buildDependencyGraph,
  projectDependencies,
  splitAtNameSeparator,
  toSpecs,
} from "./dependency-graph.js";
import type { DependencyGraph } from "./types.js";

type PnpmImporterDep = { specifier: string; version: string };
type PnpmImporter = {
  dependencies?: Record<string, PnpmImporterDep>;
  devDependencies?: Record<string, PnpmImporterDep>;
  optionalDependencies?: Record<string, PnpmImporterDep>;
};
type PnpmSnapshot = {
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
};
type PnpmLockfile = {
  importers?: Record<string, PnpmImporter>;
  snapshots?: Record<string, PnpmSnapshot>;
};

/** pnpm's snapshot keys are "name@version", optionally followed by one or more
 * "(peerName@peerVersion)" suffixes disambiguating which peer-dependency resolution this
 * install satisfies (e.g. "eslint-plugin-react-hooks@4.6.2(eslint@8.57.1)"). The peer suffix is
 * part of the graph key (two peer-resolved instances are genuinely different installs) but
 * stripped for the reported version, since that's what osv-scanner's plain semver output will
 * match against. */
function splitSnapshotKey(key: string): { name: string; plainVersion: string } {
  const { name, rest } = splitAtNameSeparator(key);
  return { name, plainVersion: rest.split("(")[0] };
}

/** pnpm-lock.yaml (v9) stores exact versions on every edge, so a snapshot key is simply
 * `${name}@${version}`. `importers` lists every workspace project by path (root is "."). */
export function parsePnpmLockfileGraph(
  pnpmLockContent: string,
): Map<string, DependencyGraph> {
  const doc = parseYaml(pnpmLockContent) as PnpmLockfile;
  const snapshots = doc.snapshots ?? {};
  const importers = doc.importers ?? {};

  const graphs = new Map<string, DependencyGraph>();
  for (const [projectPath, importer] of Object.entries(importers)) {
    const graph = buildDependencyGraph({
      rootDependencies: () =>
        Object.entries(projectDependencies(importer)).map(([name, dep]) => ({
          name,
          range: dep.version,
        })),
      resolve: (_fromKey, name, range) => {
        const key = `${name}@${range}`;
        return snapshots[key] ? key : undefined;
      },
      getNode: (key) => {
        const snapshot = snapshots[key];
        if (!snapshot) {
          return undefined;
        }
        const { name, plainVersion } = splitSnapshotKey(key);
        return {
          name,
          version: plainVersion,
          dependencies: toSpecs({
            ...snapshot.dependencies,
            ...snapshot.optionalDependencies,
          }),
        };
      },
    });
    graphs.set(projectPath, graph);
  }
  return graphs;
}
