import type { WorkspaceProject } from "./discover-workspaces.js";
import type { DependencyGraph } from "./types.js";
/** Yarn 2+ ("Berry") lockfiles are YAML and start with a `__metadata` entry; classic v1 ones aren't. */
export declare function isYarnBerryLockfile(content: string): boolean;
/** yarn.lock is one flat descriptor map shared by every workspace project — there's no
 * per-project resolution rule to vary, only which package.json's own dependencies to start the
 * walk from. `projects` is every workspace project's own package.json content (root included,
 * as "."), discovered separately since yarn.lock itself carries no workspace information. */
export declare function parseYarnLockfileGraph(yarnLockContent: string, projects: WorkspaceProject[]): Map<string, DependencyGraph>;
/** Yarn 2+ yarn.lock maps "descriptor, descriptor" keys (e.g. "a@npm:^1.0.0") to one resolved
 * package, and stores each dependency as the same kind of descriptor, so an edge is an exact key
 * lookup. Unlike classic yarn.lock it lists every workspace project ("name@workspace:path"), so
 * no package.json is read. The reported name comes from `resolution`, so an alias
 * ("cm@npm:concat-map@0.0.1") is reported as the package actually installed, which is the name
 * osv-scanner matches. Optional dependencies are listed under `dependencies` too. */
export declare function parseYarnBerryLockfileGraph(yarnLockContent: string): Map<string, DependencyGraph>;
