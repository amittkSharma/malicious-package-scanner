import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";

export type WorkspaceProject = { path: string; packageJsonContent: string };

type WorkspacesField = string[] | { packages?: string[] } | undefined;

/** Expands package.json "workspaces" into project directories.
 * ponytail: exact paths and one-level globs ("packages/*") only; "**" and "!" patterns aren't
 * expanded. Add them if a real Yarn 1 workspace needs them. */
function expandWorkspaceGlobs(rootDir: string, patterns: string[]): string[] {
  const projectPaths: string[] = [];
  for (const pattern of patterns) {
    if (!pattern.endsWith("/*")) {
      if (existsSync(path.join(rootDir, pattern, "package.json"))) {
        projectPaths.push(pattern);
      }
      continue;
    }
    const parent = pattern.slice(0, -2);
    const parentDir = path.join(rootDir, parent);
    if (!existsSync(parentDir)) {
      continue;
    }
    for (const entry of readdirSync(parentDir, { withFileTypes: true })) {
      if (
        entry.isDirectory() &&
        existsSync(path.join(parentDir, entry.name, "package.json"))
      ) {
        projectPaths.push(`${parent}/${entry.name}`);
      }
    }
  }
  return projectPaths;
}

/** Every project's package.json for a classic (v1) yarn.lock, which doesn't list workspace
 * projects itself. npm, pnpm and Yarn 2+ lockfiles do, so they don't need this. */
export function discoverWorkspaceProjects(rootDir: string): WorkspaceProject[] {
  const rootPackageJsonContent = readFileSync(
    path.join(rootDir, "package.json"),
    "utf8",
  );
  const projects: WorkspaceProject[] = [
    { path: ".", packageJsonContent: rootPackageJsonContent },
  ];

  const pkg = JSON.parse(rootPackageJsonContent) as {
    workspaces?: WorkspacesField;
  };
  const patterns = Array.isArray(pkg.workspaces)
    ? pkg.workspaces
    : (pkg.workspaces?.packages ?? []);

  for (const projectPath of expandWorkspaceGlobs(rootDir, patterns)) {
    projects.push({
      path: projectPath,
      packageJsonContent: readFileSync(
        path.join(rootDir, projectPath, "package.json"),
        "utf8",
      ),
    });
  }
  return projects;
}
