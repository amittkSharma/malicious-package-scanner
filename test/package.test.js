import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

const ROOT = path.join(import.meta.dirname, "..");
const pkg = JSON.parse(readFileSync(path.join(ROOT, "package.json"), "utf8"));

test("package: no install-time scripts, so installing never runs code or touches the network", () => {
  for (const hook of ["preinstall", "install", "postinstall", "prepare"]) {
    assert.equal(pkg.scripts?.[hook], undefined, hook);
  }
});

test("package: ships only the build output, README and LICENSE", () => {
  const result = spawnSync(
    "npm",
    ["pack", "--dry-run", "--json", "--ignore-scripts"],
    { cwd: ROOT, encoding: "utf8", shell: process.platform === "win32" },
  );
  assert.equal(result.status, 0, result.stderr);
  const files = JSON.parse(result.stdout)[0].files.map((f) => f.path);
  const unexpected = files.filter(
    (file) =>
      !file.startsWith("dist/") &&
      !["README.md", "LICENSE", "package.json"].includes(file),
  );
  assert.deepEqual(unexpected, []);
});
