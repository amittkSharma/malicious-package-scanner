import assert from "node:assert/strict";
import { test } from "node:test";
import { applyOverrides } from "../dist/apply-overrides.js";

const baseFinding = {
  advisoryId: "MAL-2026-0001",
  reason: "Malicious code in postinstall script",
  advisoryUrl: "https://osv.dev/vulnerability/MAL-2026-0001",
  dependency: "evil-lib",
  version: "1.2.3",
  dependencyType: "transitive",
  depth: 4,
  path: ["app", "middle", "evil-lib"],
  packageManager: "npm",
  workspace: "apps/shop",
};

const NOW = new Date("2026-09-26");

function override(fields = {}) {
  return {
    advisoryId: "MAL-2026-0001",
    reason: "Reviewed by security team, confirmed false positive",
    expiresAt: "2026-12-31",
    ...fields,
  };
}

test("no overrides: finding stays active", () => {
  const { active, suppressed } = applyOverrides([baseFinding], [], NOW);
  assert.equal(active.length, 1);
  assert.equal(suppressed.length, 0);
});

test("override for the finding's advisory suppresses it", () => {
  const accepted = override();
  const { active, suppressed } = applyOverrides([baseFinding], [accepted], NOW);
  assert.equal(active.length, 0);
  assert.deepEqual(suppressed, [{ finding: baseFinding, override: accepted }]);
});

test("override for one advisory doesn't suppress a different advisory on the same package", () => {
  const newAdvisory = { ...baseFinding, advisoryId: "MAL-2026-0002" };
  const { active, suppressed } = applyOverrides(
    [baseFinding, newAdvisory],
    [override()],
    NOW,
  );
  assert.deepEqual(active, [newAdvisory]);
  assert.equal(suppressed.length, 1);
});

test("expired override no longer suppresses: finding reappears", () => {
  const { active } = applyOverrides(
    [baseFinding],
    [override({ expiresAt: "2026-01-01" })],
    NOW,
  );
  assert.equal(active.length, 1);
});

test("override with an unparseable expiresAt is treated as expired, never as permanent", () => {
  const { active } = applyOverrides(
    [baseFinding],
    [override({ expiresAt: "31-12-2099" })],
    NOW,
  );
  assert.equal(active.length, 1);
});
