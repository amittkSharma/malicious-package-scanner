import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { loadConfig } from "../dist/config.js";

test("loadConfig: missing file returns defaults", () => {
  const config = loadConfig(
    path.join(tmpdir(), "malicious-package-scanner-no-such-config.json"),
  );
  assert.deepEqual(config, {
    packageManagers: ["npm", "yarn", "pnpm"],
    overrides: [],
    cacheTtlHours: 24,
    offline: false,
  });
});

test("loadConfig: malformed JSON throws with the file path included", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "config-test-"));
  const configPath = path.join(dir, "malicious-package-scanner.config.json");
  writeFileSync(configPath, "{ not valid json");

  assert.throws(
    () => loadConfig(configPath),
    new RegExp(
      `Failed to parse config file at ${configPath.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`,
    ),
  );
});

function writeConfig(config) {
  const dir = mkdtempSync(path.join(tmpdir(), "config-test-"));
  const configPath = path.join(dir, "malicious-package-scanner.config.json");
  writeFileSync(configPath, JSON.stringify(config));
  return configPath;
}

const VALID_OVERRIDE = {
  name: "evil-lib",
  version: "1.2.3",
  reason: "Reviewed by security team",
  expiresAt: "2026-12-31",
};

test("loadConfig: a fully specified valid config loads unchanged", () => {
  const config = {
    packageManagers: ["npm"],
    overrides: [VALID_OVERRIDE],
    cacheTtlHours: 6,
    offline: true,
  };
  assert.deepEqual(loadConfig(writeConfig(config)), config);
});

for (const [description, config, expectedError] of [
  [
    "an unparseable expiresAt",
    { overrides: [{ ...VALID_OVERRIDE, expiresAt: "31-12-2026" }] },
    /overrides\[0\]: "expiresAt"/,
  ],
  [
    "an impossible calendar date as expiresAt",
    { overrides: [{ ...VALID_OVERRIDE, expiresAt: "2026-02-31" }] },
    /overrides\[0\]: "expiresAt"/,
  ],
  [
    "an override without a reason",
    { overrides: [{ name: "evil-lib" }] },
    /overrides\[0\]: "reason"/,
  ],
  [
    "a misspelled override key",
    { overrides: [{ ...VALID_OVERRIDE, expiresat: "2026-12-31" }] },
    /overrides\[0\]: unknown key "expiresat"/,
  ],
  ["a misspelled top-level key", { overide: [] }, /unknown key "overide"/],
  [
    "an unknown package manager",
    { packageManagers: ["bun"] },
    /"packageManagers"/,
  ],
  [
    "an empty packageManagers list",
    { packageManagers: [] },
    /"packageManagers"/,
  ],
  ["a non-positive cacheTtlHours", { cacheTtlHours: -1 }, /"cacheTtlHours"/],
  ["a non-boolean offline", { offline: "yes" }, /"offline"/],
  ["a non-object config", [], /expected a JSON object/],
]) {
  test(`loadConfig: rejects ${description}`, () => {
    const configPath = writeConfig(config);
    assert.throws(
      () => loadConfig(configPath),
      (error) => {
        assert.match(error.message, /^Invalid config file at /);
        assert.match(error.message, expectedError);
        return true;
      },
    );
  });
}
