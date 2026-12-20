import assert from "node:assert/strict";
import { test } from "node:test";
import { OSV_SCANNER_PINS, OSV_SCANNER_VERSION } from "../dist/osv-pins.js";

test("osv-pins: a pinned semver version and a SHA-256 for every supported platform", () => {
  assert.match(OSV_SCANNER_VERSION, /^\d+\.\d+\.\d+$/);
  assert.deepEqual(Object.keys(OSV_SCANNER_PINS).sort(), [
    "darwin-arm64",
    "darwin-x64",
    "linux-arm64",
    "linux-x64",
    "win32-arm64",
    "win32-x64",
  ]);
  for (const [platform, { asset, sha256 }] of Object.entries(
    OSV_SCANNER_PINS,
  )) {
    assert.match(sha256, /^[0-9a-f]{64}$/, platform);
    assert.match(
      asset,
      /^osv-scanner_(darwin|linux|windows)_(amd64|arm64)(\.exe)?$/,
    );
    assert.equal(
      asset.endsWith(".exe"),
      platform.startsWith("win32"),
      platform,
    );
  }
});
