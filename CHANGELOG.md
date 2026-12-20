# Changelog

## 1.0.0 (unreleased)

### ⚠ BREAKING CHANGES

* The package is renamed from `malicious-package-scanner` to `@amittksharma/malicious-package-scanner`. The command (`malicious-package-scanner`) and config file name are unchanged; only install commands and `npx` calls need the scoped name.
* Overrides are keyed by advisory ID and need a `reason` and an `expiresAt` date at most 180 days away. Name-based overrides are rejected.
* The config file is validated strictly: unknown keys, wrong types and invalid dates stop the scan.
* The `packageManagers` config key is removed. Every lockfile is always checked.
* The default output is a text summary instead of JSON. Use `--format json` for scripts.
* Advisory data refreshes every 4 hours (was 24), and a scan fails when the data is older than 72 hours (`--max-db-age-hours`).
* Installing runs no scripts. The pinned osv-scanner is downloaded on the first scan instead, and an `osv-scanner` on `PATH` is no longer used; set `OSV_SCANNER_PATH` to use your own. The old `~/.cache/malicious-package-scanner/bin/` folder is no longer used and can be deleted.
* Reports no longer look up publisher details on the npm registry or show licenses.
* The Node.js API exports only `runScan`, `loadConfig`, the four renderers and the report types.

### Features

* osv-scanner is pinned to one release and checked against SHA-256 hashes taken from its signed release provenance, on download and before every scan.
* `MPS_CACHE_DIR`, `MPS_OSV_MIRROR`, `MPS_NO_DOWNLOAD` / `--no-download`, and proxy support via `HTTPS_PROXY` with `NODE_USE_ENV_PROXY=1`.
* Yarn 2+ lockfiles: findings name the project and the dependency path, as for npm, pnpm and Yarn 1.
* Every report states what was checked (packages, lockfiles, advisory data date) and which osv-scanner ran.
* "What to do now" response steps in every report with findings, and an explanation when a dependency's type is unknown.
* Exit code `3` when the scan engine is unavailable; `--version`; `--no-overrides`.
* Published with npm provenance.

### Bug Fixes

* A scan that checked no packages, or used missing or outdated advisory data, now fails instead of reporting a clean result.
* Findings from lockfiles without a dependency graph are reported instead of dropped.
* Markdown and HTML reports escape all package and advisory data, and only link `https://` URLs.
* osv-scanner's own log no longer appears in the terminal; the scanner announces advisory data downloads itself.
* Report files end with a newline.
