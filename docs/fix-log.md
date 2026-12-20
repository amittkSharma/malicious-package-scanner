# Fix log

Record of audit flaws fixed, by phase. Flaw IDs match the audit report (20 December 2026).

---

## Phase 1: Detection integrity

_Branch: `fix/detection-integrity` · Completed: 20 December 2026_

**Goal:** the scan must never report "clean" when it isn't, and a report must never attack its reader.

**Method:** each flaw got a regression test first, confirmed failing against the old code (18 new tests failed), then the fix. Final state: **90/90 tests pass**, `biome check` clean.

### Flaws fixed

| ID | Severity | Flaw | How it was fixed | Files | Regression tests |
|---|---|---|---|---|---|
| A1 | Critical | `MAL-` matches from a lockfile type without a graph parser (e.g. `npm-shrinkwrap.json`) were silently dropped, so the scan exited 0. | The match loop now skips a match **only** when its package manager is known **and** explicitly excluded in config. An unrecognised lockfile is still reported, with `packageManager: "unknown"` and no graph details. | `src/scan.ts`, `src/types.ts` | `runScan: a MAL- match from a lockfile type without a graph parser is reported, not dropped` |
| A2 | High | An unparseable override `expiresAt` (e.g. `"31-12-2026"`) made the suppression permanent, because `Invalid Date <= now` is `false`. | (1) The config validator rejects any `expiresAt` that isn't a real `YYYY-MM-DD` date, including impossible dates like `2026-02-31`, which `Date.parse` silently rolls over. (2) `applyOverrides`, the function every caller goes through (including library users who skip `loadConfig`), now checks "not after now", so an invalid date counts as **expired**, never as permanent. | `src/config.ts`, `src/apply-overrides.ts` | `override with an unparseable expiresAt is treated as expired, never as permanent`, `loadConfig: rejects an unparseable expiresAt`, `loadConfig: rejects an impossible calendar date as expiresAt` |
| A3 | High | The config file was cast with no validation. A required `reason` wasn't enforced, and a misspelled key (e.g. `expiresat`) was silently ignored. | Hand-written validator (no new dependency) that checks every field's type, requires a non-empty `name` and `reason`, requires a non-empty list of known `packageManagers`, requires `cacheTtlHours` to be finite and > 0, and rejects unknown keys at both levels. Errors name the exact field (e.g. `overrides[0]: "reason" must be a non-empty string`), and the CLI exits 2. | `src/config.ts` | 10 `loadConfig: rejects …` cases, plus `loadConfig: a fully specified valid config loads unchanged` |
| A4 | Critical | A clean report was indistinguishable from a scan that checked nothing. osv-scanner's JSON lists only vulnerable packages by default, so a clean scan returned `results: []`. | (1) osv-scanner now runs with `--all-packages` (confirmed on the real v2.6.0: without it, a clean 203-package scan returns no results at all). (2) `parseOsvOutput` returns `{ matches, lockfiles }` with a package count per lockfile. (3) `ScanReport` gains `coverage` (`packageCount` and lockfiles, with paths relative to the root so reports don't leak local paths). (4) **A scan of 0 packages throws, so exit 2, never a clean result.** (5) Coverage is shown in the Markdown/HTML header (`Scanned: 203 packages in 1 lockfile`) and the CLI summary line. | `src/run-osv-scan.ts`, `src/parse-osv-output.ts`, `src/scan.ts`, `src/types.ts`, `src/reporters.ts`, `src/cli.ts` | `runScan: report records which lockfiles were scanned…`, `runScan: zero scanned packages fails…`, `counts every scanned package per lockfile…`, `header states how many packages and lockfiles were scanned` |
| A7 | Medium | A match no lockfile graph could place was labelled `"transitive"`, so a direct dependency could be reported as transitive. | The fallback is now `dependencyType: "unknown"`, rendered as `unknown` in every format. | `src/scan.ts`, `src/types.ts`, `src/reporters.ts` | `toFindings: graph miss reports dependencyType "unknown"…` (replaces the old test that asserted the wrong label), `renderMarkdown: a finding no graph could place shows type unknown` |
| B1 | High | Stored XSS in the HTML report: a repository URL from a malicious package's own manifest went into `<a href>`. HTML escaping doesn't stop `javascript:` URLs. | One `renderLink()` helper used for every link: only an `https:` URL (checked with `new URL()`) becomes a link; anything else renders as escaped plain text. Added a `Content-Security-Policy` meta tag (`default-src 'none'; style-src 'unsafe-inline'`), so even an injection that slips through can't run scripts. | `src/reporters.ts` | `renderHtml: a non-https repository URL from package data is never rendered as a link`, `renderHtml: sets a Content-Security-Policy that blocks scripts` |
| B2 | Medium | Markdown injection: dependency, version, license, workspace and repository URL cells weren't escaped, and escaping elsewhere only covered `\|` and newlines. | `escapeMarkdownCell` now backslash-escapes every character that can end a cell or start a link, image, HTML tag or emphasis (`` \ ` * _ [ ] < > \| ! ``). It is applied to **every** cell and to the repository header line. Rows are built through one `markdownRow()` helper. The advisory cell is the only link, and its text is escaped too. | `src/reporters.ts` | `renderMarkdown: every cell from package data is escaped, so it can't break the table or inject links` |

### Verified against the real osv-scanner v2.6.0

| Check | Before (on `main`) | After |
|---|---|---|
| Fixture with `MAL-2026-6486` (`unsafe-malicious-package@1.0.2`, OSV's test entry) in `npm-shrinkwrap.json` | osv-scanner **detected it**. Tool printed `0 known-malicious package(s) found`, **exit 0** | Finding reported (`packageManager: "unknown"`), **exit 1** |
| This repo (203 packages) | `0 … found`, with no indication of what was scanned | `Scanned: 203 packages in 1 lockfile`, exit 0 |
| Config with `"expiresAt": "31-12-2026"` | Override silently permanent | `Invalid config file at …: overrides[0]: "expiresAt" must be a real date…`, exit 2 |
| Lockfile with no dependencies | n/a | exit 2 (see the first note below) |

### Notes and deliberate limits

| Item | Detail | Where it gets addressed |
|---|---|---|
| Empty-lockfile message | For a lockfile with no dependencies, osv-scanner itself exits first ("no package sources found"). The existing stderr-match then prints "No supported lockfile … found", which is accurate in outcome (exit 2) but misleading in wording. | D5 (Phase 3: exit-code-based error handling) |
| Coverage is partial by design | This phase adds what was scanned (lockfiles, package counts). Database age, osv-scanner version and binary path, and tool version are left out on purpose, so they aren't built twice. | Database age → A5 (Phase 2). Scanner version and path → Phase 3 resolver. Tool version → E4 (Phase 2) |
| `parseOsvOutput` return shape changed | Now returns `{ matches, lockfiles }` instead of an array. Acceptable because the scoped 1.0.0 is unpublished, and the public API gets trimmed in Phase 2 anyway (D10). | D10 (Phase 2) |
| Name-based overrides | Overrides still match on package name. Moving to `advisoryId` is a breaking config change. | A6 (Phase 2) |
| Tracked `dist/` | `dist/` is still committed, so it was rebuilt and committed alongside the source to keep the two consistent. | F5 (Phase 4) |
| `runScan` tests are POSIX-only | The fake osv-scanner used by the three `runScan` tests is a `/bin/sh` script, so those tests can't run on Windows. That's fine today (no CI yet), but the Windows CI matrix needs a cross-platform stand-in, e.g. pointing `OSV_SCANNER_PATH` at a Node script once the Phase 3 resolver exists. | Phase 3 (resolver) + F1 (Phase 4 CI) |

---

## Phase 2: Lock the 1.0 public contract

_Branch: `feat/v1-contract` · Completed: 20 December 2026_

**Goal:** make every breaking change before the first scoped 1.0.0 is published, so 1.0.0 is a stable contract and doesn't need a 2.0.0 shortly after.

**Method:** test-first per task, one commit per task. Final state: **103/103 tests pass**, `biome check` clean. The test count dropped from 90 to 72 when the removed npm-registry lookup took its 15 tests and 3 reporter tests with it, then rose to 103 with 31 new tests.

### Flaws fixed

| ID | Severity | Flaw | How it was fixed | Files | Regression tests |
|---|---|---|---|---|---|
| B3 | Medium | The npm-registry lookup fetched attacker-controlled author, repository and contact data, leaked the list of flagged packages to the public registry, ignored `.npmrc` registries and proxies, and mostly returned 404s. | Deleted `package-metadata.ts` and its tests, the `packageMetadata` field and the enrichment step. The scanner now makes no network calls of its own; only osv-scanner's database refresh touches the network. Markdown links now follow the same https-only rule as HTML links. | `src/package-metadata.ts` (deleted), `src/scan.ts`, `src/types.ts`, `src/reporters.ts` | `renderHtml: a non-https URL is never rendered as a link` and the Markdown escaping test now use a hostile advisory URL |
| D7 | Low | Report tables had 12 columns, including license, package manager and publisher details that are irrelevant to malware triage. | Tables now show dependency, version, type, path, workspace, advisory, reason. License is removed end to end (parsers, graph, types). `packageManager` stays in JSON only. | `src/reporters.ts`, `src/types.ts`, `src/dependency-graph.ts`, `src/parse-*-lockfile.ts` | Existing reporter and parser tests updated |
| A6 | High | Overrides matched on package name, so one decision hid every future advisory for that package. Expiry was optional, there was no strict mode, and the scanned repo's own config controls suppression. | Overrides are now `{ advisoryId, reason, expiresAt }`, matched on `advisoryId`. `expiresAt` is required and at most 180 days away (validated against an injectable `now`). Old `name`/`version` keys are rejected. `--no-overrides` ignores the config's overrides. Suppressed tables show the advisory. The README recommends `CODEOWNERS` on the config. | `src/types.ts`, `src/apply-overrides.ts`, `src/config.ts`, `src/cli.ts`, `src/reporters.ts` | `override for one advisory doesn't suppress a different advisory on the same package`, `rejects an expiry more than 180 days away`, `rejects an override keyed by package name`, `rejects an override without an expiry`, `cli: --no-overrides ignores the config's overrides` |
| A5 | High | The default refresh interval was 24h, and `--offline` accepted a database of any age without warning. | Default TTL is 4h. New `maxDatabaseAgeHours` / `--max-db-age-hours` (default 72): a missing or older database fails the scan (exit 2). Online scans refresh at `min(TTL, max age)`, so they never trip their own limit. One `databaseUpdatedAt()` helper feeds both the refresh decision and the age check. Reports record and show `coverage.databaseUpdatedAt`. | `src/osv-cache.ts`, `src/run-osv-scan.ts`, `src/scan.ts`, `src/config.ts`, `src/cli.ts`, `src/reporters.ts`, `src/types.ts` | `runScan: an advisory database older than maxDatabaseAgeHours fails the scan`, `runScan: a missing advisory database fails…`, `cli: --max-db-age-hours fails the scan…`, `header states when the advisory database was updated` |
| E2 | Medium | Default output was JSON on stdout, contradicting the README's "plain report". | New `renderText` is the default format (`--format text`, `.txt` in `all`). The stderr summary line is skipped when the text report is already on stdout. | `src/reporters.ts`, `src/cli.ts`, `src/index.ts` | `renderText: …` (4 tests), `cli: default output is a human-readable summary on stdout`, `cli: --format json still prints the machine-readable report` |
| E3 | High | No remediation guidance: a malicious-package finding read like an ordinary vulnerability. | One shared `REMEDIATION_STEPS` list rendered as "What to do now" in text, Markdown and HTML whenever there are findings: treat machines as compromised, rotate credentials from a clean machine, remove and reinstall, report it. | `src/reporters.ts` | `remediation steps appear only when there are findings`, `renderText: findings list … then remediation` |
| E4 | Low | No `--version` flag. | `--version` / `-v`. The version is read from `package.json` in one module (`src/version.ts`) and recorded in every report as `toolVersion`. | `src/version.ts` (new), `src/cli.ts`, `src/scan.ts`, `src/types.ts` | `cli: --version prints the package version` |
| E5 | Medium | Exit codes weren't documented, and "scanner unavailable" wasn't distinguishable from other errors. | Contract: 0 clean, 1 findings, 2 usage/config/scan error, 3 osv-scanner unavailable (via a `ScannerUnavailableError` type). Documented in `--help` and the README. | `src/cli.ts`, `src/osv-binary.ts` | `cli: exit code 3 when no osv-scanner binary is available`, `cli: --help documents the exit codes` |
| D9 | Low | `--cache-ttl-hours` accepted `0`, negatives and `Infinity`; `--output` failed on missing directories; `--config`'s base path wasn't stated. | One `requireHours` parser (shared `isPositiveNumber` check with the config validator) for both hour flags. `--output` creates parent directories. `--help` states `--config` is relative to the current directory. | `src/cli.ts`, `src/config.ts` | `cli: --max-db-age-hours/--cache-ttl-hours <0, -1, Infinity, abc> is rejected` (8 cases), `cli: --output creates missing directories` |
| D10 | Low | The entry point exported internals (lockfile parsers, `runOsvScan`, `parseOsvOutput`, `applyOverrides`), making every refactor a breaking change. | Exports only `runScan`, `loadConfig`, the four renderers and the report/config types. | `src/index.ts` | `public API: exactly the 1.0 surface` |
| D8 | Low | A type comment described a "bundled fallback snapshot" that doesn't exist. | Removed. | `src/types.ts` | n/a |

### Additional hardening found while fixing

| Item | Detail |
|---|---|
| Terminal escape injection | The new text output writes untrusted package data to a terminal, so control characters (including ESC) are replaced. Covered by `renderText: control characters from package data can't reach the terminal`. |
| Fractional age limits | The age check compares exact milliseconds; whole hours are used only in the message, so a limit like `0.5` is enforced correctly. |

### Verified against the real osv-scanner v2.6.0

| Check | Result |
|---|---|
| `--offline` scan with the existing cached database (last updated 28 Sep 2026) | **Refused**: "The OSV advisory database is 1980 hours old … older than the 72-hour limit", exit 2. In Phase 1 the same scan passed silently. |
| Online scan | Database refreshed (mtime updated), 203 packages scanned, exit 0 |
| Malware fixture (`MAL-2026-6486`) with default output | Readable summary with type, advisory link and "What to do now" steps, exit 1 |
| `--version` | `1.0.0` |

### Tooling added

| Item | Purpose |
|---|---|
| `test/helpers/fake-osv-scanner.js` | Shared stand-in for osv-scanner used by the `runScan` and CLI tests. It points `HOME` at a temporary directory with an advisory database of a chosen age, so tests never read or write the real cache. |
| `test/cli.test.js` | End-to-end CLI tests (spawned process): exit codes, flags, default output, `--output`. |

### Notes and deliberate limits

| Item | Detail | Where it gets addressed |
|---|---|---|
| Report `toolVersion` and database age now included | Of the coverage facts deferred in Phase 1, only the osv-scanner version and binary path remain. | Phase 3 resolver |
| `runScan` stays `async` | It no longer awaits anything since the registry lookup was removed, but stays Promise-based so the public API doesn't change if I/O returns. | n/a |
| README | Only sections describing changed behavior were updated (migration notes, formats, report contents, exit codes, freshness, overrides, `--version`). The broader rewrite (scan before install, footprint, pinned `npx`) is separate. | E1, E7, E8, E9 (Phase 4) |
| POSIX-only CLI and `runScan` tests | Same limit as Phase 1: the fake osv-scanner is a `/bin/sh` script. | Phase 3 + F1 |

## Phase 3: Harden how the osv-scanner binary is obtained

_Branch: `fix/osv-download-hardening` · Completed: 20 December 2026_

**Goal:** the scan engine that runs must be exactly the one this release was tested with, or one the user explicitly chose. Nothing planted on `PATH`, in the scanned project or in the cache may run.

**Decisions taken:** automatic `PATH` lookup removed; `MPS_OSV_MIRROR` added; the real-binary end-to-end test is opt-in via `MPS_E2E=1`.

**Method:** test-first. Final state: **133 tests pass, 1 skipped** (the opt-in e2e test, which also passes with `MPS_E2E=1`), `biome check` clean.

### Flaws fixed

| ID | Severity | Flaw | Fix | Files | Tests |
|---|---|---|---|---|---|
| C1 | High | The checksum was fetched from the same release as the binary, so a tampered release passed. | Per-platform SHA-256 values are pinned in `src/osv-pins.ts`. No checksum is downloaded at runtime. | `src/osv-pins.ts` (new), `src/osv-binary.ts` | `downloadVerified: a hash mismatch is refused and nothing is written`, `resolveOsvScanner: a mirror serving the wrong file is refused and nothing is cached` |
| G4 | Medium | Signature verification was optional when pins were updated. | `scripts/update-osv-pin.mjs` (maintainer-only, not shipped) requires `slsa-verifier verify-artifact` against the release's SLSA provenance for every asset, cross-checks `SHA256SUMS`, then generates `src/osv-pins.ts`. The 2.6.0 pins were produced this way. | `scripts/update-osv-pin.mjs` (new) | `osv-pins: a pinned semver version and a SHA-256 for every supported platform` |
| C2 | High | The download ran in `postinstall`: skipped under `--ignore-scripts`/pnpm 10, and flagged by install-script scanners. | `postinstall` and `scripts/postinstall.cjs` removed. The binary is downloaded on the first scan into the per-user cache, with a one-line notice on stderr. | `package.json`, `src/osv-binary.ts`, `src/scan.ts` | `package: no install-time scripts…`, `resolveOsvScanner: first run downloads and verifies the pinned build, later runs reuse it` |
| C3 | Medium | The cached binary was trusted forever (existence check only). | The cached copy is re-hashed before every scan. On mismatch it is deleted and downloaded again, or the scan exits 3 if downloading isn't allowed. | `src/osv-binary.ts` | `resolveOsvScanner: a tampered cached binary is deleted and downloaded again`, `…is never run, even when downloads are off` |
| C6 | Medium | The binary was written in place, so a partial write looked installed. | Written to a temp file in the same directory (mode `0o755`) only after the hash matched, then renamed into place. The temp file is always cleaned up. A broken file left by anything else fails C3's check. | `src/osv-binary.ts` | `downloadVerified: installs the file only after its SHA-256 matches`, `…an HTTP error is reported and nothing is written` |
| C4 | Low | Cache path hard-coded to `~/.cache` and duplicated in two files. | One `cacheRoot()`: `MPS_CACHE_DIR`, else `%LOCALAPPDATA%` on Windows, else `XDG_CACHE_HOME`, else `~/.cache`. The binary and the advisory database both live under it. | `src/osv-cache.ts`, `src/osv-binary.ts` | `cacheRoot: MPS_CACHE_DIR wins over the platform default`, `cacheRoot: follows the platform convention` |
| C5 / G7 | Medium | Downloads ignored corporate proxies. | Documented `HTTPS_PROXY` with `NODE_USE_ENV_PROXY=1` (Node 22.21+ / 24+), confirmed to activate Node's proxy agent. Added `MPS_OSV_MIRROR` for networks that can't reach GitHub; it must be `https://` (plain `http://` only on loopback) and the pinned hash still applies. | `src/osv-binary.ts`, `src/cli.ts`, README | `resolveOsvScanner: MPS_OSV_MIRROR "…" is rejected as a config error`, `cli: --help lists the environment variables` |
| B4 / B6 / G2 | High | `osv-scanner` was run by bare name, so any copy on `PATH` (or the current directory on Windows) ran unverified. | No `PATH` lookup. The binary is always run by absolute path: either the verified cache copy or `OSV_SCANNER_PATH`, which must be absolute and exist. | `src/osv-binary.ts`, `src/run-osv-scan.ts` | `resolveOsvScanner: an osv-scanner on PATH or in the current directory is never used`, `…OSV_SCANNER_PATH must be absolute`, `…must exist` |
| D6 / G3 | Medium | No guard on osv-scanner's major version or output shape. | `OSV_SCANNER_PATH` must report a version of at least the pinned one and the same major (2.6.0 ≤ v < 3). Output that isn't JSON or lacks a `results` list is an error instead of "0 findings". | `src/osv-binary.ts`, `src/parse-osv-output.ts` | `resolveOsvScanner: OSV_SCANNER_PATH with osv-scanner <2.5.9, 1.9.0, 3.0.0> is rejected`, `…<2.6.0, 2.7.1> is used and reported as such`, `output that isn't JSON is rejected`, `output without a results list is rejected instead of read as a clean scan` |
| D5 | Medium | osv-scanner errors were classified by matching stderr text. | Classified by exit code: 0 and 1 carry a report, 128 means no lockfile with packages, anything else is reported with its exit code and stderr. | `src/run-osv-scan.ts` | `osv-scanner exit 128 (no packages found) gives a clear message, decided by exit code`, `any other osv-scanner failure reports its exit code` |
| G6 | Medium | A missing scanner had no distinct exit code. | Every "scanner unavailable" path throws `ScannerUnavailableError` (exit 3) with the reason and three ways to fix it (allow the download or set `MPS_OSV_MIRROR`, set `OSV_SCANNER_PATH`, set `MPS_CACHE_DIR`). Added `--no-download` / `MPS_NO_DOWNLOAD=1`; `--offline` also never downloads. | `src/osv-binary.ts`, `src/scan.ts`, `src/cli.ts` | `cli: exit code 3 when no osv-scanner is available and <--offline / --no-download> never downloads`, `resolveOsvScanner: no binary and … → ScannerUnavailableError listing the options` |
| A4 (rest) | High | Reports didn't say which osv-scanner ran. | Every report records `osvScanner {version, source}` and prints e.g. "Scanner: osv-scanner 2.6.0 (pinned, SHA-256 verified), malicious-package-scanner 1.0.0", or "(from OSV_SCANNER_PATH, not hash-verified)". The binary's path is deliberately left out so reports don't leak local paths. | `src/types.ts`, `src/scan.ts`, `src/reporters.ts` | `every format says which osv-scanner ran and how it was verified`, `cli: reports which osv-scanner ran and how it was verified` |
| F11 | Low | `files` shipped `scripts/`. | `files` is `dist`, `README.md`, `LICENSE`. | `package.json` | `package: ships only the build output, README and LICENSE` |

### Verified against the real osv-scanner v2.6.0

| Check | Result |
|---|---|
| Opt-in e2e (`MPS_E2E=1`): empty cache, real download, malware fixture | Downloaded, hash matched, advisory data fetched, `MAL-2026-6486` reported as direct, exit 1 (about 18 s) |
| One byte of the cached binary changed, then `--offline` | Exit 3, "failed SHA-256 verification and was deleted"; file removed. The next online scan downloaded a copy matching the pin. |
| Planted `osv-scanner` script on `PATH` and inside the scanned project | Never ran; the scan reported the engine wasn't cached |
| Relative `OSV_SCANNER_PATH` | Rejected with a message asking for an absolute path |
| `npm pack`, then `npm install --ignore-scripts` of the tarball in a new project with an empty `MPS_CACHE_DIR` | Only `dist/`, README, LICENSE and `package.json` shipped. First scan downloaded and verified the engine and found the malware, exit 1. |

### Tooling added

| Item | Purpose |
|---|---|
| `scripts/update-osv-pin.mjs` | Regenerates `src/osv-pins.ts` for a new osv-scanner version; refuses any asset whose provenance doesn't verify. Needs `slsa-verifier` installed. |
| `test/osv-binary.test.js` | Resolver and download tests against a local HTTP server and a fake pin, so no test touches GitHub. |
| `test/package.test.js` | Guards the published contents and the absence of install scripts. |
| `test/e2e.test.js` | Real download and scan, opt-in with `MPS_E2E=1` (network, about 250 MB). |

### Notes and deliberate limits

| Item | Detail | Where it gets addressed |
|---|---|---|
| Windows test coverage | The plan to wrap the fake scanner in a `.cmd` file doesn't work: Node refuses to spawn `.cmd`/`.bat` without a shell (CVE-2024-27980 fix). Fake-scanner tests are skipped on Windows; the resolver and download tests are platform-independent, and the real binary is covered by the e2e test on a Windows CI runner. | F1 (Phase 4 CI matrix with `MPS_E2E=1`) |
| Old cache location | Earlier versions put the binary at `~/.cache/malicious-package-scanner/bin/osv-scanner`. It is no longer used and can be deleted. The pinned copy now lives in `osv-scanner-v<version>/`. | Release notes for 1.0.0 |
| Download size | The engine is about 55 MB per platform (not the 30 MB estimated in the plan) plus about 200 MB of advisory data. | README |
| `engines` | `NODE_USE_ENV_PROXY` needs Node 22.21+ / 24+; `engines` still says `>=20`. | Phase 4 engines bump |
| Maintainer machine | `slsa-verifier` was installed with Homebrew to generate the pins. | n/a |

## Pre-Phase 4: Problems found by scanning two real Yarn 4 repositories

_Branch: `fix/yarn-berry` · Completed: 20 December 2026_

**Goal:** fix what a real-world test turned up before 1.0.0 is published in Phase 4. The test scanned a 50-project Yarn 4 monorepo (3389 packages) and a single-project Yarn 4 service (1521 packages), then planted a known-malicious package (`MAL-2026-6486`) in copies of both.

**Method:** test-first. The Yarn 4 test fixture is a real `yarn@4.18.1 install` lockfile. Final state: **142 tests pass, 1 skipped** (opt-in e2e), `biome check` clean.

### Problems fixed

| ID | Severity | Problem | Fix | Files | Tests |
|---|---|---|---|---|---|
| D1 (brought forward from Phase 5) | High | Only classic Yarn 1 lockfiles were understood. In Yarn 2+ repos every finding was reported as type "unknown" in project ".", even a direct dependency of a named project, so a monorepo report couldn't say which team had to act. Detection itself was unaffected. | New `parseYarnBerryLockfileGraph` reads the YAML lockfile with the existing `yaml` dependency and the shared graph walker. Projects come from the lockfile's own `name@workspace:path` entries, so no `package.json` is read. Aliases are reported under the installed package's name (the name osv-scanner matches). Packages Yarn patches implicitly resolve normally. `loadGraph` picks the parser by the `__metadata` entry only Yarn 2+ lockfiles have. | `src/parse-yarn-lockfile.ts`, `src/scan.ts` | `yarn berry: …` (5 tests), `runScan: a Yarn 2+ monorepo finding is placed in every project that uses it` |
| Unknown type unexplained | Medium | A finding with type "unknown" had no explanation, so it could be read as a parsing glitch and ignored. | One shared note, shown once in text, Markdown and HTML whenever a finding's type is unknown: the dependency path couldn't be worked out, the finding is still real, and how to trace it. | `src/reporters.ts` | `every format explains an unknown dependency type, and only when there is one` |
| Missing final newline | Low | `.txt` and `.json` report files didn't end with a newline. | The CLI makes every written file and stdout output end with exactly one newline, whatever the renderer returns. | `src/cli.ts` | `cli: every report file and stdout end with exactly one newline` |
| osv-scanner log in the terminal (found while re-checking the fix above) | Low | `execFileSync` copies a child's stderr to the terminal unless told otherwise, so every scan printed osv-scanner's internal log ("Loaded npm local db…", "Starting filesystem walk…") around the report. | osv-scanner's stderr is captured, not shown; it is still included in the error when osv-scanner fails. Because that log was the only sign of progress during the advisory download, the scanner now prints one line of its own: "Updating the OSV advisory database (about 200 MB)...". Verified on the real binary with a forced refresh. | `src/run-osv-scan.ts` | `cli: osv-scanner's own log stays out of the terminal; a database update is announced`, `any other osv-scanner failure reports its exit code and its own error output` |

### Verified on real repositories (copies with a planted malicious package)

| Scenario | Before | After |
|---|---|---|
| Direct dependency of one project in the 50-project monorepo | type unknown, project "." | direct, `packages/backend/api.med-admin` |
| Under `@tsoa/runtime` in the single-project service | type unknown, project "." | transitive, depth 2, `@tsoa/runtime → unsafe-malicious-package` |
| Under `@tsoa/runtime` in the monorepo | one finding, type unknown, project "." | 14 findings, one per project using `@tsoa/runtime`. Cross-checked against the lockfile: exactly the 14 projects that depend on it. |

All three cases exited 1 before and after. The unmodified repositories still scan clean, with package counts equal to the npm packages in their lockfiles.

### Notes

| Item | Detail | Where it gets addressed |
|---|---|---|
| Older lockfile formats | npm lockfile v1 (D3) and pnpm lockfiles older than v9, i.e. pnpm 8 and earlier (D2), still report type "unknown" (now with the explanation). Neither appeared in the real-world test. | Phase 5 (D2, D3) |

## Code cleanup (KISS, DRY, YAGNI, Rule of Three, separation of concerns)

_Branch: `chore/code-cleanup` · Completed: 20 December 2026_

**Goal:** remove unneeded files, code and comments, and repeated logic, before 1.0.0 is published.

**Method:** one commit per change. Behaviour changes test-first; pure refactors checked by the full suite plus a byte-for-byte comparison of old and new report output. Final state: **147 tests pass, 1 skipped** (opt-in e2e), `biome check` clean with no notices.

### Flaw found during the cleanup

| ID | Severity | Flaw | Fix | Files | Tests |
|---|---|---|---|---|---|
| Undocumented `packageManagers` option | High | Setting `"packageManagers": ["npm"]` silently dropped every malicious match from `yarn.lock` and `pnpm-lock.yaml`, while those packages still counted as scanned, so the report looked clean. Same class of flaw as A1. | Option removed (YAGNI: undocumented, and no safe use). The key is now rejected as unknown, and the README migration notes say so. | `src/config.ts`, `src/types.ts`, `src/scan.ts` | `loadConfig: rejects the removed packageManagers key` |
| "2 suppresseds" | Low | The HTML project header added "s" to "suppressed". | Each table section has its own count label. | `src/reporters.ts` | `renderHtml: project section counts read naturally` |

### Simplifications

| Principle | Before | After | Files |
|---|---|---|---|
| Use the standard library (KISS) | About 70 lines of hand-written argument parsing. | `node:util` `parseArgs` in strict mode. Unknown options, missing values and stray arguments exit 2 with a pointer to `--help`; new tests cover them. A negative hours value must be written `--cache-ttl-hours=-1` to reach the hours check, and is rejected either way. | `src/cli.ts` |
| DRY | Format extensions and renderers in two separate tables. | One `FORMATS` table. | `src/cli.ts` |
| Rule of Three | `error instanceof Error ? … : String(error)` in three files. | One `errorMessage` helper. | `src/errors.ts` (new) |
| DRY, Rule of Three | The findings and suppressed tables were written four times (Markdown and HTML each), each with its own per-project grouping. | Column definitions per table, plus one section renderer per format. Text, JSON and Markdown output is byte-identical; HTML differs only in whitespace, and a monorepo report with only suppressed findings now shows "No known-malicious packages found." instead of an empty Findings section. | `src/reporters.ts` |
| Rule of Three | Dependency-merging and `{name: range}` conversion in all four lockfile parsers. | `projectDependencies` and `toSpecs` in `dependency-graph.ts`. | `src/dependency-graph.ts`, `src/parse-*.ts` |
| KISS | A loop comparing versions part by part, and `try`/`catch` URL checks. | One comparison expression and `URL.canParse`. Version tests now include 2.6.1 and 2.10.0 (numeric, not string, comparison). | `src/osv-binary.ts`, `src/reporters.ts` |
| Clear comments | Several stale references (a "CLI enrichment step", "this rule") and five-line comments saying one thing. | Shortened to the reason the code is the way it is. | `src/*.ts` |
| DRY (tests) | The same scan config in two test files; an internal helper exported. | One shared `OFFLINE_CONFIG`; `withEnv` no longer exported. | `test/helpers/fake-osv-scanner.js` |

### Files and tooling

| Item | Change |
|---|---|
| F5: `dist/` tracked although gitignored | Untracked. `prepublishOnly` rebuilds and tests before every publish. This also removes the `git add -f` step for new build files. |
| `.npmignore` | Deleted: the `files` list in `package.json` already decides what is published. |
| `tsconfig.json` | Removed six options that only restated defaults. The build output was compared before and after and is byte-identical. |
| `package.json`, `.versionrc.json` | `npm test` already builds, so `prepublishOnly` and the pre-release step no longer build twice. Removed the unused `types` script and post-bump `git add` steps the release tool already performs. |
| `biome.jsonc` | Migrated the deprecated `"recommended": true` to `"preset": "recommended"`. |

### Documentation

| Item | Change |
|---|---|
| README | Migration note for `packageManagers`; a table of every config file setting; a "Using it from code" example (run against a real repository before documenting); a Development section (build, test, lint, e2e, pin updates). |
| CHANGELOG | The 1.0.0 entry said "No code changes". Rewritten as an unreleased 1.0.0 entry listing every breaking change, feature and fix users will notice. Phase 4 sets the release date. |
