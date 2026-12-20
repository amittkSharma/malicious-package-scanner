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
