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
