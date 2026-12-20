# @amittksharma/malicious-package-scanner

[![npm version](https://img.shields.io/npm/v/@amittksharma/malicious-package-scanner)](https://www.npmjs.com/package/@amittksharma/malicious-package-scanner)
[![npm downloads](https://img.shields.io/npm/dm/@amittksharma/malicious-package-scanner)](https://www.npmjs.com/package/@amittksharma/malicious-package-scanner)
[![license](https://img.shields.io/npm/l/@amittksharma/malicious-package-scanner)](./LICENSE)
[![node](https://img.shields.io/node/v/@amittksharma/malicious-package-scanner)](https://www.npmjs.com/package/@amittksharma/malicious-package-scanner)

Checks your project's dependencies against the [OSV.dev](https://osv.dev) database of **known-malicious packages** — the ones that were published to npm/yarn/pnpm registries specifically to steal credentials, mine crypto, or otherwise compromise whoever installs them.

It doesn't just look at your `package.json`. It walks your full dependency tree, including the packages your packages depend on, so a malicious package hiding three levels deep gets caught too.

## Why you'd want this

Supply-chain attacks on open-source packages are common now. A dependency you trust can pull in something malicious without you ever seeing it in your own `package.json`. This tool is a quick, repeatable way to check — before a release, in CI, or whenever you're not sure.

## Getting started

You need Node.js and internet access for the first run. The scan engine ([osv-scanner](https://github.com/google/osv-scanner)) is downloaded and checked on first use; see [How the scan engine gets onto your machine](#how-the-scan-engine-gets-onto-your-machine).

Run it from the root of any project that has an npm, yarn, or pnpm lockfile:

```bash
npx @amittksharma/malicious-package-scanner
```

That's it. It scans, prints a report, and tells you if anything was found.

If you'd rather install it once and keep using it:

```bash
npm install --save-dev @amittksharma/malicious-package-scanner
```

The package is scoped, but the command it installs is still the short `malicious-package-scanner`. Only `npx` needs the full scoped name; after an install, the examples below work as written.

## Migrating from `malicious-package-scanner`

The unscoped `malicious-package-scanner` package has moved here. Replace `malicious-package-scanner` with `@amittksharma/malicious-package-scanner` in your install commands and `npx` calls. The command name and config file name (`malicious-package-scanner.config.json`) are unchanged.

Version 1.0 also changes a few defaults. Check these when upgrading:

- **Overrides** are now keyed by advisory ID and must have an expiry date (see [Already reviewed something and it's fine?](#already-reviewed-something-and-its-fine)). Old name-based overrides are rejected with a clear error.
- **The default output** is a readable text summary. Add `--format json` if a script reads the output.
- **Advisory data** refreshes every 4 hours instead of every 24, and a scan fails if that data is more than 72 hours old.
- **The report** no longer looks up publisher details (author, repository, contact) on the npm registry, and no longer shows licenses.
- **The `packageManagers` config key is gone.** Every lockfile is always checked; leaving a package manager out used to hide its findings. Remove the key from your config.
- **Installing runs no scripts.** The scan engine is downloaded on the first scan instead, and an `osv-scanner` on your `PATH` is no longer used. To use your own copy, set `OSV_SCANNER_PATH`.

## Everyday use

Scan the current project and print a short, readable summary to your terminal:

```bash
malicious-package-scanner
```

Scan a different folder:

```bash
malicious-package-scanner --root ./path/to/project
```

Save the report to a file instead of printing it:

```bash
malicious-package-scanner --output ./scan-report
```

Choose the report format — pick whichever is easiest to read for your situation:

```bash
malicious-package-scanner --format html --output ./scan-report
```

Available formats:

- **text** — a short summary for people (the default)
- **json** — for feeding into other tools or scripts
- **markdown** — readable in GitHub, GitLab, or any Markdown viewer
- **html** — a shareable report you can open in a browser

Want all of them at once?

```bash
malicious-package-scanner --format all --output ./scan-report
```

This produces `scan-report.txt`, `scan-report.json`, `scan-report.md`, and `scan-report.html` in one go. Missing folders in the `--output` path are created for you.

## Reading the report

Every report starts by saying **what was checked**: how many packages in how many lockfiles, and when the advisory database was last updated. A scan that checked nothing never passes as clean: if no packages were found, or the advisory data is missing or too old, the scan fails.

Every issue found tells you:

- **which package** is affected, and **which version**
- **why** it was flagged (a short, human-readable reason) and a link to the full advisory
- whether it's a **direct** dependency (something you added yourself) or **transitive** (something pulled in by another package), and if transitive, **how deep** in the tree it sits and the path that pulls it in. When the scanner can't work this out (for example, for a lockfile type it can't map), it says **unknown** rather than guessing, and the report explains what that means. The finding itself is never dropped.
- **what to do now**: a malicious package is a compromise to respond to, not a vulnerability to upgrade away from, so the report lists the response steps

If nothing is found, the report says so plainly (a green checkmark, not two empty tables). A finding looks like this in the markdown report:

| Dependency | Version | Type | Path | Workspace | Advisory | Reason |
|---|---|---|---|---|---|---|
| evil-lib | 1.2.3 | transitive (depth 2) | some-package → evil-lib | . | [MAL-2026-1234](https://osv.dev/vulnerability/MAL-2026-1234) | Malicious code that exfiltrates environment variables |

Every report also names the **repository and its version** (e.g. `Repository: my-app@1.4.0`) and the exact scanner used, for example `Scanner: osv-scanner 2.6.0 (pinned, SHA-256 verified), malicious-package-scanner 1.0.0`, so a report is identifiable on its own without needing to know where it came from.

**Working in a monorepo?** No extra setup needed — the scanner automatically figures out whether you're in a single-package project or a workspace/monorepo. If it's a monorepo, the markdown and HTML reports group findings by project (each labeled with that project's own version), so you can tell at a glance which team needs to look at what. In the HTML report, each project's section is collapsible, so scanning a dozen projects doesn't mean scrolling through a dozen tables. If a malicious package is shared across several projects, each one gets called out separately.

## Using it in CI

The scanner's exit code tells your pipeline what happened:

| Exit code | Meaning |
|---|---|
| `0` | No known-malicious packages found |
| `1` | Known-malicious packages found |
| `2` | Usage, config or scan error (including "nothing was scanned" and "advisory data too old") |
| `3` | The scan engine isn't available and couldn't be downloaded (the message says why and how to fix it) |

So it plugs straight into any CI pipeline as a pass/fail check:

```bash
malicious-package-scanner --format json --output ./scan-report
```

If this step fails your build, that's the point: something in your dependency tree matched a known-malicious package advisory and is worth a look before shipping. Add `--no-overrides` to ignore the config's overrides and report every finding.

A minimal GitHub Actions step:

```yaml
- name: Check for malicious dependencies
  run: npx @amittksharma/malicious-package-scanner --format json --output ./scan-report
- name: Upload scan report
  if: always()
  uses: actions/upload-artifact@v4
  with:
    name: malicious-package-scan-report
    path: scan-report.json
```

## Keeping the malicious-package data fresh

The scanner keeps a local, offline-friendly copy of the OSV.dev advisory data and refreshes it automatically once it gets old (by default, every 4 hours). You don't need to do anything for this: it just happens the next time you run a scan.

If you're on a machine without internet access, or want to guarantee no network calls happen, add `--offline` and it'll use whatever data it already has cached.

```bash
malicious-package-scanner --offline
```

Want to control how often the advisory data refreshes? Use `--cache-ttl-hours` (default: 4):

```bash
malicious-package-scanner --cache-ttl-hours 1
```

Malicious packages are usually caught within hours, so a clean result on old advisory data means little. The scan fails when the data is older than `--max-db-age-hours` (default: 72). Raise it if you deliberately scan offline against older data:

```bash
malicious-package-scanner --offline --max-db-age-hours 168
```

Both settings can also go in the config file as `cacheTtlHours` and `maxDatabaseAgeHours`.

## How the scan engine gets onto your machine

Installing this package runs no install scripts. The first scan downloads the one osv-scanner release this version was tested with (about 55 MB) from its official GitHub release, plus the advisory data (about 200 MB). Both are cached, so later scans are quick.

The scanner looks for osv-scanner in exactly two places, in this order:

1. **`OSV_SCANNER_PATH`**, if you set it. It must be an absolute path to osv-scanner 2.6.0 or a newer 2.x release. Your own copy isn't hash-checked; the report says so.
2. **Its own cache.** The download is checked against a SHA-256 hash built into this package, taken from osv-scanner's signed release provenance. A file that doesn't match is never installed. The cached copy is checked again before every scan; if it was changed, it's deleted and downloaded again.

It never runs an `osv-scanner` found on your `PATH` or inside the project being scanned, so a planted binary can't take over a scan. If you installed osv-scanner with Homebrew or another package manager, point `OSV_SCANNER_PATH` at it.

Settings for locked-down or offline environments:

| Setting | What it does |
|---|---|
| `OSV_SCANNER_PATH=/abs/path/osv-scanner` | Use your own osv-scanner instead of downloading one |
| `MPS_CACHE_DIR=/path` | Where the engine and advisory data are cached (default: `~/.cache/malicious-package-scanner`, or `%LOCALAPPDATA%` on Windows) |
| `MPS_OSV_MIRROR=https://mirror.example.com/osv` | Download the engine from your own mirror of the GitHub releases (same `v<version>/<file>` layout). The hash check still applies |
| `MPS_NO_DOWNLOAD=1` or `--no-download` | Never download the engine; exit with code `3` if it isn't already cached |
| `HTTPS_PROXY` with `NODE_USE_ENV_PROXY=1` | Download through a proxy (Node.js 22.21+ or 24+) |

`--offline` never downloads anything: neither the engine nor the advisory data. To prepare an offline machine, run one online scan with the same `MPS_CACHE_DIR`, then copy that folder across, keeping file timestamps (for example with `cp -Rp`): the advisory data's age is read from them.

## Already reviewed something and it's fine?

Sometimes a flagged package is a false positive, or your team has already reviewed it and decided the risk is acceptable. You can tell the scanner to stop flagging it by adding a small config file named `malicious-package-scanner.config.json` in your project root, listing the advisory ID, your reason for accepting it, and when to look at it again. The scanner will still show that it was suppressed in the report (so nothing gets silently swept under the rug); it just won't count against your scan.

```json
{
  "overrides": [
    {
      "advisoryId": "MAL-2026-1234",
      "reason": "Reviewed by security team, confirmed false positive",
      "expiresAt": "2026-12-31"
    }
  ]
}
```

- Overrides match an **advisory**, not a package name, so accepting one advisory never hides a new one for the same package.
- `reason` and `expiresAt` are required. The expiry must be a real `YYYY-MM-DD` date at most 180 days away. Once it passes, the finding comes back.
- The config file is checked strictly: a typo, a missing field or an invalid date stops the scan with an error that names the problem, instead of being silently ignored.
- Anyone who can edit this file can suppress a finding. Protect it like code: for example, require security-team review for it with a `CODEOWNERS` entry, and use `--no-overrides` in CI where no exceptions should apply.

### All config file settings

| Key | Default | Meaning |
|---|---|---|
| `overrides` | `[]` | Reviewed advisories to suppress, as above |
| `offline` | `false` | Same as `--offline` |
| `cacheTtlHours` | `4` | Same as `--cache-ttl-hours` |
| `maxDatabaseAgeHours` | `72` | Same as `--max-db-age-hours` |

Command-line flags win over the config file. Use `--config <path>` to load a config file from somewhere else.

## Using it from code

The package also exports the scanner for Node.js scripts:

```js
import { loadConfig, renderText, runScan } from "@amittksharma/malicious-package-scanner";

const report = await runScan({
  rootDir: ".",
  config: loadConfig("malicious-package-scanner.config.json"),
});
console.log(renderText(report));
process.exitCode = report.findings.length > 0 ? 1 : 0;
```

`loadConfig` returns the defaults when the file doesn't exist. `renderJson`, `renderMarkdown` and `renderHtml` are exported too, along with the TypeScript types for the report.

## A few things worth knowing

- Works with **npm**, **yarn** (both Yarn 1 and Yarn 2+), and **pnpm** projects — it detects which one you're using automatically.
- Works just as well on a single package or a full workspace/monorepo — it tells the two apart on its own, no config needed.
- Doesn't need your project to be built or running — it only reads your lockfile.
- Never touches your `npm install`: the package has no install scripts.

## Need help?

Run the built-in help at any time:

```bash
malicious-package-scanner --help
```

Check which version you have with `malicious-package-scanner --version`.

## Development

```bash
npm ci
npm test          # builds into dist/, then runs the tests
npm run lint      # Biome lint and format check
MPS_E2E=1 npm test  # also runs the end-to-end test against the real osv-scanner (downloads about 250 MB)
```

The build output (`dist/`) isn't committed; `npm publish` rebuilds and tests first. To move to a new osv-scanner release, run `node scripts/update-osv-pin.mjs <version>`. It needs [`slsa-verifier`](https://github.com/slsa-framework/slsa-verifier), and it refuses any release file whose provenance doesn't verify.
