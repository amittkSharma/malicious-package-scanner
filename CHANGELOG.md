# Changelog

## 1.0.0 (2026-10-15)

### ⚠ BREAKING CHANGES

* Package renamed from `malicious-package-scanner` to `@amittksharma/malicious-package-scanner`. No code changes. The CLI command (`malicious-package-scanner`) and config file name are unchanged; only install commands and `npx` calls need the scoped name.

### Features

* Publish with npm provenance (`provenance=true` in `.npmrc`).
* Add `keywords` to `package.json`.
