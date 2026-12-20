import assert from "node:assert/strict";
import { test } from "node:test";
import {
  renderHtml,
  renderJson,
  renderMarkdown,
  renderText,
} from "../dist/reporters.js";

const DIRECT_FINDING = {
  advisoryId: "MAL-2026-6486",
  reason: "Malicious code in unsafe-malicious-package (npm)",
  advisoryUrl: "https://osv.dev/vulnerability/MAL-2026-6486",
  dependency: "unsafe-malicious-package",
  version: "1.0.2",
  dependencyType: "direct",
  packageManager: "npm",
  workspace: ".",
};

const TRANSITIVE_FINDING = {
  advisoryId: "MAL-2026-9999",
  reason: "Contains a | pipe and\na newline",
  advisoryUrl: "https://osv.dev/vulnerability/MAL-2026-9999",
  dependency: "<script>alert(1)</script>",
  version: "2.0.0",
  dependencyType: "transitive",
  depth: 3,
  path: ["a", "b", "<script>alert(1)</script>"],
  packageManager: "yarn",
  workspace: "packages/api",
};

const REPORT = {
  generatedAt: "2026-09-27T00:00:00.000Z",
  repository: "example-repo",
  projectVersions: { ".": "1.0.0", "packages/api": "2.3.0" },
  toolVersion: "1.0.0",
  osvScanner: { version: "2.6.0", source: "pinned" },
  coverage: {
    databaseUpdatedAt: "2026-09-26T22:00:00.000Z",
    packageCount: 203,
    lockfiles: [{ path: "package-lock.json", packageCount: 203 }],
  },
  findings: [DIRECT_FINDING, TRANSITIVE_FINDING],
  suppressed: [
    {
      finding: { ...DIRECT_FINDING, dependency: "accepted-risk-pkg" },
      override: {
        advisoryId: "MAL-2026-6486",
        reason: "Reviewed, low risk",
        expiresAt: "2026-12-31",
      },
    },
  ],
};

const EMPTY_REPORT = {
  generatedAt: "2026-09-27T00:00:00.000Z",
  repository: "example-repo",
  projectVersions: { ".": "0.1.0" },
  toolVersion: "1.0.0",
  osvScanner: { version: "2.6.0", source: "pinned" },
  coverage: {
    databaseUpdatedAt: "2026-09-26T22:00:00.000Z",
    packageCount: 1,
    lockfiles: [{ path: "package-lock.json", packageCount: 1 }],
  },
  findings: [],
  suppressed: [],
};

test("renderJson round-trips the report as-is", () => {
  const parsed = JSON.parse(renderJson(REPORT));
  assert.deepEqual(parsed, REPORT);
});

test("renderMarkdown: header names the scanned repository and its version", () => {
  const md = renderMarkdown(REPORT);
  assert.match(md, /Repository: example-repo@1\.0\.0/);
});

test("renderHtml: header names the scanned repository and its version", () => {
  const html = renderHtml(REPORT);
  assert.match(html, /Repository: example-repo@1\.0\.0/);
});

test("renderMarkdown: repository with no readable version renders without a version suffix", () => {
  const md = renderMarkdown({ ...REPORT, projectVersions: {} });
  assert.match(md, /Repository: example-repo\n/);
});

test("renderMarkdown: direct finding has no depth, transitive shows depth and arrow path", () => {
  const md = renderMarkdown(REPORT);
  assert.match(md, /unsafe-malicious-package \| 1\.0\.2 \| direct \|/);
  assert.match(md, /transitive \(depth 3\)/);
  assert.match(md, /a → b → /);
});

test("renderMarkdown: pipe and newline in a cell don't corrupt table structure", () => {
  const md = renderMarkdown(REPORT);
  assert.match(md, /Contains a \\\| pipe and a newline/);
});

test("renderMarkdown: suppressed section lists the advisory, override reason and expiry", () => {
  const md = renderMarkdown(REPORT);
  assert.match(
    md,
    /accepted-risk-pkg \| 1\.0\.2 \| \[MAL-2026-6486\]\(https:\/\/osv\.dev\/vulnerability\/MAL-2026-6486\) \| Reviewed, low risk \| 2026-12-31 \|/,
  );
});

test("renderHtml: suppressed table links the advisory", () => {
  const html = renderHtml(REPORT);
  assert.match(
    html,
    /<td>accepted-risk-pkg<\/td>\s*<td>1\.0\.2<\/td>\s*<td><a href="https:\/\/osv\.dev\/vulnerability\/MAL-2026-6486">MAL-2026-6486<\/a><\/td>/,
  );
});

test("renderMarkdown: fully clean scan gets one checkmark line, not separate empty Findings/Suppressed sections", () => {
  const md = renderMarkdown(EMPTY_REPORT);
  assert.match(md, /✅ No malicious packages found\./);
  assert.equal(md.includes("## Findings"), false);
  assert.equal(md.includes("## Suppressed"), false);
});

test("renderHtml escapes untrusted values from advisory/package data", () => {
  const html = renderHtml(REPORT);
  assert.equal(html.includes("<script>alert(1)</script>"), false);
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
});

test("renderHtml: well-formed enough to contain both section headers and tables", () => {
  const html = renderHtml(REPORT);
  assert.match(html, /<h2>Findings \(2\)<\/h2>/);
  assert.match(html, /<h2>Suppressed \(1\)<\/h2>/);
  assert.match(html, /<table>/);
});

test("renderHtml: fully clean scan renders a single green checkmark banner, not two empty sections", () => {
  const html = renderHtml(EMPTY_REPORT);
  assert.match(html, /class="clean-scan"/);
  assert.match(html, /No malicious packages found\./);
  assert.equal(html.includes("<h2>Findings"), false);
  assert.equal(html.includes("<h2>Suppressed"), false);
});

const SINGLE_WORKSPACE_REPORT = {
  generatedAt: "2026-09-27T00:00:00.000Z",
  repository: "example-repo",
  projectVersions: { ".": "1.0.0" },
  toolVersion: REPORT.toolVersion,
  osvScanner: REPORT.osvScanner,
  coverage: REPORT.coverage,
  findings: [DIRECT_FINDING, { ...TRANSITIVE_FINDING, workspace: "." }],
  suppressed: [],
};

test("renderMarkdown: multiple workspaces get grouped into per-project sections, each labeled with its version", () => {
  const md = renderMarkdown(REPORT);
  assert.match(md, /### Project: \.@1\.0\.0\n/);
  assert.match(md, /### Project: packages\/api@2\.3\.0\n/);
  const rootSection = md.slice(
    md.indexOf("### Project: .@1.0.0"),
    md.indexOf("### Project: packages/api@2.3.0"),
  );
  assert.match(rootSection, /unsafe-malicious-package/);
  assert.equal(rootSection.includes("<script>"), false);
});

test("renderMarkdown: a project with no readable version is labeled without a version suffix", () => {
  const md = renderMarkdown({ ...REPORT, projectVersions: {} });
  assert.match(md, /### Project: \.\n/);
  assert.match(md, /### Project: packages\/api\n/);
});

test("renderMarkdown: a single workspace renders flat, no project headers", () => {
  const md = renderMarkdown(SINGLE_WORKSPACE_REPORT);
  assert.equal(md.includes("### Project:"), false);
});

test("renderHtml: multiple workspaces get grouped into collapsible per-project sections, each labeled with its version", () => {
  const html = renderHtml(REPORT);
  assert.match(html, /<details class="project" open>\s*<summary>\.@1\.0\.0\s/);
  assert.match(
    html,
    /<details class="project" open>\s*<summary>packages\/api@2\.3\.0\s/,
  );
});

test("renderHtml: project sections are open by default so nothing is hidden without a click", () => {
  const html = renderHtml(REPORT);
  const detailsCount = (html.match(/<details class="project" open>/g) ?? [])
    .length;
  assert.ok(detailsCount >= 2);
});

test("renderHtml: a single workspace renders flat, no collapsible project sections", () => {
  const html = renderHtml(SINGLE_WORKSPACE_REPORT);
  assert.equal(html.includes('<details class="project"'), false);
});

const HOSTILE_FINDING = {
  ...DIRECT_FINDING,
  dependency: "pkg|name",
  version: "1.0.0|x",
  workspace: "packages/[evil](https://evil.example)",
  path: ["a", "*b*"],
  reason: "See [docs](https://evil.example) and <img src=x>",
  advisoryUrl: "javascript:alert(document.cookie)",
};
const HOSTILE_REPORT = {
  ...REPORT,
  findings: [HOSTILE_FINDING],
  suppressed: [],
};

test("renderHtml: a non-https URL is never rendered as a link", () => {
  const html = renderHtml(HOSTILE_REPORT);
  assert.equal(html.includes('href="javascript:'), false);
  assert.match(html, /<td>MAL-2026-6486<\/td>/);
});

test("renderHtml: sets a Content-Security-Policy that blocks scripts", () => {
  const html = renderHtml(REPORT);
  assert.match(
    html,
    /<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">/,
  );
});

test("renderMarkdown: every cell from package data is escaped, so it can't break the table or inject links", () => {
  const md = renderMarkdown(HOSTILE_REPORT);
  assert.match(md, /\| pkg\\\|name \| 1\.0\.0\\\|x \|/);
  assert.match(md, /a → \\\*b\\\*/);
  assert.match(md, /packages\/\\\[evil\\\]/);
  assert.match(
    md,
    /See \\\[docs\\\]\(https:\/\/evil\.example\) and \\<img src=x\\>/,
  );
  assert.equal(md.includes("[evil](https://evil.example)"), false);
  assert.equal(md.includes("](javascript:"), false);
  assert.match(md, /\| MAL-2026-6486 \|/);
});

test("renderMarkdown and renderHtml: header states when the advisory database was updated", () => {
  assert.match(
    renderMarkdown(REPORT),
    /Advisory database: 2026-09-26T22:00:00\.000Z\n/,
  );
  assert.match(
    renderHtml(REPORT),
    /Advisory database: 2026-09-26T22:00:00\.000Z<br>/,
  );
});

test("renderMarkdown and renderHtml: header states how many packages and lockfiles were scanned", () => {
  assert.match(renderMarkdown(REPORT), /Scanned: 203 packages in 1 lockfile\n/);
  assert.match(renderHtml(REPORT), /Scanned: 203 packages in 1 lockfile<br>/);
  assert.match(
    renderMarkdown(EMPTY_REPORT),
    /Scanned: 1 package in 1 lockfile\n/,
  );
});

test("renderMarkdown: a finding no graph could place shows type unknown", () => {
  const md = renderMarkdown({
    ...REPORT,
    findings: [{ ...DIRECT_FINDING, dependencyType: "unknown" }],
    suppressed: [],
  });
  assert.match(md, /\| 1\.0\.2 \| unknown \|/);
});

test("renderText: clean scan says so and states what was scanned", () => {
  const text = renderText(EMPTY_REPORT);
  assert.match(text, /^Malicious package scan: example-repo@0\.1\.0\n/);
  assert.match(
    text,
    /Scanned 1 package in 1 lockfile against the OSV advisory database from 2026-09-26T22:00:00\.000Z\./,
  );
  assert.match(text, /✔ No known-malicious packages found\./);
  assert.equal(text.includes("What to do now"), false);
});

test("renderText: findings list package, advisory, reason, type, path and link, then remediation", () => {
  const text = renderText({ ...REPORT, suppressed: [] });
  assert.match(text, /✖ 2 known-malicious packages found/);
  assert.match(text, /unsafe-malicious-package@1\.0\.2 {2}MAL-2026-6486/);
  assert.match(text, /Malicious code in unsafe-malicious-package \(npm\)/);
  assert.match(text, /type: transitive \(depth 3\) · workspace: packages\/api/);
  assert.equal(text.includes("\n\n\n"), false);
  assert.match(text, /path: a → b → /);
  assert.match(text, /https:\/\/osv\.dev\/vulnerability\/MAL-2026-6486/);
  assert.match(text, /What to do now:\n {2}1\. /);
});

test("renderText: suppressed findings are listed with their reason and expiry", () => {
  const text = renderText({ ...REPORT, findings: [] });
  assert.match(text, /✔ No known-malicious packages found\./);
  assert.match(
    text,
    /1 suppressed by override:\n {2}accepted-risk-pkg@1\.0\.2 {2}MAL-2026-6486 {2}Reviewed, low risk \(expires 2026-12-31\)/,
  );
});

test("renderText: control characters from package data can't reach the terminal", () => {
  const text = renderText({
    ...REPORT,
    findings: [
      { ...DIRECT_FINDING, reason: "evil\u001b[2J\u0007text\r\nmore" },
    ],
    suppressed: [],
  });
  const controlChars = [...text].filter(
    (char) => char !== "\n" && /\p{Cc}/u.test(char),
  );
  assert.deepEqual(controlChars, []);
  assert.match(text, /evil \[2J text more/);
});

test("renderMarkdown and renderHtml: remediation steps appear only when there are findings", () => {
  assert.match(renderMarkdown(REPORT), /## What to do now\n\n1\. /);
  assert.match(renderHtml(REPORT), /<h2>What to do now<\/h2>\s*<ol>/);
  assert.equal(renderMarkdown(EMPTY_REPORT).includes("What to do now"), false);
  assert.equal(renderHtml(EMPTY_REPORT).includes("What to do now"), false);
});

test("every format says which osv-scanner ran and how it was verified", () => {
  const pinned = "osv-scanner 2.6.0 (pinned, SHA-256 verified)";
  assert.ok(renderText(REPORT).includes(pinned));
  assert.ok(renderMarkdown(REPORT).includes(`Scanner: ${pinned}`));
  assert.ok(renderHtml(REPORT).includes(`Scanner: ${pinned}`));
  const custom = renderText({
    ...REPORT,
    osvScanner: { version: "2.7.1", source: "OSV_SCANNER_PATH" },
  });
  assert.ok(
    custom.includes(
      "osv-scanner 2.7.1 (from OSV_SCANNER_PATH, not hash-verified)",
    ),
  );
});

test("every format explains an unknown dependency type, and only when there is one", () => {
  const unknown = {
    ...REPORT,
    findings: [{ ...DIRECT_FINDING, dependencyType: "unknown" }],
  };
  const note = /work out what pulls this package in/;
  for (const render of [renderText, renderMarkdown, renderHtml]) {
    assert.match(render(unknown), note, render.name);
    assert.doesNotMatch(render(REPORT), note, render.name);
  }
});

test("renderHtml: project section counts read naturally", () => {
  const twoSuppressed = {
    ...REPORT,
    suppressed: [REPORT.suppressed[0], REPORT.suppressed[0]],
  };
  const html = renderHtml(twoSuppressed);
  assert.match(html, /\(1 finding\)/);
  assert.match(html, /\(2 suppressed\)/);
  assert.doesNotMatch(html, /suppresseds/);
});
