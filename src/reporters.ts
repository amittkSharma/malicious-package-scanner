import type { MaliciousFinding, ScanReport } from "./types.js";

/** Groups by workspace, root project (".") first, others alphabetical. Returns a single group
 * when there's only one workspace — a plain single-package repo's report renders exactly as
 * before, since "is this a monorepo" falls straight out of how many distinct workspaces the
 * findings actually touched rather than needing a separate detection step. */
function groupByWorkspace<T>(
  items: readonly T[],
  workspaceOf: (item: T) => string,
): Map<string, T[]> {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const workspace = workspaceOf(item);
    const group = groups.get(workspace);
    if (group) {
      group.push(item);
    } else {
      groups.set(workspace, [item]);
    }
  }
  return new Map(
    [...groups.entries()].sort(([a], [b]) =>
      a === "." ? -1 : b === "." ? 1 : a.localeCompare(b),
    ),
  );
}

/** "packages/foo@1.2.3", or just "packages/foo" when that project has no readable version —
 * same "name@version" shape used for the top-level repository label so both read consistently. */
function withVersion(label: string, version: string | undefined): string {
  return version ? `${label}@${version}` : label;
}

function repositoryLabel(report: ScanReport): string {
  return withVersion(report.repository, report.projectVersions["."]);
}

function projectLabel(workspace: string, report: ScanReport): string {
  return withVersion(workspace, report.projectVersions[workspace]);
}

function formatDependencyType(finding: MaliciousFinding): string {
  return finding.dependencyType === "transitive"
    ? `transitive (depth ${finding.depth})`
    : finding.dependencyType;
}

function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? "" : "s"}`;
}

/** Which osv-scanner ran and how far it can be trusted, e.g.
 * "osv-scanner 2.6.0 (pinned, SHA-256 verified)". */
function formatScanner(report: ScanReport): string {
  const { version, source } = report.osvScanner;
  return source === "pinned"
    ? `osv-scanner ${version} (pinned, SHA-256 verified)`
    : `osv-scanner ${version} (from OSV_SCANNER_PATH, not hash-verified)`;
}

function scannerLine(report: ScanReport): string {
  return `Scanner: ${formatScanner(report)}, malicious-package-scanner ${report.toolVersion}`;
}

/** "203 packages in 1 lockfile": what was actually checked, so a clean result can be told
 * apart from a scan that covered nothing. */
export function formatCoverage(report: ScanReport): string {
  return `${plural(report.coverage.packageCount, "package")} in ${plural(report.coverage.lockfiles.length, "lockfile")}`;
}

function formatPath(finding: MaliciousFinding): string {
  return finding.path && finding.path.length > 0
    ? finding.path.join(" → ")
    : "—";
}

/** A known-malicious package is a compromise to respond to, not a vulnerability to upgrade away
 * from, so every human-readable report ends with the same response steps. */
const REMEDIATION_STEPS = [
  "Treat every machine and CI runner that installed this package as compromised: malicious packages usually run their payload during install.",
  "From a clean machine, rotate every credential those machines could reach: npm, GitHub and cloud tokens, SSH keys, and secrets in environment variables or .env files.",
  "Remove the package (or the dependency that pulls it in), regenerate the lockfile, and reinstall from scratch.",
  "Tell your security team, and report the package to npm if it is still published: https://www.npmjs.com/support",
];

/** Shown once when any finding has type "unknown", so it isn't mistaken for a glitch to ignore. */
const UNKNOWN_TYPE_NOTE =
  'Type "unknown": the scanner couldn\'t work out what pulls this package in from the lockfile, so no project or path is shown. The finding is still real: search the lockfile for the package name to see what depends on it.';

function unknownTypeNotes(report: ScanReport): string[] {
  return report.findings.some((f) => f.dependencyType === "unknown")
    ? [UNKNOWN_TYPE_NOTE]
    : [];
}

/** Replaces control characters (including ESC, which starts ANSI escape sequences) so text from
 * a malicious package can't rewrite or hide terminal output. */
function textSafe(value: string): string {
  return value.replace(/\p{Cc}+/gu, " ");
}

/** Default CLI output: a short summary a person can act on, with the same facts as the other
 * formats. */
export function renderText(report: ScanReport): string {
  const { findings, suppressed } = report;
  const lines = [
    `Malicious package scan: ${repositoryLabel(report)}`,
    `Scanned ${formatCoverage(report)} against the OSV advisory database from ${report.coverage.databaseUpdatedAt}.`,
    scannerLine(report),
    "",
  ];
  if (findings.length === 0) {
    lines.push("✔ No known-malicious packages found.");
  } else {
    lines.push(
      `✖ ${plural(findings.length, "known-malicious package")} found:`,
    );
    for (const finding of findings) {
      lines.push(
        "",
        `  ${finding.dependency}@${finding.version}  ${finding.advisoryId}`,
        `    ${finding.reason}`,
        `    type: ${formatDependencyType(finding)} · workspace: ${finding.workspace}`,
      );
      if (finding.path?.length) {
        lines.push(`    path: ${formatPath(finding)}`);
      }
      lines.push(`    ${finding.advisoryUrl}`);
    }
  }
  if (suppressed.length > 0) {
    lines.push("", `${suppressed.length} suppressed by override:`);
    for (const { finding, override } of suppressed) {
      lines.push(
        `  ${finding.dependency}@${finding.version}  ${finding.advisoryId}  ${override.reason} (expires ${override.expiresAt})`,
      );
    }
  }
  for (const note of unknownTypeNotes(report)) {
    lines.push("", note);
  }
  if (findings.length > 0) {
    lines.push(
      "",
      "What to do now:",
      ...REMEDIATION_STEPS.map((step, i) => `  ${i + 1}. ${step}`),
    );
  }
  return lines.map(textSafe).join("\n");
}

/** Every cell value can come from untrusted data (advisory text, a malicious package's own
 * manifest, override config). Backslash-escape the characters that would end the cell or start
 * a link, image, HTML tag or emphasis, and flatten newlines, so a value always renders as
 * literal text in its own cell. */
function escapeMarkdownCell(value: string): string {
  return value.replace(/[\\`*_[\]<>|!]/g, "\\$&").replace(/\r?\n/g, " ");
}

/** Same rule as renderLink: only an https: URL becomes a link. */
function markdownLink(url: string, text: string): string {
  const label = escapeMarkdownCell(text);
  return isHttpsUrl(url) ? `[${label}](${url})` : label;
}

/** Cells must already be escaped — the advisory cell is the only one that is a link. */
function markdownRow(cells: readonly string[]): string {
  return `| ${cells.join(" | ")} |`;
}

/** JSON is the source of truth other tooling (CI gates, dashboards) consumes — render the
 * report as-is, no reshaping. */
export function renderJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

function findingsTableLines(findings: MaliciousFinding[]): string[] {
  if (findings.length === 0) {
    return ["No known-malicious packages found.", ""];
  }
  const lines = [
    "| Dependency | Version | Type | Path | Workspace | Advisory | Reason |",
    "|---|---|---|---|---|---|---|",
  ];
  for (const finding of findings) {
    lines.push(
      markdownRow([
        ...[
          finding.dependency,
          finding.version,
          formatDependencyType(finding),
          formatPath(finding),
          finding.workspace,
        ].map(escapeMarkdownCell),
        markdownLink(finding.advisoryUrl, finding.advisoryId),
        escapeMarkdownCell(finding.reason),
      ]),
    );
  }
  lines.push("");
  return lines;
}

function suppressedTableLines(suppressed: ScanReport["suppressed"]): string[] {
  if (suppressed.length === 0) {
    return ["No suppressed findings.", ""];
  }
  const lines = [
    "| Dependency | Version | Advisory | Override Reason | Expires |",
    "|---|---|---|---|---|",
  ];
  for (const { finding, override } of suppressed) {
    lines.push(
      markdownRow([
        escapeMarkdownCell(finding.dependency),
        escapeMarkdownCell(finding.version),
        markdownLink(finding.advisoryUrl, finding.advisoryId),
        escapeMarkdownCell(override.reason),
        escapeMarkdownCell(override.expiresAt),
      ]),
    );
  }
  lines.push("");
  return lines;
}

export function renderMarkdown(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(
    "# Malicious Package Scan Report",
    "",
    `Repository: ${escapeMarkdownCell(repositoryLabel(report))}`,
    `Generated: ${report.generatedAt}`,
    `Scanned: ${formatCoverage(report)}`,
    `Advisory database: ${report.coverage.databaseUpdatedAt}`,
    escapeMarkdownCell(scannerLine(report)),
    "",
  );

  if (report.findings.length === 0 && report.suppressed.length === 0) {
    lines.push("## Scan Result", "", "✅ No malicious packages found.", "");
    return lines.join("\n");
  }

  const workspaces = new Set([
    ...report.findings.map((f) => f.workspace),
    ...report.suppressed.map((s) => s.finding.workspace),
  ]);

  lines.push(`## Findings (${report.findings.length})`, "");
  if (workspaces.size > 1) {
    const groups = groupByWorkspace(report.findings, (f) => f.workspace);
    if (groups.size === 0) {
      lines.push("No known-malicious packages found.", "");
    }
    for (const [workspace, findings] of groups) {
      lines.push(`### Project: ${projectLabel(workspace, report)}`, "");
      lines.push(...findingsTableLines(findings));
    }
  } else {
    lines.push(...findingsTableLines(report.findings));
  }

  for (const note of unknownTypeNotes(report)) {
    lines.push(`> ${note}`, "");
  }
  if (report.findings.length > 0) {
    lines.push(
      "## What to do now",
      "",
      ...REMEDIATION_STEPS.map((step, i) => `${i + 1}. ${step}`),
      "",
    );
  }

  lines.push(`## Suppressed (${report.suppressed.length})`, "");
  if (workspaces.size > 1) {
    const groups = groupByWorkspace(
      report.suppressed,
      (s) => s.finding.workspace,
    );
    if (groups.size === 0) {
      lines.push("No suppressed findings.", "");
    }
    for (const [workspace, suppressed] of groups) {
      lines.push(`### Project: ${projectLabel(workspace, report)}`, "");
      lines.push(...suppressedTableLines(suppressed));
    }
  } else {
    lines.push(...suppressedTableLines(report.suppressed));
  }

  return lines.join("\n");
}

/** Report contents (package names, advisory summaries) originate from a third-party feed
 * (OSV.dev) and config overrides, not from us — they're untrusted input as far as this HTML
 * output is concerned, so every value gets escaped before embedding. */
function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderFindingsTable(findings: MaliciousFinding[]): string {
  if (findings.length === 0) {
    return "<p>No known-malicious packages found.</p>";
  }
  const rows = findings
    .map(
      (finding) => `
      <tr>
        <td>${escapeHtml(finding.dependency)}</td>
        <td>${escapeHtml(finding.version)}</td>
        <td>${escapeHtml(formatDependencyType(finding))}</td>
        <td>${escapeHtml(formatPath(finding))}</td>
        <td>${escapeHtml(finding.workspace)}</td>
        <td>${renderLink(finding.advisoryUrl, finding.advisoryId)}</td>
        <td>${escapeHtml(finding.reason)}</td>
      </tr>`,
    )
    .join("");
  return `
    <table>
      <thead>
        <tr>
          <th>Dependency</th><th>Version</th><th>Type</th><th>Path</th>
          <th>Workspace</th><th>Advisory</th><th>Reason</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>`;
}

function isHttpsUrl(value: string): boolean {
  try {
    return new URL(value).protocol === "https:";
  } catch {
    return false;
  }
}

/** Escaping alone doesn't make an href safe — a "javascript:" URL survives it. Every URL in a
 * report is treated as untrusted, so only https: ever becomes a link; anything else renders as
 * plain text. */
function renderLink(url: string, text: string): string {
  return isHttpsUrl(url)
    ? `<a href="${escapeHtml(url)}">${escapeHtml(text)}</a>`
    : escapeHtml(text);
}

function renderSuppressedTable(suppressed: ScanReport["suppressed"]): string {
  if (suppressed.length === 0) {
    return "<p>No suppressed findings.</p>";
  }
  const rows = suppressed
    .map(
      ({ finding, override }) => `
      <tr>
        <td>${escapeHtml(finding.dependency)}</td>
        <td>${escapeHtml(finding.version)}</td>
        <td>${renderLink(finding.advisoryUrl, finding.advisoryId)}</td>
        <td>${escapeHtml(override.reason)}</td>
        <td>${escapeHtml(override.expiresAt)}</td>
      </tr>`,
    )
    .join("");
  return `
    <table>
      <thead><tr><th>Dependency</th><th>Version</th><th>Advisory</th><th>Override Reason</th><th>Expires</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
}

/** Native <details>/<summary> — collapsible per-project sections with zero JS, and open by
 * default so a monorepo report never hides a result behind an extra click; the user only
 * collapses the projects they've already reviewed. */
function renderProjectSection(
  label: string,
  count: number,
  noun: "finding" | "suppressed",
  tableHtml: string,
): string {
  return `
    <details class="project" open>
      <summary>${escapeHtml(label)} <span class="count">(${count} ${noun}${count === 1 ? "" : "s"})</span></summary>
      ${tableHtml}
    </details>`;
}

const CLEAN_SCAN_STYLES = `
    .clean-scan { display: flex; align-items: center; gap: 0.7rem; border: 1px solid #b7e4c7; background: #e9f7ef; color: #1e7b3e; border-radius: 6px; padding: 1rem 1.2rem; font-size: 1.05rem; font-weight: 600; }
    .clean-scan .checkmark { display: inline-flex; align-items: center; justify-content: center; width: 1.6rem; height: 1.6rem; border-radius: 50%; background: #2fa85a; color: #fff; font-size: 1rem; flex-shrink: 0; }`;

function renderRemediation(): string {
  const items = REMEDIATION_STEPS.map((step) => `<li>${escapeHtml(step)}</li>`);
  return `<h2>What to do now</h2>
  <ol>${items.join("")}</ol>`;
}

function renderCleanScanBanner(): string {
  return `<div class="clean-scan"><span class="checkmark">✓</span><span>No malicious packages found.</span></div>`;
}

export function renderHtml(report: ScanReport): string {
  const isCleanScan =
    report.findings.length === 0 && report.suppressed.length === 0;

  const workspaces = new Set([
    ...report.findings.map((f) => f.workspace),
    ...report.suppressed.map((s) => s.finding.workspace),
  ]);

  const findingsSection =
    workspaces.size > 1
      ? [...groupByWorkspace(report.findings, (f) => f.workspace)]
          .map(([workspace, findings]) =>
            renderProjectSection(
              projectLabel(workspace, report),
              findings.length,
              "finding",
              renderFindingsTable(findings),
            ),
          )
          .join("")
      : renderFindingsTable(report.findings);

  const suppressedSection =
    workspaces.size > 1
      ? [...groupByWorkspace(report.suppressed, (s) => s.finding.workspace)]
          .map(([workspace, suppressed]) =>
            renderProjectSection(
              projectLabel(workspace, report),
              suppressed.length,
              "suppressed",
              renderSuppressedTable(suppressed),
            ),
          )
          .join("")
      : renderSuppressedTable(report.suppressed);

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
  <title>Malicious Package Scan Report</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 2rem; color: #1a1a1a; }
    table { border-collapse: collapse; width: 100%; margin-bottom: 2rem; }
    th, td { border: 1px solid #ccc; padding: 0.4rem 0.6rem; text-align: left; font-size: 0.9rem; }
    th { background: #f0f0f0; }
    h1 { margin-bottom: 0.2rem; }
    .meta { color: #555; margin-bottom: 1.5rem; }
    details.project { border: 1px solid #ddd; border-radius: 6px; margin-bottom: 1rem; padding: 0 0.8rem; }
    details.project summary { cursor: pointer; padding: 0.7rem 0; font-weight: 600; font-size: 1.05rem; list-style: none; }
    details.project summary::-webkit-details-marker { display: none; }
    details.project summary::before { content: "▶"; display: inline-block; margin-right: 0.5rem; font-size: 0.75em; transition: transform 0.1s; }
    details.project[open] summary::before { transform: rotate(90deg); }
    details.project summary:hover { color: #0366d6; }
    details.project .count { font-weight: 400; color: #666; }
    details.project table { margin-bottom: 1rem; }${CLEAN_SCAN_STYLES}
  </style>
</head>
<body>
  <h1>Malicious Package Scan Report</h1>
  <p class="meta">Repository: ${escapeHtml(repositoryLabel(report))}<br>Generated: ${escapeHtml(report.generatedAt)}<br>Scanned: ${escapeHtml(formatCoverage(report))}<br>Advisory database: ${escapeHtml(report.coverage.databaseUpdatedAt)}<br>${escapeHtml(scannerLine(report))}</p>
  ${
    isCleanScan
      ? renderCleanScanBanner()
      : `<h2>Findings (${report.findings.length})</h2>
  ${findingsSection}
  ${unknownTypeNotes(report)
    .map((note) => `<p>${escapeHtml(note)}</p>`)
    .join("")}
  ${report.findings.length > 0 ? renderRemediation() : ""}
  <h2>Suppressed (${report.suppressed.length})</h2>
  ${suppressedSection}`
  }
</body>
</html>
`;
}
