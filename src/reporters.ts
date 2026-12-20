import type {
  MaliciousFinding,
  ScanReport,
  SuppressedFinding,
} from "./types.js";

/** A known-malicious package is a compromise to respond to, not a vulnerability to upgrade away
 * from, so every human-readable report with findings ends with the same response steps. */
const REMEDIATION_STEPS = [
  "Treat every machine and CI runner that installed this package as compromised: malicious packages usually run their payload during install.",
  "From a clean machine, rotate every credential those machines could reach: npm, GitHub and cloud tokens, SSH keys, and secrets in environment variables or .env files.",
  "Remove the package (or the dependency that pulls it in), regenerate the lockfile, and reinstall from scratch.",
  "Tell your security team, and report the package to npm if it is still published: https://www.npmjs.com/support",
];

/** Shown once when any finding has type "unknown", so it isn't mistaken for a glitch to ignore. */
const UNKNOWN_TYPE_NOTE =
  'Type "unknown": the scanner couldn\'t work out what pulls this package in from the lockfile, so no project or path is shown. The finding is still real: search the lockfile for the package name to see what depends on it.';

// ---------------------------------------------------------------------------------------------
// Shared formatting

function plural(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? "" : "s"}`;
}

function withVersion(label: string, version: string | undefined): string {
  return version ? `${label}@${version}` : label;
}

function repositoryLabel(report: ScanReport): string {
  return withVersion(report.repository, report.projectVersions["."]);
}

function formatDependencyType(finding: MaliciousFinding): string {
  return finding.dependencyType === "transitive"
    ? `transitive (depth ${finding.depth})`
    : finding.dependencyType;
}

function formatPath(finding: MaliciousFinding): string {
  return finding.path?.length ? finding.path.join(" → ") : "—";
}

/** "203 packages in 1 lockfile": what was actually checked, so a clean result can be told apart
 * from a scan that covered nothing. */
export function formatCoverage(report: ScanReport): string {
  return `${plural(report.coverage.packageCount, "package")} in ${plural(report.coverage.lockfiles.length, "lockfile")}`;
}

/** Which osv-scanner ran and how far it can be trusted. */
function scannerLine(report: ScanReport): string {
  const { version, source } = report.osvScanner;
  const scanner =
    source === "pinned"
      ? `osv-scanner ${version} (pinned, SHA-256 verified)`
      : `osv-scanner ${version} (from OSV_SCANNER_PATH, not hash-verified)`;
  return `Scanner: ${scanner}, malicious-package-scanner ${report.toolVersion}`;
}

function unknownTypeNotes(report: ScanReport): string[] {
  return report.findings.some((f) => f.dependencyType === "unknown")
    ? [UNKNOWN_TYPE_NOTE]
    : [];
}

function isHttpsUrl(value: string): boolean {
  return URL.canParse(value) && new URL(value).protocol === "https:";
}

// ---------------------------------------------------------------------------------------------
// Tables, shared by the Markdown and HTML reports

/** A table column. `url`, when given, makes the cell a link (only if it is https). */
type Column<T> = {
  header: string;
  text: (item: T) => string;
  url?: (item: T) => string;
};

const FINDING_COLUMNS: Column<MaliciousFinding>[] = [
  { header: "Dependency", text: (f) => f.dependency },
  { header: "Version", text: (f) => f.version },
  { header: "Type", text: formatDependencyType },
  { header: "Path", text: formatPath },
  { header: "Workspace", text: (f) => f.workspace },
  { header: "Advisory", text: (f) => f.advisoryId, url: (f) => f.advisoryUrl },
  { header: "Reason", text: (f) => f.reason },
];

const SUPPRESSED_COLUMNS: Column<SuppressedFinding>[] = [
  { header: "Dependency", text: (s) => s.finding.dependency },
  { header: "Version", text: (s) => s.finding.version },
  {
    header: "Advisory",
    text: (s) => s.finding.advisoryId,
    url: (s) => s.finding.advisoryUrl,
  },
  { header: "Override Reason", text: (s) => s.override.reason },
  { header: "Expires", text: (s) => s.override.expiresAt },
];

/** One table section of a report: findings or suppressed findings. */
type Section<T> = {
  title: string;
  items: T[];
  columns: Column<T>[];
  emptyText: string;
  workspaceOf: (item: T) => string;
  countLabel: (count: number) => string;
};

function findingsSection(report: ScanReport): Section<MaliciousFinding> {
  return {
    title: `Findings (${report.findings.length})`,
    items: report.findings,
    columns: FINDING_COLUMNS,
    emptyText: "No known-malicious packages found.",
    workspaceOf: (f) => f.workspace,
    countLabel: (count) => plural(count, "finding"),
  };
}

function suppressedSection(report: ScanReport): Section<SuppressedFinding> {
  return {
    title: `Suppressed (${report.suppressed.length})`,
    items: report.suppressed,
    columns: SUPPRESSED_COLUMNS,
    emptyText: "No suppressed findings.",
    workspaceOf: (s) => s.finding.workspace,
    countLabel: (count) => `${count} suppressed`,
  };
}

/** A report whose findings and suppressions touch more than one project groups each section by
 * project; otherwise it renders flat. */
function isMultiProject(report: ScanReport): boolean {
  const workspaces = new Set([
    ...report.findings.map((f) => f.workspace),
    ...report.suppressed.map((s) => s.finding.workspace),
  ]);
  return workspaces.size > 1;
}

/** Items per project label ("packages/api@2.3.0"), root project first, then alphabetical. */
function groupByProject<T>(
  report: ScanReport,
  section: Section<T>,
): [string, T[]][] {
  const groups = new Map<string, T[]>();
  for (const item of section.items) {
    const workspace = section.workspaceOf(item);
    groups.set(workspace, [...(groups.get(workspace) ?? []), item]);
  }
  return [...groups]
    .sort(([a], [b]) => (a === "." ? -1 : b === "." ? 1 : a.localeCompare(b)))
    .map(([workspace, items]) => [
      withVersion(workspace, report.projectVersions[workspace]),
      items,
    ]);
}

// ---------------------------------------------------------------------------------------------
// Text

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

// ---------------------------------------------------------------------------------------------
// JSON

/** The report as-is: the stable, machine-readable format other tooling consumes. */
export function renderJson(report: ScanReport): string {
  return JSON.stringify(report, null, 2);
}

// ---------------------------------------------------------------------------------------------
// Markdown

/** Every value can come from untrusted data (advisory text, a malicious package's own manifest,
 * override config). Backslash-escape the characters that would end a table cell or start a link,
 * image, HTML tag or emphasis, and flatten newlines, so a value always renders as literal text. */
function escapeMarkdown(value: string): string {
  return value.replace(/[\\`*_[\]<>|!]/g, "\\$&").replace(/\r?\n/g, " ");
}

function markdownRow(cells: readonly string[]): string {
  return `| ${cells.join(" | ")} |`;
}

function markdownTable<T>(columns: Column<T>[], items: T[]): string[] {
  return [
    markdownRow(columns.map((c) => c.header)),
    `|${columns.map(() => "---").join("|")}|`,
    ...items.map((item) =>
      markdownRow(
        columns.map((column) => {
          const text = escapeMarkdown(column.text(item));
          const url = column.url?.(item);
          return url && isHttpsUrl(url) ? `[${text}](${url})` : text;
        }),
      ),
    ),
    "",
  ];
}

function markdownSection<T>(report: ScanReport, section: Section<T>): string[] {
  const lines = [`## ${section.title}`, ""];
  if (section.items.length === 0) {
    return [...lines, section.emptyText, ""];
  }
  if (!isMultiProject(report)) {
    return [...lines, ...markdownTable(section.columns, section.items)];
  }
  for (const [label, items] of groupByProject(report, section)) {
    lines.push(`### Project: ${escapeMarkdown(label)}`, "");
    lines.push(...markdownTable(section.columns, items));
  }
  return lines;
}

export function renderMarkdown(report: ScanReport): string {
  const lines = [
    "# Malicious Package Scan Report",
    "",
    `Repository: ${escapeMarkdown(repositoryLabel(report))}`,
    `Generated: ${report.generatedAt}`,
    `Scanned: ${formatCoverage(report)}`,
    `Advisory database: ${report.coverage.databaseUpdatedAt}`,
    escapeMarkdown(scannerLine(report)),
    "",
  ];

  if (report.findings.length === 0 && report.suppressed.length === 0) {
    lines.push("## Scan Result", "", "✅ No malicious packages found.", "");
    return lines.join("\n");
  }

  lines.push(...markdownSection(report, findingsSection(report)));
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
  lines.push(...markdownSection(report, suppressedSection(report)));
  return lines.join("\n");
}

// ---------------------------------------------------------------------------------------------
// HTML

/** Every value comes from untrusted data (OSV.dev, package manifests, config), so it is escaped
 * before embedding. */
function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function htmlTable<T>(columns: Column<T>[], items: T[]): string {
  const header = columns.map((c) => `<th>${escapeHtml(c.header)}</th>`);
  const rows = items.map((item) => {
    const cells = columns.map((column) => {
      const text = escapeHtml(column.text(item));
      const url = column.url?.(item);
      // Escaping alone doesn't make an href safe ("javascript:" survives it): only https links.
      return url && isHttpsUrl(url)
        ? `<td><a href="${escapeHtml(url)}">${text}</a></td>`
        : `<td>${text}</td>`;
    });
    return `\n      <tr>${cells.join("")}</tr>`;
  });
  return `
    <table>
      <thead><tr>${header.join("")}</tr></thead>
      <tbody>${rows.join("")}</tbody>
    </table>`;
}

/** Projects are native <details> elements (collapsible without JavaScript), open by default so a
 * monorepo report never hides a result behind a click. */
function htmlSection<T>(report: ScanReport, section: Section<T>): string {
  const heading = `<h2>${escapeHtml(section.title)}</h2>`;
  if (section.items.length === 0) {
    return `${heading}\n  <p>${escapeHtml(section.emptyText)}</p>`;
  }
  if (!isMultiProject(report)) {
    return `${heading}${htmlTable(section.columns, section.items)}`;
  }
  const projects = groupByProject(report, section).map(
    ([label, items]) => `
    <details class="project" open>
      <summary>${escapeHtml(label)} <span class="count">(${section.countLabel(items.length)})</span></summary>
      ${htmlTable(section.columns, items)}
    </details>`,
  );
  return `${heading}${projects.join("")}`;
}

function htmlBody(report: ScanReport): string {
  if (report.findings.length === 0 && report.suppressed.length === 0) {
    return `<div class="clean-scan"><span class="checkmark">✓</span><span>No malicious packages found.</span></div>`;
  }
  const notes = unknownTypeNotes(report).map(
    (note) => `<p>${escapeHtml(note)}</p>`,
  );
  const remediation =
    report.findings.length > 0
      ? `<h2>What to do now</h2>
  <ol>${REMEDIATION_STEPS.map((step) => `<li>${escapeHtml(step)}</li>`).join("")}</ol>`
      : "";
  return [
    htmlSection(report, findingsSection(report)),
    ...notes,
    remediation,
    htmlSection(report, suppressedSection(report)),
  ].join("\n  ");
}

export function renderHtml(report: ScanReport): string {
  const meta = [
    `Repository: ${repositoryLabel(report)}`,
    `Generated: ${report.generatedAt}`,
    `Scanned: ${formatCoverage(report)}`,
    `Advisory database: ${report.coverage.databaseUpdatedAt}`,
    scannerLine(report),
  ];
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
    details.project table { margin-bottom: 1rem; }
    .clean-scan { display: flex; align-items: center; gap: 0.7rem; border: 1px solid #b7e4c7; background: #e9f7ef; color: #1e7b3e; border-radius: 6px; padding: 1rem 1.2rem; font-size: 1.05rem; font-weight: 600; }
    .clean-scan .checkmark { display: inline-flex; align-items: center; justify-content: center; width: 1.6rem; height: 1.6rem; border-radius: 50%; background: #2fa85a; color: #fff; font-size: 1rem; flex-shrink: 0; }
  </style>
</head>
<body>
  <h1>Malicious Package Scan Report</h1>
  <p class="meta">${meta.map(escapeHtml).join("<br>")}</p>
  ${htmlBody(report)}
</body>
</html>
`;
}
