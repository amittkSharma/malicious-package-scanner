#!/usr/bin/env node
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { isPositiveNumber, loadConfig } from "./config.js";
import { errorMessage } from "./errors.js";
import { ScannerUnavailableError } from "./osv-binary.js";
import {
  formatCoverage,
  renderHtml,
  renderJson,
  renderMarkdown,
  renderText,
} from "./reporters.js";
import { runScan } from "./scan.js";
import type { ScanReport } from "./types.js";
import { TOOL_VERSION } from "./version.js";

const FORMATS = {
  text: { extension: "txt", render: renderText },
  json: { extension: "json", render: renderJson },
  markdown: { extension: "md", render: renderMarkdown },
  html: { extension: "html", render: renderHtml },
} satisfies Record<
  string,
  { extension: string; render: (report: ScanReport) => string }
>;
type Format = keyof typeof FORMATS;
const ALL_FORMATS = Object.keys(FORMATS) as Format[];

const USAGE = `Usage: malicious-package-scanner [options]

Options:
  --root <dir>          Directory to scan (default: current directory)
  --config <path>       Config file path, relative to the current directory
                        (default: <root>/malicious-package-scanner.config.json)
  --format <list>       Comma-separated: text,json,markdown,html, or "all" (default: text)
  --output <basePath>   Write "<basePath>.<ext>" per format instead of printing to stdout
  --offline             Never attempt a network refresh of the OSV database
  --no-overrides        Ignore the config's overrides (strict CI: report every finding)
  --no-download         Never download osv-scanner; fail (exit 3) if it isn't available
  --cache-ttl-hours <n> Refresh the OSV database when older than n hours (default: 4)
  --max-db-age-hours <n>
                        Fail when the OSV database is older than n hours (default: 72)
  -v, --version         Show the version
  -h, --help            Show this help

Exit codes:
  0  no known-malicious packages
  1  known-malicious packages found
  2  usage, config or scan error
  3  osv-scanner binary unavailable

Environment:
  OSV_SCANNER_PATH      Absolute path to your own osv-scanner (2.x, version-checked).
                        Otherwise this tool's pinned, SHA-256-verified copy is used.
  MPS_CACHE_DIR         Where the verified binary and advisory database are cached
  MPS_OSV_MIRROR        https:// mirror of the osv-scanner GitHub releases
  MPS_NO_DOWNLOAD=1     Same as --no-download
  HTTPS_PROXY + NODE_USE_ENV_PROXY=1
                        Download osv-scanner through a proxy (Node 22.21+ / 24+)
`;

function parseCommandLine(argv: string[]) {
  try {
    return parseArgs({
      args: argv,
      options: {
        root: { type: "string" },
        config: { type: "string" },
        format: { type: "string", default: "text" },
        output: { type: "string" },
        offline: { type: "boolean", default: false },
        "no-overrides": { type: "boolean", default: false },
        "no-download": { type: "boolean", default: false },
        "cache-ttl-hours": { type: "string" },
        "max-db-age-hours": { type: "string" },
        version: { type: "boolean", short: "v", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
    }).values;
  } catch (error) {
    throw new Error(
      `${errorMessage(error)}\nRun with --help to see the options.`,
    );
  }
}

function parseHours(value: string | undefined, flag: string) {
  if (value === undefined) {
    return undefined;
  }
  const hours = Number(value);
  if (!isPositiveNumber(hours)) {
    throw new Error(
      `Invalid ${flag} value: "${value}" must be a positive number of hours.`,
    );
  }
  return hours;
}

function parseFormats(value: string): Format[] {
  if (value === "all") {
    return ALL_FORMATS;
  }
  return value.split(",").map((token) => {
    const format = token.trim() as Format;
    if (!ALL_FORMATS.includes(format)) {
      throw new Error(
        `Unknown format: "${token}". Expected one of ${ALL_FORMATS.join(", ")}, or "all".`,
      );
    }
    return format;
  });
}

async function main(): Promise<void> {
  const args = parseCommandLine(process.argv.slice(2));
  if (args.help) {
    process.stdout.write(USAGE);
    return;
  }
  if (args.version) {
    process.stdout.write(`${TOOL_VERSION}\n`);
    return;
  }

  const rootDir = path.resolve(args.root ?? ".");
  const formats = parseFormats(args.format);
  const cacheTtlHours = parseHours(
    args["cache-ttl-hours"],
    "--cache-ttl-hours",
  );
  const maxDatabaseAgeHours = parseHours(
    args["max-db-age-hours"],
    "--max-db-age-hours",
  );
  if (!args.output && formats.length > 1) {
    throw new Error(
      "--format with multiple formats requires --output (stdout can only carry one format).",
    );
  }

  const fileConfig = loadConfig(
    args.config ?? path.join(rootDir, "malicious-package-scanner.config.json"),
  );
  const report = await runScan({
    rootDir,
    config: {
      overrides: args["no-overrides"] ? [] : fileConfig.overrides,
      offline: args.offline || fileConfig.offline,
      cacheTtlHours: cacheTtlHours ?? fileConfig.cacheTtlHours,
      maxDatabaseAgeHours:
        maxDatabaseAgeHours ?? fileConfig.maxDatabaseAgeHours,
    },
    allowDownload: !args["no-download"],
  });

  for (const format of formats) {
    const { extension, render } = FORMATS[format];
    // Every output ends with exactly one newline, whichever renderer produced it.
    const rendered = `${render(report).trimEnd()}\n`;
    if (args.output) {
      const filePath = `${args.output}.${extension}`;
      mkdirSync(path.dirname(filePath), { recursive: true });
      writeFileSync(filePath, rendered);
      process.stderr.write(`Wrote ${filePath}\n`);
    } else {
      process.stdout.write(rendered);
    }
  }

  // The text report already is this summary; repeat it only alongside other formats.
  if (args.output || !formats.includes("text")) {
    process.stderr.write(
      `${report.findings.length} known-malicious package(s) found, ${report.suppressed.length} suppressed by override (scanned ${formatCoverage(report)}).\n`,
    );
  }
  process.exitCode = report.findings.length > 0 ? 1 : 0;
}

main().catch((error) => {
  process.stderr.write(`${errorMessage(error)}\n`);
  process.exitCode = error instanceof ScannerUnavailableError ? 3 : 2;
});
