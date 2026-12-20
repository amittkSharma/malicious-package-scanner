#!/usr/bin/env node
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { isPositiveNumber, loadConfig } from "./config.js";
import { ScannerUnavailableError } from "./osv-binary.js";
import {
  formatCoverage,
  renderHtml,
  renderJson,
  renderMarkdown,
  renderText,
} from "./reporters.js";
import { runScan } from "./scan.js";
import { TOOL_VERSION } from "./version.js";

const FORMAT_EXTENSIONS = {
  text: "txt",
  json: "json",
  markdown: "md",
  html: "html",
} as const;
type Format = keyof typeof FORMAT_EXTENSIONS;
const ALL_FORMATS = Object.keys(FORMAT_EXTENSIONS) as Format[];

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

type CliOptions = {
  rootDir: string;
  configPath: string;
  formats: Format[];
  outputBasePath?: string;
  offline?: boolean;
  noOverrides: boolean;
  noDownload: boolean;
  cacheTtlHours?: number;
  maxDatabaseAgeHours?: number;
};

/** Every flag that takes a value shares this one failure mode — argv[++i] running off the end of
 * the array (or into the next flag) — so it's validated once here rather than at each call site. */
function requireValue(argv: string[], i: number, flag: string): string {
  const value = argv[i];
  if (value === undefined || value.startsWith("--")) {
    throw new Error(`Missing value for ${flag}\n\n${USAGE}`);
  }
  return value;
}

function requireHours(argv: string[], i: number, flag: string): number {
  const raw = requireValue(argv, i, flag);
  const hours = Number(raw);
  if (!isPositiveNumber(hours)) {
    throw new Error(
      `Invalid ${flag} value: "${raw}" must be a positive number of hours\n\n${USAGE}`,
    );
  }
  return hours;
}

function parseArgs(argv: string[]): CliOptions {
  let rootDir = process.cwd();
  let formats: Format[] = ["text"];
  let outputBasePath: string | undefined;
  let offline: boolean | undefined;
  let noOverrides = false;
  let noDownload = false;
  let cacheTtlHours: number | undefined;
  let maxDatabaseAgeHours: number | undefined;
  let configPath: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case "-h":
      case "--help":
        process.stdout.write(USAGE);
        process.exit(0);
        break;
      case "-v":
      case "--version":
        process.stdout.write(`${TOOL_VERSION}\n`);
        process.exit(0);
        break;
      case "--root":
        rootDir = path.resolve(requireValue(argv, ++i, arg));
        break;
      case "--config":
        configPath = requireValue(argv, ++i, arg);
        break;
      case "--format":
        formats = parseFormats(requireValue(argv, ++i, arg));
        break;
      case "--output":
        outputBasePath = requireValue(argv, ++i, arg);
        break;
      case "--offline":
        offline = true;
        break;
      case "--no-overrides":
        noOverrides = true;
        break;
      case "--no-download":
        noDownload = true;
        break;
      case "--cache-ttl-hours":
        cacheTtlHours = requireHours(argv, ++i, arg);
        break;
      case "--max-db-age-hours":
        maxDatabaseAgeHours = requireHours(argv, ++i, arg);
        break;
      default:
        throw new Error(`Unknown option: ${arg}\n\n${USAGE}`);
    }
  }

  return {
    rootDir,
    configPath:
      configPath ?? path.join(rootDir, "malicious-package-scanner.config.json"),
    formats,
    outputBasePath,
    offline,
    noOverrides,
    noDownload,
    cacheTtlHours,
    maxDatabaseAgeHours,
  };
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

const RENDERERS: Record<
  Format,
  (report: Awaited<ReturnType<typeof runScan>>) => string
> = {
  text: renderText,
  json: renderJson,
  markdown: renderMarkdown,
  html: renderHtml,
};

async function main(): Promise<void> {
  const options = parseArgs(process.argv.slice(2));

  if (!options.outputBasePath && options.formats.length > 1) {
    throw new Error(
      "--format with multiple formats requires --output (stdout can only carry one format).",
    );
  }

  const fileConfig = loadConfig(options.configPath);
  const config = {
    ...fileConfig,
    overrides: options.noOverrides ? [] : fileConfig.overrides,
    offline: options.offline ?? fileConfig.offline,
    cacheTtlHours: options.cacheTtlHours ?? fileConfig.cacheTtlHours,
    maxDatabaseAgeHours:
      options.maxDatabaseAgeHours ?? fileConfig.maxDatabaseAgeHours,
  };

  const report = await runScan({
    rootDir: options.rootDir,
    config,
    allowDownload: !options.noDownload,
  });

  for (const format of options.formats) {
    // Text files end with exactly one newline, whichever renderer produced them.
    const rendered = `${RENDERERS[format](report).trimEnd()}\n`;
    if (options.outputBasePath) {
      const filePath = `${options.outputBasePath}.${FORMAT_EXTENSIONS[format]}`;
      mkdirSync(path.dirname(filePath), { recursive: true });
      writeFileSync(filePath, rendered);
      process.stderr.write(`Wrote ${filePath}\n`);
    } else {
      process.stdout.write(rendered);
    }
  }

  // The text report already is this summary; repeat it only alongside other formats.
  if (options.outputBasePath || !options.formats.includes("text")) {
    process.stderr.write(
      `${report.findings.length} known-malicious package(s) found, ${report.suppressed.length} suppressed by override (scanned ${formatCoverage(report)}).\n`,
    );
  }
  process.exitCode = report.findings.length > 0 ? 1 : 0;
}

main().catch((error) => {
  process.stderr.write(
    `${error instanceof Error ? error.message : String(error)}\n`,
  );
  process.exitCode = error instanceof ScannerUnavailableError ? 3 : 2;
});
