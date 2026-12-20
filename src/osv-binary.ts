import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { cacheRoot } from "./osv-cache.js";
import {
  OSV_SCANNER_PINS,
  OSV_SCANNER_VERSION,
  type OsvScannerPin,
} from "./osv-pins.js";
import type { ScanReport } from "./types.js";

const GITHUB_RELEASES =
  "https://github.com/google/osv-scanner/releases/download";
const DOWNLOAD_TIMEOUT_MS = 5 * 60 * 1000;
const VERSION_CHECK_TIMEOUT_MS = 30 * 1000;
const LOOPBACK_HOSTS = ["localhost", "127.0.0.1", "[::1]"];

const HOW_TO_PROVIDE = `Ways to provide osv-scanner:
  - Allow the one-time download. It needs access to github.com, or set MPS_OSV_MIRROR to an
    https:// mirror of the osv-scanner releases. The download is checked against SHA-256 hashes
    pinned in this package either way.
  - Install osv-scanner yourself (https://github.com/google/osv-scanner/releases) and set
    OSV_SCANNER_PATH to the absolute path of the binary.
  - Copy this tool's cache directory from a machine that has it, and set MPS_CACHE_DIR to it.`;

/** Distinct from other failures so the CLI can exit with its own code (3): the scan never ran,
 * which callers may want to handle differently from a scan error. */
export class ScannerUnavailableError extends Error {}

export type OsvScanner = ScanReport["osvScanner"] & { path: string };

export type ResolveOsvScannerOptions = {
  allowDownload: boolean;
  /** Completes "It can't be downloaded because …" when allowDownload is false. */
  noDownloadReason?: string;
  /** The rest default to the real environment and pins; tests substitute them. */
  env?: NodeJS.ProcessEnv;
  platformKey?: string;
  version?: string;
  pins?: Readonly<Record<string, OsvScannerPin>>;
};

/** Decides which osv-scanner binary runs. Only two kinds of binary are ever executed, both by
 * absolute path:
 *   1. OSV_SCANNER_PATH — the user's explicit choice, version-checked (not hash-checked: the user
 *      vouches for it, and reports say so).
 *   2. This tool's own copy of the pinned release, whose SHA-256 is checked against the hash pinned
 *      in osv-pins.ts on every run, and which is downloaded (and checked) on first use.
 * An osv-scanner on PATH is deliberately ignored: which binary that is depends on the machine
 * (and on Windows can be one planted in the scanned directory). */
export async function resolveOsvScanner(
  options: ResolveOsvScannerOptions,
): Promise<OsvScanner> {
  const env = options.env ?? process.env;
  if (env.OSV_SCANNER_PATH) {
    return checkUserScanner(env.OSV_SCANNER_PATH);
  }

  const platformKey =
    options.platformKey ?? `${process.platform}-${process.arch}`;
  const version = options.version ?? OSV_SCANNER_VERSION;
  const pin = (options.pins ?? OSV_SCANNER_PINS)[platformKey];
  if (!pin) {
    throw new ScannerUnavailableError(
      `No pinned osv-scanner build for ${platformKey}.\n\n${HOW_TO_PROVIDE}`,
    );
  }
  const scanner: OsvScanner = {
    path: path.join(cacheRoot(env), `osv-scanner-v${version}`, pin.asset),
    version,
    source: "pinned",
  };

  let problem = `osv-scanner ${version} isn't in the cache yet (${scanner.path}).`;
  if (existsSync(scanner.path)) {
    if (fileSha256(scanner.path) === pin.sha256) {
      return scanner;
    }
    // Never run a binary that doesn't match the pin, and don't leave it around to be run later.
    rmSync(scanner.path, { force: true });
    problem = `The cached osv-scanner at ${scanner.path} failed SHA-256 verification and was deleted.`;
  }

  const blockedBecause = !options.allowDownload
    ? (options.noDownloadReason ?? "downloading is turned off")
    : env.MPS_NO_DOWNLOAD === "1"
      ? "downloading is turned off (MPS_NO_DOWNLOAD=1)"
      : undefined;
  if (blockedBecause) {
    throw new ScannerUnavailableError(
      `${problem} It can't be downloaded because ${blockedBecause}.\n\n${HOW_TO_PROVIDE}`,
    );
  }

  const url = `${releaseBaseUrl(env)}/v${version}/${pin.asset}`;
  process.stderr.write(
    `${problem} Downloading and verifying it (one time, about 55 MB)...\n`,
  );
  try {
    await downloadVerified(url, pin.sha256, scanner.path);
  } catch (error) {
    throw new ScannerUnavailableError(
      `${errorMessage(error)}\n\n${HOW_TO_PROVIDE}`,
    );
  }
  return scanner;
}

/** Downloads url and installs it at destination only if its SHA-256 equals expectedSha256.
 * Written to a temporary file in the same directory and renamed into place, so destination is
 * either absent or complete — never a partial binary. */
export async function downloadVerified(
  url: string,
  expectedSha256: string,
  destination: string,
): Promise<void> {
  let body: Buffer;
  try {
    const response = await fetch(url, {
      signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS),
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    body = Buffer.from(await response.arrayBuffer());
  } catch (error) {
    throw new Error(`Couldn't download ${url}: ${errorMessage(error)}`);
  }

  const actualSha256 = sha256(body);
  if (actualSha256 !== expectedSha256) {
    throw new Error(
      `Refusing ${url}: its SHA-256 (${actualSha256}) does not match the pinned ${expectedSha256}. Nothing was installed.`,
    );
  }

  mkdirSync(path.dirname(destination), { recursive: true });
  const temporary = `${destination}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    writeFileSync(temporary, body, { mode: 0o755 });
    try {
      renameSync(temporary, destination);
    } catch (error) {
      // Windows can't replace a binary that a concurrent scan is running. That copy is fine to use
      // as long as it verifies.
      if (
        !(existsSync(destination) && fileSha256(destination) === expectedSha256)
      ) {
        throw error;
      }
    }
  } finally {
    rmSync(temporary, { force: true });
  }
}

/** Defaults to GitHub Releases. A mirror (e.g. an Artifactory remote for GitHub releases) must use
 * the same "<base>/v<version>/<asset>" layout and https. Plain http is allowed only for loopback,
 * for testing a local mirror. */
function releaseBaseUrl(env: NodeJS.ProcessEnv): string {
  const mirror = env.MPS_OSV_MIRROR;
  if (!mirror) {
    return GITHUB_RELEASES;
  }
  let url: URL | undefined;
  try {
    url = new URL(mirror);
  } catch {
    url = undefined;
  }
  const allowed =
    url?.protocol === "https:" ||
    (url?.protocol === "http:" && LOOPBACK_HOSTS.includes(url.hostname));
  if (!allowed) {
    throw new Error(
      `MPS_OSV_MIRROR must be an https:// URL (got "${mirror}"). Downloads are checked against pinned hashes either way; https also keeps the transfer private.`,
    );
  }
  return mirror.replace(/\/+$/, "");
}

function checkUserScanner(scannerPath: string): OsvScanner {
  if (!path.isAbsolute(scannerPath)) {
    throw new ScannerUnavailableError(
      `OSV_SCANNER_PATH must be an absolute path (got "${scannerPath}"), so the binary that runs never depends on the current directory.`,
    );
  }
  if (!existsSync(scannerPath)) {
    throw new ScannerUnavailableError(
      `OSV_SCANNER_PATH points to ${scannerPath}, which does not exist.`,
    );
  }
  const version = readVersion(scannerPath);
  const [major] = parseVersion(OSV_SCANNER_VERSION);
  if (!isSupportedVersion(version)) {
    throw new ScannerUnavailableError(
      `OSV_SCANNER_PATH (${scannerPath}) is osv-scanner ${version}; this tool needs ${OSV_SCANNER_VERSION} or newer, below ${major + 1}.0.0.`,
    );
  }
  return { path: scannerPath, version, source: "OSV_SCANNER_PATH" };
}

function readVersion(scannerPath: string): string {
  let output: string;
  try {
    output = execFileSync(scannerPath, ["--version"], {
      encoding: "utf8",
      timeout: VERSION_CHECK_TIMEOUT_MS,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (error) {
    throw new ScannerUnavailableError(
      `Couldn't run OSV_SCANNER_PATH (${scannerPath}) --version: ${errorMessage(error)}`,
    );
  }
  const version = output.match(/osv-scanner version: (\d+\.\d+\.\d+)/)?.[1];
  if (!version) {
    throw new ScannerUnavailableError(
      `OSV_SCANNER_PATH (${scannerPath}) doesn't report an osv-scanner version.`,
    );
  }
  return version;
}

/** Same major version as the pin (the JSON output format this tool reads), and not older. */
function isSupportedVersion(version: string): boolean {
  const actual = parseVersion(version);
  const pinned = parseVersion(OSV_SCANNER_VERSION);
  if (actual[0] !== pinned[0]) {
    return false;
  }
  for (let i = 1; i < 3; i++) {
    if (actual[i] !== pinned[i]) {
      return actual[i] > pinned[i];
    }
  }
  return true;
}

function parseVersion(version: string): number[] {
  return version.split(".").map(Number);
}

function sha256(data: Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

function fileSha256(filePath: string): string {
  return sha256(readFileSync(filePath));
}

function errorMessage(error: unknown): string {
  if (!(error instanceof Error)) {
    return String(error);
  }
  const cause = (error.cause as { code?: string } | undefined)?.code;
  return cause ? `${error.message} (${cause})` : error.message;
}
