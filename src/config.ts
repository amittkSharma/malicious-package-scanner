import { existsSync, readFileSync } from "node:fs";
import type { PackageManager, ScannerConfig } from "./types.js";

const DEFAULT_CACHE_TTL_HOURS = 24;
const PACKAGE_MANAGERS: readonly PackageManager[] = ["npm", "yarn", "pnpm"];
const CONFIG_KEYS = [
  "packageManagers",
  "overrides",
  "cacheTtlHours",
  "offline",
];
const OVERRIDE_KEYS = ["name", "version", "reason", "expiresAt"];

/** Opt-in config: a missing file just means defaults (all three package managers, no overrides,
 * 24h cache TTL, online). Callers can rely on every field always being populated, whether or not
 * a config file exists. */
export function loadConfig(configPath: string): Required<ScannerConfig> {
  const parsed: ScannerConfig = existsSync(configPath)
    ? readConfigFile(configPath)
    : {};
  return {
    packageManagers: parsed.packageManagers ?? [...PACKAGE_MANAGERS],
    overrides: parsed.overrides ?? [],
    cacheTtlHours: parsed.cacheTtlHours ?? DEFAULT_CACHE_TTL_HOURS,
    offline: parsed.offline ?? false,
  };
}

function readConfigFile(configPath: string): ScannerConfig {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(configPath, "utf8"));
  } catch (error) {
    throw new Error(
      `Failed to parse config file at ${configPath}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const problem = findConfigProblem(parsed);
  if (problem) {
    throw new Error(`Invalid config file at ${configPath}: ${problem}`);
  }
  return parsed as ScannerConfig;
}

/** The config decides what gets suppressed, so it is validated strictly: a wrong type or a
 * misspelled key (e.g. "expiresat") must fail loudly instead of silently changing what the scan
 * reports. */
function findConfigProblem(config: unknown): string | undefined {
  if (!isPlainObject(config)) {
    return "expected a JSON object";
  }
  const unknownKey = findUnknownKey(config, CONFIG_KEYS);
  if (unknownKey) {
    return `unknown key "${unknownKey}"`;
  }
  const { packageManagers, overrides, cacheTtlHours, offline } = config;
  if (
    packageManagers !== undefined &&
    !(
      Array.isArray(packageManagers) &&
      packageManagers.length > 0 &&
      packageManagers.every((pm) => PACKAGE_MANAGERS.includes(pm))
    )
  ) {
    return `"packageManagers" must be a non-empty list of ${PACKAGE_MANAGERS.join(", ")}`;
  }
  if (
    cacheTtlHours !== undefined &&
    !(
      typeof cacheTtlHours === "number" &&
      Number.isFinite(cacheTtlHours) &&
      cacheTtlHours > 0
    )
  ) {
    return `"cacheTtlHours" must be a positive number`;
  }
  if (offline !== undefined && typeof offline !== "boolean") {
    return `"offline" must be true or false`;
  }
  if (overrides === undefined) {
    return undefined;
  }
  if (!Array.isArray(overrides)) {
    return `"overrides" must be a list`;
  }
  for (const [index, override] of overrides.entries()) {
    const problem = findOverrideProblem(override);
    if (problem) {
      return `overrides[${index}]: ${problem}`;
    }
  }
  return undefined;
}

function findOverrideProblem(override: unknown): string | undefined {
  if (!isPlainObject(override)) {
    return "expected an object";
  }
  const unknownKey = findUnknownKey(override, OVERRIDE_KEYS);
  if (unknownKey) {
    return `unknown key "${unknownKey}"`;
  }
  if (!isNonEmptyString(override.name)) {
    return `"name" must be a non-empty string`;
  }
  if (!isNonEmptyString(override.reason)) {
    return `"reason" must be a non-empty string`;
  }
  if (override.version !== undefined && !isNonEmptyString(override.version)) {
    return `"version" must be a non-empty string`;
  }
  if (override.expiresAt !== undefined && !isCalendarDate(override.expiresAt)) {
    return `"expiresAt" must be a real date in YYYY-MM-DD form, e.g. "2026-12-31"`;
  }
  return undefined;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function findUnknownKey(
  value: Record<string, unknown>,
  allowed: readonly string[],
): string | undefined {
  return Object.keys(value).find((key) => !allowed.includes(key));
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

/** Date.parse alone accepts "2026-02-31" (rolling it to March 3rd), so the parsed date must also
 * round-trip back to the same YYYY-MM-DD string. */
function isCalendarDate(value: unknown): boolean {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return false;
  }
  const time = Date.parse(value);
  return !Number.isNaN(time) && new Date(time).toISOString().startsWith(value);
}
