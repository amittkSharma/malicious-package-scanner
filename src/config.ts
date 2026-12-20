import { existsSync, readFileSync } from "node:fs";
import type { PackageManager, ScannerConfig } from "./types.js";

const DEFAULT_CACHE_TTL_HOURS = 4;
const DEFAULT_MAX_DATABASE_AGE_HOURS = 72;
const PACKAGE_MANAGERS: readonly PackageManager[] = ["npm", "yarn", "pnpm"];
const HOURS_KEYS = ["cacheTtlHours", "maxDatabaseAgeHours"];
const CONFIG_KEYS = ["packageManagers", "overrides", "offline", ...HOURS_KEYS];
const OVERRIDE_KEYS = ["advisoryId", "reason", "expiresAt"];
const MAX_OVERRIDE_DAYS = 180;
const DAY_MS = 24 * 60 * 60 * 1000;

/** Opt-in config: a missing file just means defaults (all three package managers, no overrides,
 * 4h cache TTL, 72h maximum database age, online). Callers can rely on every field always being
 * populated, whether or not a config file exists. */
export function loadConfig(
  configPath: string,
  now: Date = new Date(),
): Required<ScannerConfig> {
  const parsed: ScannerConfig = existsSync(configPath)
    ? readConfigFile(configPath, now)
    : {};
  return {
    packageManagers: parsed.packageManagers ?? [...PACKAGE_MANAGERS],
    overrides: parsed.overrides ?? [],
    cacheTtlHours: parsed.cacheTtlHours ?? DEFAULT_CACHE_TTL_HOURS,
    maxDatabaseAgeHours:
      parsed.maxDatabaseAgeHours ?? DEFAULT_MAX_DATABASE_AGE_HOURS,
    offline: parsed.offline ?? false,
  };
}

function readConfigFile(configPath: string, now: Date): ScannerConfig {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(configPath, "utf8"));
  } catch (error) {
    throw new Error(
      `Failed to parse config file at ${configPath}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const problem = findConfigProblem(parsed, now);
  if (problem) {
    throw new Error(`Invalid config file at ${configPath}: ${problem}`);
  }
  return parsed as ScannerConfig;
}

/** The config decides what gets suppressed, so it is validated strictly: a wrong type or a
 * misspelled key (e.g. "expiresat") must fail loudly instead of silently changing what the scan
 * reports. */
function findConfigProblem(config: unknown, now: Date): string | undefined {
  if (!isPlainObject(config)) {
    return "expected a JSON object";
  }
  const unknownKey = findUnknownKey(config, CONFIG_KEYS);
  if (unknownKey) {
    return `unknown key "${unknownKey}"`;
  }
  const { packageManagers, overrides, offline } = config;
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
  for (const key of HOURS_KEYS) {
    if (config[key] !== undefined && !isPositiveNumber(config[key])) {
      return `"${key}" must be a positive number of hours`;
    }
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
    const problem = findOverrideProblem(override, now);
    if (problem) {
      return `overrides[${index}]: ${problem}`;
    }
  }
  return undefined;
}

function findOverrideProblem(override: unknown, now: Date): string | undefined {
  if (!isPlainObject(override)) {
    return "expected an object";
  }
  const unknownKey = findUnknownKey(override, OVERRIDE_KEYS);
  if (unknownKey) {
    return `unknown key "${unknownKey}"`;
  }
  if (!isNonEmptyString(override.advisoryId)) {
    return `"advisoryId" must be a non-empty string, e.g. "MAL-2026-6486"`;
  }
  if (!isNonEmptyString(override.reason)) {
    return `"reason" must be a non-empty string`;
  }
  if (!isCalendarDate(override.expiresAt)) {
    return `"expiresAt" must be a real date in YYYY-MM-DD form, e.g. "2026-12-31"`;
  }
  if (
    Date.parse(override.expiresAt) - now.getTime() >
    MAX_OVERRIDE_DAYS * DAY_MS
  ) {
    return `"expiresAt" must be at most ${MAX_OVERRIDE_DAYS} days away, so accepted risks get revisited`;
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

export function isPositiveNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value > 0;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim() !== "";
}

/** Date.parse alone accepts "2026-02-31" (rolling it to March 3rd), so the parsed date must also
 * round-trip back to the same YYYY-MM-DD string. */
function isCalendarDate(value: unknown): value is string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return false;
  }
  const time = Date.parse(value);
  return !Number.isNaN(time) && new Date(time).toISOString().startsWith(value);
}
