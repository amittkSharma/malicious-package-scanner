import type { ScannerConfig } from "./types.js";
/** Opt-in config: a missing file just means defaults (all three package managers, no overrides,
 * 4h cache TTL, 72h maximum database age, online). Callers can rely on every field always being
 * populated, whether or not a config file exists. */
export declare function loadConfig(configPath: string, now?: Date): Required<ScannerConfig>;
export declare function isPositiveNumber(value: unknown): value is number;
