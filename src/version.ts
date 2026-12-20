import { readFileSync } from "node:fs";

/** Read from package.json at runtime (dist/version.js → ../package.json), so the version is
 * defined in exactly one place. */
export const TOOL_VERSION: string = JSON.parse(
  readFileSync(new URL("../package.json", import.meta.url), "utf8"),
).version;
