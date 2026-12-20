import assert from "node:assert/strict";
import { test } from "node:test";
import * as api from "../dist/index.js";

test("public API: exactly the 1.0 surface, so internals can change without a major release", () => {
  assert.deepEqual(Object.keys(api).sort(), [
    "loadConfig",
    "renderHtml",
    "renderJson",
    "renderMarkdown",
    "renderText",
    "runScan",
  ]);
});
