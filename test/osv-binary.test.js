import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import { homedir, tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import {
  downloadVerified,
  resolveOsvScanner,
  ScannerUnavailableError,
} from "../dist/osv-binary.js";
import { cacheRoot } from "../dist/osv-cache.js";
import { fakeOsvScanner, POSIX_ONLY } from "./helpers/fake-osv-scanner.js";

const BINARY = Buffer.from("pretend osv-scanner binary");
const BINARY_SHA256 = createHash("sha256").update(BINARY).digest("hex");
const TEST_PIN = {
  version: "9.9.9",
  platformKey: "test-platform",
  pins: {
    "test-platform": { asset: "osv-scanner_test", sha256: BINARY_SHA256 },
  },
};
const ASSET_ROUTE = "/v9.9.9/osv-scanner_test";

/** Serves `routes` ({ path: { body } | { redirect } }) on 127.0.0.1 and records every request. */
async function withServer(routes, fn) {
  const requests = [];
  const server = http.createServer((req, res) => {
    requests.push(req.url);
    const route = routes[req.url];
    if (!route) {
      res.writeHead(404).end();
    } else if (route.redirect) {
      res.writeHead(302, { location: route.redirect }).end();
    } else {
      res.writeHead(200).end(route.body);
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    return await fn(`http://127.0.0.1:${server.address().port}`, requests);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function tempDir() {
  return mkdtempSync(path.join(tmpdir(), "osv-binary-test-"));
}

/** Resolver options for the test pin, downloading from a local mirror into a fresh cache. */
function options(env, extra = {}) {
  return { allowDownload: true, env, ...TEST_PIN, ...extra };
}

function pinnedPath(cacheDir) {
  return path.join(cacheDir, "osv-scanner-v9.9.9", "osv-scanner_test");
}

// --- downloadVerified -------------------------------------------------------------------------

test("downloadVerified: installs the file only after its SHA-256 matches", async () => {
  const dest = path.join(tempDir(), "bin", "osv-scanner");
  await withServer({ "/a": { body: BINARY } }, async (base) => {
    await downloadVerified(`${base}/a`, BINARY_SHA256, dest);
  });
  assert.deepEqual(readFileSync(dest), BINARY);
  assert.deepEqual(readdirSync(path.dirname(dest)), ["osv-scanner"]);
  if (process.platform !== "win32") {
    assert.equal(statSync(dest).mode & 0o111, 0o111, "executable");
  }
});

test("downloadVerified: a hash mismatch is refused and nothing is written", async () => {
  const dir = tempDir();
  const dest = path.join(dir, "osv-scanner");
  await withServer({ "/a": { body: "tampered" } }, async (base) => {
    await assert.rejects(
      downloadVerified(`${base}/a`, BINARY_SHA256, dest),
      /Refusing .*SHA-256 .* does not match the pinned/,
    );
  });
  assert.deepEqual(readdirSync(dir), []);
});

test("downloadVerified: an HTTP error is reported and nothing is written", async () => {
  const dir = tempDir();
  await withServer({}, async (base) => {
    await assert.rejects(
      downloadVerified(`${base}/missing`, BINARY_SHA256, path.join(dir, "x")),
      /HTTP 404/,
    );
  });
  assert.deepEqual(readdirSync(dir), []);
});

test("downloadVerified: follows redirects (GitHub serves assets from another host)", async () => {
  const dest = path.join(tempDir(), "osv-scanner");
  await withServer(
    { "/a": { redirect: "/b" }, "/b": { body: BINARY } },
    async (base) => {
      await downloadVerified(`${base}/a`, BINARY_SHA256, dest);
    },
  );
  assert.deepEqual(readFileSync(dest), BINARY);
});

// --- resolveOsvScanner: pinned copy -----------------------------------------------------------

test("resolveOsvScanner: first run downloads and verifies the pinned build, later runs reuse it", async () => {
  const cacheDir = tempDir();
  await withServer(
    { [ASSET_ROUTE]: { body: BINARY } },
    async (base, requests) => {
      const env = { MPS_CACHE_DIR: cacheDir, MPS_OSV_MIRROR: base };
      const first = await resolveOsvScanner(options(env));
      assert.deepEqual(first, {
        path: pinnedPath(cacheDir),
        version: "9.9.9",
        source: "pinned",
      });
      const second = await resolveOsvScanner(options(env));
      assert.deepEqual(second, first);
      assert.deepEqual(requests, [ASSET_ROUTE]);
    },
  );
});

test("resolveOsvScanner: a tampered cached binary is deleted and downloaded again", async () => {
  const cacheDir = tempDir();
  mkdirSync(path.dirname(pinnedPath(cacheDir)), { recursive: true });
  writeFileSync(pinnedPath(cacheDir), "tampered");
  await withServer(
    { [ASSET_ROUTE]: { body: BINARY } },
    async (base, requests) => {
      await resolveOsvScanner(
        options({ MPS_CACHE_DIR: cacheDir, MPS_OSV_MIRROR: base }),
      );
      assert.deepEqual(requests, [ASSET_ROUTE]);
    },
  );
  assert.deepEqual(readFileSync(pinnedPath(cacheDir)), BINARY);
});

test("resolveOsvScanner: a tampered cached binary is never run, even when downloads are off", async () => {
  const cacheDir = tempDir();
  mkdirSync(path.dirname(pinnedPath(cacheDir)), { recursive: true });
  writeFileSync(pinnedPath(cacheDir), "tampered");
  await assert.rejects(
    resolveOsvScanner(
      options({ MPS_CACHE_DIR: cacheDir }, { allowDownload: false }),
    ),
    (error) =>
      error instanceof ScannerUnavailableError &&
      /failed SHA-256 verification/.test(error.message),
  );
  assert.equal(existsSync(pinnedPath(cacheDir)), false);
});

test("resolveOsvScanner: a mirror serving the wrong file is refused and nothing is cached", async () => {
  const cacheDir = tempDir();
  await withServer({ [ASSET_ROUTE]: { body: "evil" } }, async (base) => {
    await assert.rejects(
      resolveOsvScanner(
        options({ MPS_CACHE_DIR: cacheDir, MPS_OSV_MIRROR: base }),
      ),
      (error) =>
        error instanceof ScannerUnavailableError &&
        /Refusing/.test(error.message),
    );
  });
  assert.equal(existsSync(pinnedPath(cacheDir)), false);
});

for (const [description, opts] of [
  ["allowDownload is false", { allowDownload: false }],
  ["MPS_NO_DOWNLOAD=1 is set", { env: { MPS_NO_DOWNLOAD: "1" } }],
]) {
  test(`resolveOsvScanner: no binary and ${description} → ScannerUnavailableError listing the options`, async () => {
    await withServer(
      { [ASSET_ROUTE]: { body: BINARY } },
      async (base, requests) => {
        const env = {
          MPS_CACHE_DIR: tempDir(),
          MPS_OSV_MIRROR: base,
          ...opts.env,
        };
        await assert.rejects(
          resolveOsvScanner(
            options(env, { allowDownload: opts.allowDownload }),
          ),
          (error) =>
            error instanceof ScannerUnavailableError &&
            /OSV_SCANNER_PATH/.test(error.message) &&
            /MPS_OSV_MIRROR/.test(error.message) &&
            /downloading is turned off/.test(error.message),
        );
        assert.deepEqual(requests, []);
      },
    );
  });
}

test("resolveOsvScanner: a platform without a pinned build says how to provide one", async () => {
  await assert.rejects(
    resolveOsvScanner(
      options({ MPS_CACHE_DIR: tempDir() }, { platformKey: "plan9-x64" }),
    ),
    (error) =>
      error instanceof ScannerUnavailableError &&
      /No pinned osv-scanner build for plan9-x64/.test(error.message) &&
      /OSV_SCANNER_PATH/.test(error.message),
  );
});

for (const mirror of ["http://mirror.example/osv", "not a url"]) {
  test(`resolveOsvScanner: MPS_OSV_MIRROR "${mirror}" is rejected as a config error`, async () => {
    await assert.rejects(
      resolveOsvScanner(
        options({ MPS_CACHE_DIR: tempDir(), MPS_OSV_MIRROR: mirror }),
      ),
      (error) =>
        !(error instanceof ScannerUnavailableError) &&
        /MPS_OSV_MIRROR must be an https:\/\/ URL/.test(error.message),
    );
  });
}

test(
  "resolveOsvScanner: an osv-scanner on PATH or in the current directory is never used",
  POSIX_ONLY,
  async () => {
    const planted = fakeOsvScanner();
    const plantedDir = path.dirname(planted);
    const originalCwd = process.cwd();
    process.chdir(plantedDir);
    try {
      await assert.rejects(
        resolveOsvScanner(
          options(
            { MPS_CACHE_DIR: tempDir(), PATH: plantedDir },
            { allowDownload: false },
          ),
        ),
        ScannerUnavailableError,
      );
    } finally {
      process.chdir(originalCwd);
    }
  },
);

// --- resolveOsvScanner: OSV_SCANNER_PATH ------------------------------------------------------

test("resolveOsvScanner: OSV_SCANNER_PATH must be absolute", async () => {
  await assert.rejects(
    resolveOsvScanner(options({ OSV_SCANNER_PATH: "bin/osv-scanner" })),
    (error) =>
      error instanceof ScannerUnavailableError &&
      /OSV_SCANNER_PATH must be an absolute path/.test(error.message),
  );
});

test("resolveOsvScanner: OSV_SCANNER_PATH must exist", async () => {
  const missing = path.join(tempDir(), "osv-scanner");
  await assert.rejects(
    resolveOsvScanner(options({ OSV_SCANNER_PATH: missing })),
    (error) =>
      error instanceof ScannerUnavailableError &&
      /OSV_SCANNER_PATH points to .* which does not exist/.test(error.message),
  );
});

for (const version of ["2.5.9", "1.9.0", "3.0.0"]) {
  test(
    `resolveOsvScanner: OSV_SCANNER_PATH with osv-scanner ${version} is rejected`,
    POSIX_ONLY,
    async () => {
      await assert.rejects(
        resolveOsvScanner({
          allowDownload: true,
          env: { OSV_SCANNER_PATH: fakeOsvScanner({ version }) },
        }),
        (error) =>
          error instanceof ScannerUnavailableError &&
          new RegExp(
            `is osv-scanner ${version.replaceAll(".", "\\.")}; this tool needs 2\\.6\\.0 or newer, below 3\\.0\\.0`,
          ).test(error.message),
      );
    },
  );
}

for (const version of ["2.6.0", "2.6.1", "2.7.1", "2.10.0"]) {
  test(
    `resolveOsvScanner: OSV_SCANNER_PATH with osv-scanner ${version} is used and reported as such`,
    POSIX_ONLY,
    async () => {
      const scannerPath = fakeOsvScanner({ version });
      const resolved = await resolveOsvScanner({
        allowDownload: false,
        env: { OSV_SCANNER_PATH: scannerPath },
      });
      assert.deepEqual(resolved, {
        path: scannerPath,
        version,
        source: "OSV_SCANNER_PATH",
      });
    },
  );
}

// --- cacheRoot ----------------------------------------------------------------------------------

test("cacheRoot: MPS_CACHE_DIR wins over the platform default", () => {
  const dir = tempDir();
  assert.equal(
    cacheRoot({ MPS_CACHE_DIR: dir, XDG_CACHE_HOME: "/elsewhere" }),
    dir,
  );
});

test("cacheRoot: follows the platform convention", () => {
  if (process.platform === "win32") {
    assert.equal(
      cacheRoot({ LOCALAPPDATA: "C:\\Users\\a\\AppData\\Local" }),
      path.join("C:\\Users\\a\\AppData\\Local", "malicious-package-scanner"),
    );
  } else {
    assert.equal(
      cacheRoot({ XDG_CACHE_HOME: "/xdg" }),
      path.join("/xdg", "malicious-package-scanner"),
    );
    assert.equal(
      cacheRoot({}),
      path.join(homedir(), ".cache", "malicious-package-scanner"),
    );
  }
});
