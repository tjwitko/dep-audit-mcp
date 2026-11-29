import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync, symlinkSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";

import { scanArgs, SCAN_EXCLUDES, trackedLockfiles } from "../index.mjs";

const haveScanner = spawnSync("osv-scanner", ["--version"]).status === 0;

// wolfproof runs Checkov with --download-external-modules, which writes module sources into
// <terraform dir>/.external_modules/, inside the project. terraform-aws-lambda's examples carry
// their own lockfiles (examples/fixtures/python-app-uv/uv.lock), and a gate run after Checkov
// reported their CVEs as the project's. A manifest with no packages keeps this offline: osv-scanner
// reports each file it extracted on stderr before it queries anything.
test("module sources a tool downloaded into the project are not scanned", { skip: !haveScanner && "osv-scanner not installed" }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), "downloaded-modules-"));
  try {
    const modules = [
      "terraform/.external_modules/github.com/terraform-aws-modules/terraform-aws-lambda/0123abc/examples/fixtures/python-app1",
      ".external_modules/m",
      "terraform/.terraform/modules/lambda/examples/fixtures/python-app1",
    ];
    for (const m of modules) {
      mkdirSync(path.join(dir, m), { recursive: true });
      writeFileSync(path.join(dir, m, "requirements.txt"), "# no packages\n");
    }
    mkdirSync(path.join(dir, "app"));
    writeFileSync(path.join(dir, "app", "requirements.txt"), "# no packages\n");
    // Read without the exclusions, so the planted files are ones osv-scanner reads.
    const all = spawnSync("osv-scanner", ["scan", "-r", dir, "--format", "json"], { encoding: "utf8" });
    for (const m of modules) assert.match(all.stderr, new RegExp(`Scanned .*${m.split("/").pop()}/requirements\\.txt`), m);
    const r = spawnSync("osv-scanner", scanArgs(dir), { encoding: "utf8" });
    assert.doesNotMatch(r.stderr, /flag provided but not defined/);
    assert.match(r.stderr, /Scanned .*app\/requirements\.txt/);
    assert.doesNotMatch(r.stderr, /Scanned .*(?:\.external_modules|\.terraform)\//);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The directories wolfproof's agent/skip-dirs.mjs lists that hold downloaded module sources. The two
// cannot share the constant (wolfproof loads this package as an optional control), so it is written
// here; a new one there that holds downloaded code belongs here too.
test("the excluded directories are the downloaded-module ones", () => {
  assert.deepEqual(SCAN_EXCLUDES, [".external_modules", ".terraform"]);
  assert.deepEqual(scanArgs("/p").slice(0, 3), ["scan", "--experimental-exclude=g:**/.external_modules", "--experimental-exclude=g:**/.terraform"]);
});

// Skipped by name alone, a project's own lockfile committed under .external_modules was left out and
// nothing said so: lodash 4.17.4 at .external_modules/app was reported ("NOT BLOCKING") with v1.0.4,
// and not at all with the exclusion. What git tracks there is the project's own.
test("lockfiles git tracks under an excluded directory are read, and untracked ones are not", () => {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "tracked-lockfiles-")));
  const git = (...a) => spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
  const write = (rel, text) => {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  };
  const LOCK = '{"name":"p","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"p","version":"1.0.0"},"node_modules/lodash":{"version":"4.17.4","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz"}}}\n';
  try {
    git("init", "-q", "-b", "main");
    write(".external_modules/app/package-lock.json", LOCK);
    write(".external_modules/app/package.json", "{}\n");
    write("README.md", "x\n");
    git("add", "-A");
    git("commit", "-qm", "x");
    // Downloaded after the commit, and so not tracked.
    write(".external_modules/github.com/x/y/examples/poetry.lock", "# no packages\n");
    write("terraform/.terraform/modules/z/uv.lock", "# no packages\n");
    assert.deepEqual(trackedLockfiles(dir), [path.join(dir, ".external_modules/app/package-lock.json")]);
    // A hook's environment does not change what is tracked.
    const saved = { ...process.env };
    process.env.GIT_DIR = path.join(tmpdir(), "nowhere", ".git");
    process.env.GIT_INDEX_FILE = path.join(tmpdir(), "nowhere", "index");
    try {
      assert.equal(trackedLockfiles(dir).length, 1);
    } finally {
      for (const k of ["GIT_DIR", "GIT_INDEX_FILE"]) if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    // A symlink out of the project is not followed, even tracked.
    const outside = realpathSync(mkdtempSync(path.join(tmpdir(), "outside-")));
    writeFileSync(path.join(outside, "yarn.lock"), "# no packages\n");
    symlinkSync(path.join(outside, "yarn.lock"), path.join(dir, ".external_modules/app/yarn.lock"));
    git("add", ".external_modules/app/yarn.lock");
    git("commit", "-qm", "link");
    assert.deepEqual(trackedLockfiles(dir), [path.join(dir, ".external_modules/app/package-lock.json")]);
    rmSync(outside, { recursive: true, force: true });
    // Outside a repository the directories stay excluded by name, and nothing is added back.
    const plain = mkdtempSync(path.join(tmpdir(), "no-repo-"));
    try {
      mkdirSync(path.join(plain, ".external_modules/app"), { recursive: true });
      writeFileSync(path.join(plain, ".external_modules/app/package-lock.json"), LOCK);
      assert.deepEqual(trackedLockfiles(plain), []);
    } finally {
      rmSync(plain, { recursive: true, force: true });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a file git tracks that osv-scanner does not read by itself is not passed to it", () => {
  const run = () => ({ status: 0, stdout: [".external_modules/a/package.json", ".external_modules/a/Cargo.toml", ".external_modules/a/uv.lock", ".external_modules/a/README.md"].join("\0") + "\0" });
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "names-")));
  try {
    mkdirSync(path.join(dir, ".external_modules/a"), { recursive: true });
    writeFileSync(path.join(dir, ".external_modules/a/uv.lock"), "# no packages\n");
    assert.deepEqual(trackedLockfiles(dir, run), [path.join(dir, ".external_modules/a/uv.lock")]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
