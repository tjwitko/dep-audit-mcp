import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, realpathSync, symlinkSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";

import { fileURLToPath } from "url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

import { scanArgs, SCAN_EXCLUDES, downloadedModules, scanTracked } from "../index.mjs";

const SERVER = fileURLToPath(new URL("../index.mjs", import.meta.url));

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
const NO_PACKAGES = "# no packages\n";
const GIT_ENV = ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX", "GIT_COMMON_DIR", "GIT_NAMESPACE"];
const gitIn = (cwd, ...a) => {
  const env = { ...process.env };
  for (const k of GIT_ENV) delete env[k];
  const r = spawnSync("git", ["-C", cwd, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always", ...a], { encoding: "utf8", env });
  assert.equal(r.status, 0, r.stderr);
};
function project({ tracked = {}, files = {}, repo = true }, fn) {
  const top = realpathSync(mkdtempSync(path.join(tmpdir(), "tracked-lockfiles-")));
  const dir = path.join(top, "proj");
  const write = (d, o) => {
    for (const [rel, text] of Object.entries(o)) {
      mkdirSync(path.dirname(path.join(d, rel)), { recursive: true });
      writeFileSync(path.join(d, rel), text);
    }
  };
  try {
    write(dir, { "README.md": "x\n", ...tracked });
    if (repo) {
      gitIn(dir, "init", "-q", "-b", "main");
      gitIn(dir, "add", "-A", "-f");
      gitIn(dir, "commit", "-qm", "x");
    }
    write(dir, files);
    return fn(dir, { top, write });
  } finally {
    rmSync(top, { recursive: true, force: true });
  }
}
const starts = (dir) => downloadedModules(dir).starts.map((d) => path.relative(dir, d));
const excludes = (dir) => downloadedModules(dir).excludes.map((d) => path.relative(dir, d)).sort();

test("a directory holding tracked files is walked, the untracked directories in it left out", () => {
  project(
    {
      tracked: { ".external_modules/app/a.lock": NO_PACKAGES, ".external_modules/a/.external_modules/b/x": "x\n" },
      files: { ".external_modules/github.com/x/y/poetry.lock": NO_PACKAGES, ".external_modules/app/new/uv.lock": NO_PACKAGES, "tf/.terraform/modules/z/uv.lock": NO_PACKAGES },
    },
    (dir) => {
      assert.deepEqual(starts(dir), [".external_modules"]);
      assert.deepEqual(excludes(dir), [".external_modules/app/new", ".external_modules/github.com"]);
      const { owns } = downloadedModules(dir);
      assert.equal(owns(path.join(dir, ".external_modules/app/a.lock")), true);
      assert.equal(owns(path.join(dir, ".external_modules/app/b.lock")), false);
      // Neither a hook's environment nor a pathspec variable changes what is tracked.
      const vars = { GIT_DIR: path.join(tmpdir(), "nowhere", ".git"), GIT_INDEX_FILE: path.join(tmpdir(), "nowhere", "index"), GIT_LITERAL_PATHSPECS: "1" };
      const saved = Object.fromEntries(Object.keys(vars).map((k) => [k, process.env[k]]));
      Object.assign(process.env, vars);
      try {
        assert.deepEqual(starts(dir), [".external_modules"]);
      } finally {
        for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  );
});

test("a submodule's files are the project's, under an excluded directory and in one of its own", () => {
  project({}, (dir, { top, write }) => {
    const mod = path.join(top, "mod");
    write(mod, { "a.lock": NO_PACKAGES, ".external_modules/in/b.lock": NO_PACKAGES });
    gitIn(mod, "init", "-q");
    gitIn(mod, "add", "-A", "-f");
    gitIn(mod, "commit", "-qm", "x");
    gitIn(dir, "submodule", "--quiet", "add", mod, ".external_modules/sub");
    gitIn(dir, "submodule", "--quiet", "add", mod, "vendor/mod");
    gitIn(dir, "commit", "-qm", "y");
    assert.deepEqual(starts(dir).sort(), [".external_modules", "vendor/mod/.external_modules"]);
    assert.equal(downloadedModules(dir).owns(path.join(dir, ".external_modules/sub/a.lock")), true);
    // Not checked out, it is listed as its directory, and what stands there is the project's.
    const clone = path.join(top, "clone");
    gitIn(top, "clone", "-q", dir, clone);
    assert.deepEqual(starts(clone), [".external_modules"]);
    assert.equal(downloadedModules(clone).owns(path.join(clone, ".external_modules/sub/a.lock")), true);
  });
});

test("where git cannot say, the directories are left out by name and named", () => {
  project({ files: { "tf/.external_modules/app/uv.lock": NO_PACKAGES, "tf/.terraform/x": "x\n" }, repo: false }, (dir) => {
    const d = downloadedModules(dir);
    assert.deepEqual(d.starts, []);
    assert.deepEqual(d.skippedByName.sort(), ["tf/.external_modules", "tf/.terraform"]);
  });
  // The refused ownership check: git exits 128 with the repository there.
  project({ tracked: { ".external_modules/app/uv.lock": NO_PACKAGES } }, (dir) => {
    const d = downloadedModules(dir, () => ({ status: 128, stdout: "", stderr: "fatal: detected dubious ownership" }));
    assert.deepEqual([d.starts, d.skippedByName], [[], [".external_modules"]]);
  });
});

test("a symlinked directory is not entered", () => {
  project({}, (dir, { top, write }) => {
    write(path.join(top, "outside"), { "uv.lock": NO_PACKAGES });
    symlinkSync(path.join(top, "outside"), path.join(dir, ".external_modules"));
    gitIn(dir, "add", "-A", "-f");
    assert.deepEqual(downloadedModules(dir).starts, []);
  });
});

// What the scan is asked for, and what is kept of its answer, without osv-scanner or a network.
test("only results for tracked files are kept, and a tracked file it could not read is an error", () => {
  const modules = { starts: ["/p/.external_modules"], excludes: ["/p/.external_modules/dl", "/p/.external_modules/a,b"], owns: (f) => f.startsWith("/p/.external_modules/own") };
  const result = (p) => ({ source: { path: p, type: "lockfile" }, packages: [] });
  const stdout = JSON.stringify({ results: [result("/p/.external_modules/own/gems.locked"), result("/p/.external_modules/x/gems.locked")] });
  let args;
  const answer = (over) => (cmd, a) => {
    args = a;
    return { status: 1, stdout, stderr: "", ...over };
  };
  assert.deepEqual(scanTracked(modules, answer({})).results.map((r) => r.source.path), ["/p/.external_modules/own/gems.locked"]);
  assert.deepEqual(args, ["scan", "--no-ignore", "--experimental-exclude=/p/.external_modules/dl", "-r", "/p/.external_modules", "--format", "json"]);
  const bad = (f) => `Error during extraction: (extracting as javascript/packagelockjson) ${f}: could not extract: invalid character 'x'\n`;
  assert.match(scanTracked(modules, answer({ stderr: bad("p/.external_modules/own/package-lock.json") })).error, /could not read a lockfile committed.*own\/package-lock\.json/);
  assert.equal(scanTracked(modules, answer({ stderr: bad("p/.external_modules/x/package-lock.json") })).error, undefined);
  assert.match(scanTracked(modules, answer({ status: 127, stdout: "" })).error, /failed: osv-scanner did not produce a result/);
  assert.deepEqual(scanTracked(modules, answer({ status: 128, stdout: "" })), { results: [] });
});

// Through the server: what v1.0.4 reported for a committed file, whatever its name.
async function check(dir) {
  const client = new Client({ name: "test", version: "0" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [SERVER], env: { PATH: process.env.PATH, HOME: process.env.HOME, SCAN_ROOT: dir }, stderr: "ignore" }));
  try {
    const r = await client.callTool({ name: "check_dependencies", arguments: { directory: "." } });
    return { isError: r.isError === true, text: r.content[0].text };
  } finally {
    await client.close();
  }
}

test("a committed gems.locked is scanned and an untracked one is not, through the server", { skip: !haveScanner && "osv-scanner not installed" }, async (t) => {
  const GEMS = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.0.1)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n";
  const inProject = (p, fn) => new Promise((resolve, reject) => {
    const top = realpathSync(mkdtempSync(path.join(tmpdir(), "gems-")));
    const dir = path.join(top, "proj");
    const write = (o) => Object.entries(o || {}).forEach(([rel, text]) => {
      mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      writeFileSync(path.join(dir, rel), text);
    });
    write({ "README.md": "x\n", ...p.tracked });
    if (p.repo !== false) {
      gitIn(dir, "init", "-q");
      gitIn(dir, "add", "-A", "-f");
      gitIn(dir, "commit", "-qm", "x");
    }
    write(p.files);
    check(dir).then(fn).then(resolve, reject).finally(() => rmSync(top, { recursive: true, force: true }));
  });
  const offline = (r) => r.isError && /network|lookup|connect|timeout|no such host/i.test(r.text);
  let unreachable = false;
  await inProject({ tracked: { ".external_modules/app/gems.locked": GEMS } }, (r) => {
    if (offline(r)) return void (unreachable = true);
    const report = JSON.parse(r.text);
    assert.equal(report.scanned, true, r.text);
    assert.ok(report.findings.some((f) => f.package === "rack"), r.text);
  });
  if (unreachable) return t.skip("osv.dev could not be reached");
  await inProject({ files: { ".external_modules/app/gems.locked": GEMS } }, (r) => assert.equal(JSON.parse(r.text).scanned, false, r.text));
  await inProject({ files: { ".external_modules/app/gems.locked": GEMS }, repo: false }, (r) => {
    const report = JSON.parse(r.text);
    assert.equal(report.scanned, false);
    assert.deepEqual(report.skippedByName.directories, [".external_modules"]);
  });
  await inProject({ tracked: { ".external_modules/app/gems.locked": GEMS, ".external_modules/app/package-lock.json": "x" } }, (r) => {
    assert.equal(r.isError, true);
    assert.match(r.text, /app\/package-lock\.json/);
  });
  // Committed over a .gitignore, and one that names a requirements file outside the directory.
  await inProject({ tracked: { ".gitignore": ".external_modules/\n", "base.txt": "jinja2==2.4.1\n", ".external_modules/app/requirements.txt": "-r ../../base.txt\n" } }, (r) =>
    assert.ok(JSON.parse(r.text).findings.some((f) => f.package === "jinja2"), r.text)
  );
});

// On macOS a committed file can be on disk under another case or Unicode form than git lists, with a
// clean git status. Where names are told apart, the two are two files and both are read.
test("a committed file whose name on disk differs in case or Unicode form is the project's own", () => {
  const E = "\u00e9";
  for (const [committed, onDisk] of [
    [".external_modules/App/gems.locked", ".external_modules/app/gems.locked"],
    [`.external_modules/${E.normalize("NFC")}/gems.locked`, `.external_modules/${E.normalize("NFD")}/gems.locked`],
    [`.external_modules/${E.normalize("NFD")}/gems.locked`, `.external_modules/${E.normalize("NFC")}/gems.locked`],
    ["App/.External_Modules/gems.locked", "app/.external_modules/gems.locked"],
  ]) {
    project({ tracked: { [committed]: NO_PACKAGES } }, (dir, { write }) => {
      rmSync(path.join(dir, committed.split("/")[0]), { recursive: true });
      write(dir, { [onDisk]: NO_PACKAGES });
      const d = downloadedModules(dir);
      assert.deepEqual([d.starts.length, d.excludes, d.owns(path.join(dir, onDisk))], [1, [], true], committed);
    });
  }
});
