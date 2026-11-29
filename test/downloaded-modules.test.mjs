import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { spawnSync } from "child_process";

import { scanArgs, SCAN_EXCLUDES } from "../index.mjs";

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
