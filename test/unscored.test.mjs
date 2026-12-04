// An advisory with no severity score. The Go vulnerability database scores nothing, so a Go module
// whose advisories have no reviewed GitHub advisory carries no CVSS at all; osv-scanner gives its group
// an empty max_severity. Banded "unknown" and left out of `findings` whatever the threshold, it was
// counted and never shown, and the gate, which reads `findings`, blocked on none of them. An unscored
// advisory is not shown to be below the threshold, so it is returned with the findings, marked.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync, realpathSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { fileURLToPath } from "url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

import { summarizeFindings } from "../index.mjs";

const SERVER = fileURLToPath(new URL("../index.mjs", import.meta.url));

const vuln = (id) => ({ id, summary: `${id} summary`, affected: [{ package: { name: "golang.org/x/net" }, ranges: [{ events: [{ introduced: "0" }, { fixed: "0.60.0" }] }] }] });
const OSV = {
  results: [{
    source: { path: "/p/go.mod", type: "lockfile" },
    packages: [{
      package: { name: "golang.org/x/net", version: "0.57.0", ecosystem: "Go" },
      vulnerabilities: [vuln("GO-2026-0001"), vuln("GO-2026-0002"), vuln("GHSA-aaaa-bbbb-cccc"), vuln("GO-2026-0003")],
      // Two unscored groups, one scored high; GO-2026-0003 is in no group at all.
      groups: [{ ids: ["GO-2026-0001"], max_severity: "" }, { ids: ["GO-2026-0002"] }, { ids: ["GHSA-aaaa-bbbb-cccc"], max_severity: "7.5" }],
    }],
  }],
};

test("an advisory with no score is unknown and marked unscored, and one in no group is not dropped", () => {
  const r = summarizeFindings(OSV);
  assert.deepEqual(r.high.map((f) => f.id), ["GHSA-aaaa-bbbb-cccc"]);
  assert.deepEqual(r.unknown.map((f) => [f.id, f.unscored, f.fixedVersion]), [["GO-2026-0001", true, "0.60.0"], ["GO-2026-0002", true, "0.60.0"], ["GO-2026-0003", true, "0.60.0"]]);
  assert.equal(r.high[0].unscored, undefined);
});

async function check(osv, threshold) {
  const bin = realpathSync(mkdtempSync(path.join(tmpdir(), "osv-stub-")));
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "unscored-")));
  writeFileSync(path.join(dir, "go.mod"), "module example.com/x\n\ngo 1.22\n\nrequire golang.org/x/net v0.57.0\n");
  writeFileSync(
    path.join(bin, "osv-scanner"),
    `#!/usr/bin/env node\nif (process.argv[2] === "--version") { console.log("osv-scanner version: 2.4.0"); process.exit(0); }\nconsole.log(${JSON.stringify(JSON.stringify(osv))});\nprocess.exit(1);\n`,
    { mode: 0o755 }
  );
  const client = new Client({ name: "test", version: "0" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [SERVER], env: { PATH: `${bin}${path.delimiter}${process.env.PATH}`, HOME: process.env.HOME, SCAN_ROOT: dir }, stderr: "ignore" }));
  try {
    const r = await client.callTool({ name: "check_dependencies", arguments: { directory: ".", ...(threshold ? { severity_threshold: threshold } : {}) } });
    return JSON.parse(r.content[0].text);
  } finally {
    await client.close();
    rmSync(bin, { recursive: true, force: true });
    rmSync(dir, { recursive: true, force: true });
  }
}

test("unscored advisories are returned with the findings at any threshold, marked, through the server", async () => {
  for (const threshold of [undefined, "high", "critical", "low"]) {
    const report = await check(OSV, threshold);
    const unscored = report.findings.filter((f) => f.unscored === true).map((f) => f.id);
    assert.deepEqual(unscored, ["GO-2026-0001", "GO-2026-0002", "GO-2026-0003"], String(threshold));
    assert.equal(report.unscoredFindings, 3, String(threshold));
    assert.equal(report.counts.unknown, 3, String(threshold));
    // The scored one follows the threshold as before.
    assert.equal(report.findings.some((f) => f.id === "GHSA-aaaa-bbbb-cccc"), threshold !== "critical", String(threshold));
  }
});

test("with nothing unscored, the report is as it was, through the server", async () => {
  const scored = { results: [{ ...OSV.results[0], packages: [{ ...OSV.results[0].packages[0], vulnerabilities: [vuln("GHSA-aaaa-bbbb-cccc")], groups: [{ ids: ["GHSA-aaaa-bbbb-cccc"], max_severity: "7.5" }] }] }] };
  const report = await check(scored);
  assert.deepEqual(report.findings.map((f) => f.id), ["GHSA-aaaa-bbbb-cccc"]);
  assert.equal(report.unscoredFindings, 0);
  assert.equal(report.findings[0].unscored, undefined);
});
