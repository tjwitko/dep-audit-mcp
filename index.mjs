#!/usr/bin/env node

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { spawnSync } from "child_process";
import { readFileSync, readdirSync, realpathSync } from "fs";
import path from "path";
import { pathToFileURL } from "url";

// A stdio MCP server inherits its entire parent environment by default even though it only
// needs its own config vars — drop the rest, same guardrail as local-delegate-mcp. Called from
// main(), not as this file loads: importing it for its functions must not wipe the importer's
// environment. It did, and the tests that import it lost NODE_TEST_CONTEXT, so `npm test` reported
// each file as one test ("tests 3") and hid skips and counts inside them.
function sanitizeEnv(allowlist) {
  for (const key in process.env) {
    if (!allowlist.includes(key)) {
      delete process.env[key];
    }
  }
}

// Sole allowed scan boundary — defaults to this process's cwd (wherever the MCP client
// launched it from), same containment pattern as local-delegate-mcp's CONTEXT_ROOT. Prevents
// a careless/compromised `directory` argument from pointing the scanner somewhere unintended.
const SCAN_ROOT = path.resolve(process.env.SCAN_ROOT || process.cwd());

// Real paths, not resolved text. path.resolve() only normalises the string, so a symlink inside
// the root that points outside it passed, and a root reached through a symlink refused the real
// spelling of paths under it. Both the root and the target are resolved with realpathSync and the
// real target is what comes back, so the scanner reads the directory that was checked rather than
// a link that could be followed somewhere else. A target that does not exist is refused, except
// that a path below a link out of the root is refused as outside: the walk up to the nearest
// existing ancestor is there so a refusal never says what does or does not exist out there.
//
// The same function, line for line, is secret-guard-mcp's resolveScanPath, identity-guard-mcp's
// resolveScanPath and terraform-guard-mcp's resolveWorkingDir. Change them together.
export function resolveScanPath(relOrAbsPath, scanRoot) {
  const root = realpathOrNull(scanRoot);
  if (root === null) throw new Error(`containment root does not exist: ${scanRoot}`);
  const requested = path.resolve(root, relOrAbsPath);
  let existing = requested;
  let real = realpathOrNull(existing);
  while (real === null && path.dirname(existing) !== existing) {
    existing = path.dirname(existing);
    real = realpathOrNull(existing);
  }
  if (real === null || (real !== root && !real.startsWith(root + path.sep))) {
    throw new Error(`refuses to scan outside ${scanRoot}: ${relOrAbsPath}`);
  }
  if (existing !== requested) throw new Error(`does not exist: ${relOrAbsPath}`);
  return real;
}

function realpathOrNull(p) {
  try {
    return realpathSync(p);
  } catch {
    return null;
  }
}

// CVSS v3 qualitative severity bands (FIRST.org standard): 9.0-10.0 critical, 7.0-8.9 high,
// 4.0-6.9 moderate, 0.1-3.9 low, else unscored/unknown. OSV-Scanner reports a raw score
// string per finding group, not a pre-bucketed label, so this has to be done here.
export function severityBand(scoreStr) {
  const score = parseFloat(scoreStr);
  if (Number.isNaN(score)) return "unknown";
  if (score >= 9.0) return "critical";
  if (score >= 7.0) return "high";
  if (score >= 4.0) return "moderate";
  if (score > 0) return "low";
  return "unknown";
}

const SEVERITY_THRESHOLDS = ["low", "moderate", "high", "critical"];

// Maps raw osv-scanner JSON into severity-bucketed findings. `pkg` (not `package` — a reserved
// word in strict-mode/ESM JavaScript; the first draft used `package` as a loop variable and
// failed node --check with "Unexpected strict mode reserved word") for each ecosystem package.
//
// packagesWithFindings, not "packagesScanned": osv-scanner's JSON only lists packages that
// matched something — a clean scan returns `results: []` with no enumeration of what was
// actually checked (that count only exists in the CLI's human-readable stderr). Don't rename
// this back; "packagesScanned: 0" reads as "the scan didn't run," which is wrong.
export function summarizeFindings(osvResult) {
  const result = { critical: [], high: [], moderate: [], low: [], unknown: [], packagesWithFindings: 0 };
  if (!osvResult || !osvResult.results || osvResult.results.length === 0) {
    return result;
  }

  for (const resultItem of osvResult.results) {
    for (const pkg of resultItem.packages || []) {
      result.packagesWithFindings++;
      // A vulnerability in no group has no severity at all, as one in a group with none: it is
      // banded with them, not dropped.
      const grouped = new Set((pkg.groups || []).flatMap((g) => g.ids || []));
      const ungrouped = (pkg.vulnerabilities || []).filter((v) => v?.id && !grouped.has(v.id)).map((v) => v.id);
      for (const group of [...(pkg.groups || []), ...(ungrouped.length ? [{ ids: ungrouped }] : [])]) {
        const band = severityBand(group.max_severity);
        for (const groupId of group.ids || []) {
          const vulnerability = (pkg.vulnerabilities || []).find((v) => v.id === groupId);
          if (!vulnerability) continue;

          let fixedVersion = null;
          for (const affected of vulnerability.affected || []) {
            if (affected.package?.name !== pkg.package.name) continue;
            for (const range of affected.ranges || []) {
              const fixedEvent = (range.events || []).find((e) => e.fixed);
              if (fixedEvent) {
                fixedVersion = fixedEvent.fixed;
                break;
              }
            }
            if (fixedVersion) break;
          }

          result[band].push({
            package: pkg.package.name,
            version: pkg.package.version,
            ecosystem: pkg.package.ecosystem,
            id: vulnerability.id,
            summary: vulnerability.summary,
            cvssScore: group.max_severity,
            fixedVersion,
            // No score is not a low one: the caller is told, and decides (see check_dependencies).
            ...(band === "unknown" ? { unscored: true } : {}),
          });
        }
      }
    }
  }

  return result;
}

/**
 * What an osv-scanner run said, read by exit status before stdout.
 *
 * This was `JSON.parse(scan.stdout || "{}")`, and osv-scanner writes nothing to stdout when it has
 * nothing to scan (exit 128) or fails outright (127). Both became `{}`, which summarises to zero
 * findings: a project whose only manifest is a package.json -- which osv-scanner does not read
 * without a lockfile -- was reported clean, and so was a scanner that crashed.
 *
 * Exit codes are osv-scanner's: 0 nothing found, 1 vulnerabilities found, 127 general error, 128 no
 * package sources found. Anything else, and 0 or 1 without parseable JSON, is an error: a scan that
 * cannot be read is not a scan that found nothing.
 */
export function readScan(status, stdout, stderr = "") {
  if (status === 128) return { noSources: true };
  if (status === 0 || status === 1) {
    try {
      return { parsed: JSON.parse(stdout) };
    } catch {
      /* falls through to the error below */
    }
  }
  return {
    error: `osv-scanner did not produce a result (exit ${status ?? "none"}). stderr: ${stderr.slice(0, 2000) || "(empty)"}`,
  };
}

// Which packages this project declares itself, per ecosystem. A finding in one of these is in
// something the project chose; a transitive one arrived through something else.
//
// A deliverable met 28 high-and-critical findings by writing a section arguing they were SSH
// vulnerabilities in golang.org/x/crypto that could not affect code using only the standard
// library. That was true of the 22 x/crypto findings -- and it silently generalised over 6 more in
// github.com/jackc/pgx/v5, including a SQL injection, in the Postgres driver its own main.go
// imports on line 16. The report gave it counts and CVE summaries and no way to see that the set it
// examined was not the set it was dismissing.
//
// Unknown is never reported as transitive. Calling a direct dependency transitive is the direction
// that lets a reader put a finding down.
// PEP 508, as far as deciding which package a requirement names: the name, optional extras, then
// a version, an environment marker (";"), a parenthesised version or a URL reference ("@").
// Capture group 1 of PEP508_HEAD is the name; PEP508_MORE is the character that starts whatever
// follows it, and each reader says for itself where that ends.
const PEP508_HEAD = String.raw`([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*`;
const PEP508_MORE = "[<>=!~;@(]";
const REQUIREMENTS_LINE = new RegExp(String.raw`^\s*${PEP508_HEAD}(?:${PEP508_MORE}.*)?$`);
// A requirement string opens a line or follows "[" or "," in an array, and is closed by the quote
// that opened it, so a marker's inner quotes of the other kind do not end it.
const PYPROJECT_REQUIREMENT = new RegExp(String.raw`(?:^|[[,])\s*(["'])${PEP508_HEAD}(?:${PEP508_MORE}.*?)?\1`, "gm");

// PEP 503: lowercase, and any run of "-", "_" and "." is one "-". osv-scanner reports PyPI
// packages under this name (2.4.0: `python_jose` in requirements.txt comes back `python-jose`).
const pep503 = (name) => name.replace(/[-_.]+/g, "-").toLowerCase();

// Directories that hold module sources a tool downloaded into the project, not the project's own
// code: Checkov's --download-external-modules writes them to <terraform dir>/.external_modules/, and
// `terraform init` to .terraform/modules/. Modules ship example applications with their own
// lockfiles, so without this a gate run after Checkov reported the CVEs of terraform-aws-lambda's
// examples/fixtures/python-app-uv/uv.lock as the project's. wolfproof's agent/skip-dirs.mjs skips
// both in its own walks. A glob (`g:**/<dir>`) excludes the directory at any depth; osv-scanner
// 2.4.0's bare-name form does not reach one nested under the scanned directory.
export const SCAN_EXCLUDES = [".external_modules", ".terraform"];

// What git tracks under an excluded directory is the project's own: it can commit its lockfiles there.
// Excluded by name alone, those were left out of the scan and nothing said so. Such a directory is
// walked as well, and only results for tracked files are kept. A walk and not a list of file names: a
// list drops what osv-scanner reads and the list does not (gems.locked, stack.yaml.lock). In place and
// not a copy: a requirements.txt there can name one outside (`-r ../../base.txt`).
//
// A hook running the scan sets the first six for its own repository; the rest change how the patterns
// are read (with GIT_LITERAL_PATHSPECS=1 they match nothing).
const GIT_ENV = [
  "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX", "GIT_COMMON_DIR", "GIT_NAMESPACE",
  "GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS",
];

/**
 * A path as it is compared. A file's name on disk can differ from the one git lists and be the same
 * file: macOS finds a name in another case or Unicode form (A.py committed and a.py on disk, an "é"
 * composed in git and decomposed on disk), and git status is clean. Two names that fold together on a
 * system that tells them apart are both read, which is the safe direction.
 */
const foldPath = (p) => p.normalize("NFD").toUpperCase().toLowerCase().normalize("NFC");

/**
 * The absolute paths git tracks under an excluded directory in `root`, folded, or null when git cannot say. A
 * submodule's files are listed when it is checked out; its directory alone is when it is not.
 */
export function trackedDownloads(root, run = spawnSync) {
  const env = { ...process.env };
  for (const k of GIT_ENV) delete env[k];
  const specs = SCAN_EXCLUDES.flatMap((d) => [`:(glob,icase)${d}/**`, `:(glob,icase)**/${d}/**`]);
  const r = run("git", ["-C", root, "ls-files", "--recurse-submodules", "-z", "--", ...specs], { encoding: "utf8", env, maxBuffer: 64 * 1024 * 1024 });
  if (r.error || r.status !== 0) return null;
  return new Set((r.stdout || "").split("\0").filter(Boolean).map((f) => foldPath(path.join(root, f))));
}

const listDir = (dir) => {
  try {
    return readdirSync(dir, { withFileTypes: true });
  } catch {
    return [];
  }
};

/**
 * The excluded directories in `dir`: { starts, excludes, owns, skippedByName }. `starts` are the ones
 * holding a file git tracks, `excludes` the directories under those that hold none, `owns(path)`
 * whether a file is tracked, and `skippedByName` the directories left out with git not asked or not
 * answering. A symlinked directory is not entered, as osv-scanner's own walk does not.
 */
export function downloadedModules(dir, run = spawnSync) {
  const root = realpathOrNull(dir) ?? dir;
  const found = [];
  const find = (d) => {
    for (const e of listDir(d)) {
      if (!e.isDirectory() || e.name === ".git" || e.name === "node_modules") continue;
      const full = path.join(d, e.name);
      if (SCAN_EXCLUDES.includes(e.name)) found.push(full);
      else find(full);
    }
  };
  find(root);
  const none = { starts: [], excludes: [], owns: () => false, skippedByName: [] };
  if (!found.length) return none;
  const tracked = trackedDownloads(root, run);
  if (tracked === null) return { ...none, skippedByName: found.map((f) => path.relative(root, f)) };
  const holding = new Set();
  for (const f of tracked) for (let d = path.dirname(f); !holding.has(d) && path.dirname(d) !== d; d = path.dirname(d)) holding.add(d);
  // A submodule that is not checked out is tracked as its directory, and so is everything in it.
  const owns = (p) => {
    for (let d = p; ; d = path.dirname(d)) {
      if (tracked.has(foldPath(d))) return true;
      if (d === root || path.dirname(d) === d) return false;
    }
  };
  const excludes = [];
  const split = (d) => {
    if (tracked.has(foldPath(d))) return;
    if (!holding.has(foldPath(d))) excludes.push(d);
    else for (const e of listDir(d)) if (e.isDirectory() && e.name !== ".git") split(path.join(d, e.name));
  };
  const starts = found.filter((d) => holding.has(foldPath(d)) || tracked.has(foldPath(d)));
  starts.forEach(split);
  return { starts, excludes, owns, skippedByName: [] };
}

/**
 * Scan the excluded directories that hold tracked files: { results } for those files, or { error }.
 * --no-ignore because a file committed over a .gitignore is the project's; what is not tracked is
 * dropped from the results. osv-scanner exits 0 or 1 past a lockfile it could not read when another
 * was read, so a tracked one is found in what it printed. It splits --experimental-exclude at a comma,
 * so a path holding one is walked, and its results dropped.
 */
export function scanTracked({ starts, excludes, owns }, run = spawnSync) {
  if (!starts.length) return { results: [] };
  const args = ["scan", "--no-ignore", ...excludes.filter((d) => !d.includes(",")).map((d) => `--experimental-exclude=${d}`), "-r", ...starts, "--format", "json"];
  const r = run("osv-scanner", args, { encoding: "utf8", maxBuffer: 50 * 1024 * 1024 });
  const failed = [];
  for (const m of (r.stderr || "").matchAll(/^Error during extraction: \([^)]*\) (.+)$/gm)) {
    // `<path without its leading slash>: <why>`; a path may hold a colon.
    const line = m[1].startsWith("/") ? m[1] : `/${m[1]}`;
    for (let i = line.indexOf(": "); i !== -1; i = line.indexOf(": ", i + 1)) {
      const file = line.slice(0, i);
      if (owns(file)) failed.push(`${file}: ${line.slice(i + 2)}`);
    }
  }
  if (failed.length) return { error: `osv-scanner could not read a lockfile committed under a directory of downloaded modules: ${[...new Set(failed)].join("; ")}` };
  const read = readScan(r.status, r.stdout, r.stderr);
  if (read.error) return { error: `the scan of the files committed under ${starts.join(", ")} failed: ${read.error}` };
  return { results: (read.parsed?.results || []).filter((x) => x.source?.path && owns(x.source.path)) };
}

/** The osv-scanner arguments that scan `dir`, the downloaded-module directories left out. */
export function scanArgs(dir) {
  return ["scan", ...SCAN_EXCLUDES.map((d) => `--experimental-exclude=g:**/${d}`), "-r", dir, "--format", "json"];
}

export function directDependencies(dir) {
  const direct = new Set();
  let known = false;

  // Go: `// indirect` is the marker the toolchain itself maintains.
  try {
    const gomod = readFileSync(path.join(dir, "go.mod"), "utf8");
    known = true;
    // [ \t], not \s, on both spans. \s crosses newlines, so a module path at the end of one line
    // and a version at the start of the next matched as one requirement -- and the `// indirect`
    // taken from that second line then decided the first line's classification. That fails in the
    // direction this whole classifier exists to avoid: a DIRECT dependency reported as transitive
    // is what lets a reader put a finding down.
    for (const m of gomod.matchAll(/^[ \t]*(?:require[ \t]+)?([\w.\-]+\/[^\s]+)[ \t]+v[^\s]+(.*)$/gm)) {
      if (!/\/\/\s*indirect/.test(m[2])) direct.add(m[1]);
    }
  } catch {
    /* no go.mod */
  }

  // npm: everything the manifest declares, dev included -- a vulnerable test-only package is still
  // one this project chose.
  try {
    const pkg = JSON.parse(readFileSync(path.join(dir, "package.json"), "utf8"));
    known = true;
    for (const field of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
      for (const name of Object.keys(pkg[field] || {})) direct.add(name);
    }
  } catch {
    /* no package.json */
  }

  // Python: requirements.txt and PEP 621 pyproject dependencies. Both readers failed toward
  // "transitive" on ordinary files: a requirements.txt with CRLF line endings (split on "\n",
  // every versioned line kept its "\r" and failed `$`), a name followed by an environment marker
  // with no version, and in pyproject.toml anything but `"name<op>..."` at the start of a line --
  // extras, markers, single quotes and `dev = ["pytest>=8", "ruff"]` were all missed. Names are
  // stored PEP 503-normalised, because that is how osv-scanner reports them.
  try {
    const reqs = readFileSync(path.join(dir, "requirements.txt"), "utf8");
    known = true;
    for (const line of reqs.split(/\r?\n/)) {
      const m = REQUIREMENTS_LINE.exec(line.split("#")[0]);
      if (m) direct.add(pep503(m[1]));
    }
  } catch {
    /* no requirements.txt */
  }
  try {
    const toml = readFileSync(path.join(dir, "pyproject.toml"), "utf8");
    known = true;
    for (const m of toml.matchAll(PYPROJECT_REQUIREMENT)) direct.add(pep503(m[2]));
  } catch {
    /* no pyproject.toml */
  }

  return { direct, known };
}

/** true / false / null, where null means no manifest was readable for that ecosystem. */
export function classifyDirect(name, { direct, known }) {
  if (!known) return null;
  if (direct.has(name) || direct.has(name.toLowerCase()) || direct.has(pep503(name))) return true;
  // A Go module path is declared as the module root; a finding may name a subpackage of it.
  for (const d of direct) {
    if (name.startsWith(`${d}/`)) return true;
  }
  return false;
}

// Read, not written in. This said "1.0.0" through v1.0.1 and v1.0.2, so an MCP client asking the
// server what it was got an answer two releases old.
const { version: VERSION } = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8"));

const server = new McpServer({
  name: "dep-audit",
  version: VERSION,
});

server.tool(
  "check_dependencies",
  "Scan a project directory's dependency manifests/lockfiles (npm, PyPI, Maven, NuGet, Go " +
    "modules, Cargo, and others OSV-Scanner supports) for known vulnerabilities, before " +
    "treating a new or existing dependency as safe. Use this after adding a new package to a " +
    "project, or before adopting one, not as a one-time audit — run it again each time " +
    "dependencies change. Advisory only: this reports findings, it does not and cannot prevent " +
    "an install command from running. Does NOT cover Terraform providers/modules or other " +
    "infrastructure-as-code — that's a misconfiguration-scanning problem (tools like tfsec), " +
    "not a known-vulnerable-package-version problem, and this tool doesn't address it.",
  {
    directory: z
      .string()
      .describe(
        "Path to the project directory to scan (relative to this server's working directory, " +
          "or absolute within it). OSV-Scanner recursively finds and scans every supported " +
          "manifest/lockfile under it automatically — no need to specify which ecosystem."
      ),
    severity_threshold: z
      .enum(SEVERITY_THRESHOLDS)
      .optional()
      .describe(
        "Minimum severity to include in the returned findings list (default \"high\"). " +
          "An advisory with no severity score is included at every threshold, marked unscored. " +
          "Summary counts are always reported for every severity regardless of this threshold."
      ),
  },
  async ({ directory, severity_threshold }) => {
    const threshold = severity_threshold || "high";
    const thresholdIndex = SEVERITY_THRESHOLDS.indexOf(threshold);

    let resolvedDir;
    try {
      resolvedDir = resolveScanPath(directory, SCAN_ROOT);
    } catch (error) {
      return {
        content: [{ type: "text", text: `Refusing to scan: ${error.message}` }],
        isError: true,
      };
    }

    // No shell:true — that combination with args is unsafe in general (Node flags it,
    // DEP0190) even though there's no injection risk here specifically. spawnSync surfaces a
    // missing binary as an ENOENT error rather than a shell exit code, which is what we check.
    const which = spawnSync("osv-scanner", ["--version"], { encoding: "utf8" });
    if (which.error) {
      return {
        content: [
          {
            type: "text",
            text:
              "osv-scanner is not installed or not on PATH. Install it with " +
              "`brew install osv-scanner` and retry.",
          },
        ],
        isError: true,
      };
    }

    const scan = spawnSync("osv-scanner", scanArgs(resolvedDir), {
      encoding: "utf8",
      maxBuffer: 50 * 1024 * 1024,
    });

    // osv-scanner exits 1 when it finds vulnerabilities — that's a successful scan with results,
    // not a failure. See readScan for the cases that are failures, and for the one that is neither.
    const read = readScan(scan.status, scan.stdout, scan.stderr);
    if (read.error) {
      return { content: [{ type: "text", text: read.error }], isError: true };
    }
    // The lockfiles the project commits under an excluded directory.
    const modules = downloadedModules(resolvedDir);
    const tracked = scanTracked(modules);
    if (tracked.error) return { content: [{ type: "text", text: tracked.error }], isError: true };
    const own = tracked.results;
    const skippedByName = modules.skippedByName.length
      ? { skippedByName: { directories: modules.skippedByName, why: "git did not say which files here are the project's own, so these directories were left out by name and nothing in them was scanned" } }
      : {};
    if (own.length) {
      read.parsed = { ...(read.parsed || {}), results: [...(read.parsed?.results || []), ...own] };
      read.noSources = false;
    }
    if (read.noSources) {
      // Not clean and not an error: nothing here is a file osv-scanner reads. Said in the report
      // rather than as zero findings, because the two are only equivalent when nothing declares a
      // dependency -- and a package.json with dependencies and no lockfile is exactly this case.
      const report = {
        directory: resolvedDir,
        scanned: false,
        note:
          "osv-scanner found no file it can read here. It reads lockfiles, and of manifests only " +
          "requirements*.txt, go.mod and pom.xml — package.json, Cargo.toml, pyproject.toml, Pipfile, " +
          "build.gradle, Gemfile and composer.json are read only through their lockfiles. If this " +
          "project declares dependencies, none of them was checked: commit a lockfile.",
        ...skippedByName,
        findings: [],
      };
      return { content: [{ type: "text", text: JSON.stringify(report, null, 2) }] };
    }
    const parsed = read.parsed;

    const summary = summarizeFindings(parsed);
    const includedSeverities = SEVERITY_THRESHOLDS.slice(thresholdIndex);
    // An advisory with no score is returned at every threshold, marked `unscored`: it is not shown to
    // be below any of them. The Go vulnerability database scores nothing, so a Go module's advisories
    // were all here, counted in `counts.unknown` and in no list a caller read.
    const findings = [...includedSeverities.flatMap((sev) => summary[sev] || []), ...summary.unknown];

    const counts = Object.fromEntries(
      [...SEVERITY_THRESHOLDS, "unknown"].map((sev) => [sev, (summary[sev] || []).length])
    );
    const worstFound = [...SEVERITY_THRESHOLDS].reverse().find((sev) => counts[sev] > 0) || "none";

    // Tag each finding with whether the project declares that package itself. Reported per finding
    // AND as a count, because the count is what a reader acts on and a per-finding flag buried in a
    // list of 28 is one nobody adds up.
    const manifest = directDependencies(resolvedDir);
    for (const f of findings) f.direct = classifyDirect(f.package, manifest);
    const directFindings = findings.filter((f) => f.direct === true);
    const unclassified = findings.filter((f) => f.direct === null);

    const directPackages = [...new Set(directFindings.map((f) => f.package))];
    const guidance = !manifest.known
      ? "No dependency manifest was readable here, so no finding could be classified as direct or " +
        "transitive. Treat every one as potentially yours."
      : directFindings.length === 0
        ? `None of these are in packages this project declares itself — every finding arrived ` +
          `through something else. That is not the same as being unreachable: a transitive package ` +
          `still runs in your process. Check whether your code path reaches the vulnerable function ` +
          `before deciding it does not apply.`
        : `${directFindings.length} of ${findings.length} finding(s) are in packages this project ` +
          `DECLARES ITSELF — ${directPackages.join(", ")}. These are not somebody else's ` +
          `dependencies. If you write up why a set of findings does not apply to you, say which ` +
          `packages the write-up covers: an argument about one package does not carry to another, ` +
          `and a project has explained away SSH vulnerabilities in a transitive crypto library while ` +
          `leaving a SQL injection in the database driver it imports directly.`;

    const report = {
      directory: resolvedDir,
      scanned: true,
      packagesWithFindings: summary.packagesWithFindings,
      counts,
      worstSeverityFound: worstFound,
      directFindings: directFindings.length,
      directPackages,
      unclassifiedFindings: unclassified.length,
      unscoredFindings: summary.unknown.length,
      guidance,
      ...skippedByName,
      findings,
    };

    return {
      content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
    };
  }
);

async function main() {
  // First, before the server can take a call: every osv-scanner spawn inherits process.env.
  sanitizeEnv(["PATH", "HOME", "SCAN_ROOT"]);
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("dep-audit MCP server running on stdio");
}
// Only when run as a server, not when imported. Everything in this file lives in one module, so a
// test that imports severityBand would otherwise start an MCP server on stdio and hang.
const invokedDirectly =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (invokedDirectly) main().catch(console.error);
