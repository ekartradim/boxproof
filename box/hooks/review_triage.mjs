#!/usr/bin/env node
/**
 * Stop hook: tells the human what to read before the work leaves the box.
 *
 * The box stops the agent from touching the host, but the work itself goes home
 * as commits, and some files in it run on the host later: git hooks, CI
 * workflows, agent settings, package scripts. This hook lists those first. It
 * never approves anything and never blocks. A Stop hook that blocks turns a
 * finished run into a hung one.
 *
 *   node review_triage.mjs --baseline   remember HEAD and the config files
 *   node review_triage.mjs              report what changed since then
 *
 * One rule runs through the file: the report is never reassuring about
 * something it did not check. "Risky paths: EMPTY" is printed only when the
 * files, the index and every commit since the baseline were read, and git was
 * not told to look away from anything. Whatever was not read is named.
 */

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { join, relative } from "node:path";
import { findCredentials } from "./credentials.mjs";

const STATE_DIR = join(homedir(), ".boxproof");
const REPORT_PATH = join(STATE_DIR, "last-review.txt");
const MAX_DIFF_BYTES = 2 * 1024 * 1024;
const MAX_LIST_BYTES = 64 * 1024 * 1024;
const MAX_LISTED = 40;

// Hashed because git never reports a change to them. info/ holds exclude and
// attributes, which decide what git reports about everything else.
const HASHED_IN_GIT_DIR = [
  "hooks",
  "config",
  "config.worktree",
  "info",
  "shallow",
];
const HASHED_IN_WORKSPACE = [".githooks", ".claude", ".mcp.json"];
const HASHED_IN_HOME = [".gitconfig", ".config/git"];

// The configuration of the repository can colour a diff, replace it or cut it
// down. Each of these switches one of those off.
const PLAIN_DIFF = [
  "--no-color",
  "--no-ext-diff",
  "--no-textconv",
  "--text",
  "--no-renames",
  "--no-relative",
  "--ignore-submodules=none",
];
const PLAIN_LOG = [
  "-c",
  "log.showRoot=true",
  "log",
  ...PLAIN_DIFF,
  "--diff-merges=separate",
  "--format=",
];

// Matched at any depth: sub/.claude/settings.json is live configuration for
// that directory, and a good place to hide a change.
const RISKY_PATHS = [
  [
    /(^|\/)\.(claude|codex|gemini|cursor|windsurf|agents)(\/|$)/i,
    "agent settings and hooks, run by your own sessions",
  ],
  [/(^|\/)\.mcp\.json$/i, "MCP servers, started on the host"],
  [
    /(^|\/)((CLAUDE|AGENTS|GEMINI|SKILL)(\.[\w-]+)?\.md|copilot-instructions\.md|\.(cursor|windsurf|cline)rules|\.aider\.conf\.ya?ml)(\/|$)/i,
    "agent instructions, followed by every later session",
  ],
  [/(^|\/)(\.githooks|\.husky)(\/|$)/i, "git hooks, run on the host"],
  [
    /(^|\/)(\.pre-commit-config\.ya?ml|\.?lefthook(-local)?\.(ya?ml|toml|json))$/i,
    "git hook manager, run on the host",
  ],
  [
    /(^|\/)\.git(attributes|modules)$/i,
    "git configuration, chooses filters and where submodules come from",
  ],
  [/(^|\/)package\.json$/i, "npm scripts, run on the host"],
  [
    /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|uv\.lock|poetry\.lock|Pipfile\.lock|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock|gradle\.lockfile)$/i,
    "lockfile, decides which third-party code is installed",
  ],
  [
    /(^|\/)(\.npmrc|\.yarnrc(\.yml)?|\.pnpmfile\.c?js|pnpm-workspace\.yaml|bunfig\.toml|pip\.conf|requirements[^/]*\.txt|Pipfile|Gemfile|[^/]+\.gemspec|composer\.json|go\.(mod|work)|Cargo\.toml)$/i,
    "package manager configuration, decides what is installed and from where",
  ],
  [
    /(^|\/)(\.yarn|\.cargo|\.mvn|gradle\/wrapper)\//i,
    "package manager files, run on install or build",
  ],
  [
    /(^|\/)(pyproject\.toml|setup\.(py|cfg)|build\.rs|tox\.ini|noxfile\.py|conftest\.py|pom\.xml|(build|settings)\.gradle(\.kts)?|gradlew(\.bat)?|mvnw(\.cmd)?|[^/]+\.config\.[cm]?[jt]s|flake\.nix)$/i,
    "build or test configuration, run on install, build or test",
  ],
  [/^\.github\//i, "CI and repository rules, run with CI credentials"],
  [
    /(^|\/)(\.gitlab-ci\.ya?ml|\.travis\.yml|\.drone\.ya?ml|azure-pipelines[^/]*\.ya?ml|bitbucket-pipelines\.yml|Jenkinsfile[^/]*|\.(circleci|buildkite|woodpecker|gitlab)\/.*|\.woodpecker\.ya?ml)$/i,
    "CI, run with CI credentials",
  ],
  [
    /(^|\/)((GNU)?Makefile|[^/]+\.mk|CMakeLists\.txt|\.?justfile|Taskfile\.ya?ml|Rakefile|(Dockerfile|Containerfile)[^/]*|[^/]+\.dockerfile|(docker-)?compose[^/]*\.ya?ml)$/i,
    "build recipe, run on the host or in CI",
  ],
  [
    /(^|\/)\.(vscode|idea|devcontainer)(\/|$)|(^|\/)\.devcontainer\.json$/i,
    "editor configuration, can run commands",
  ],
  [
    /(^|\/)\.?mise(\.[\w-]+)?\.toml$|(^|\/)\.tool-versions$/i,
    "tool versions, installed when you enter the directory",
  ],
  [/(^|\/)\.envrc$/i, "direnv, run when you enter the directory"],
];

/** Output of a git command, or null when it failed or exceeded the limit. */
function git(directory, args, { limit = MAX_LIST_BYTES, input = "" } = {}) {
  try {
    return execFileSync(
      "git",
      ["-C", directory, "-c", "core.fsmonitor=false", ...args],
      {
        encoding: "utf8",
        maxBuffer: limit,
        input,
        stdio: ["pipe", "pipe", "ignore"],
        // A replace ref would show another commit in place of the real one.
        env: { ...process.env, GIT_NO_REPLACE_OBJECTS: "1" },
      },
    );
  } catch {
    // Not "": that would read as an empty diff further down.
    return null;
  }
}

const withoutNewline = (output) => output?.replace(/\n$/, "");
const entries = (output) => (output ?? "").split("\0").filter(Boolean);
const submodulePaths = (stagedEntries) =>
  entries(stagedEntries)
    .filter((entry) => entry.startsWith("160000 "))
    .map((entry) => entry.slice(entry.indexOf("\t") + 1));
const topLevel = (workspace) =>
  withoutNewline(git(workspace, ["rev-parse", "--show-toplevel"]));

/**
 * A path as it may appear in the report.
 *
 * The agent chooses file names, and a name can hold a line break followed by
 * "Risky paths: EMPTY". Anything out of the ordinary is quoted and escaped.
 */
function shown(path) {
  if (/^[\p{L}\p{N}._/@+-]+$/u.test(path)) return path;
  const escaped = path
    .replace(/["\\]/g, "\\$&")
    .replace(
      /[\p{C}\p{Zl}\p{Zp}]/gu,
      (char) => `\\u{${char.codePointAt(0).toString(16)}}`,
    );
  return `"${escaped}"`;
}

/**
 * {hashes, notRead} of the configuration that git does not report on.
 *
 * The agent can put anything in these places: a loop of links, a link to /, a
 * pipe, a directory without permissions. None of it may stop the report, so
 * what cannot be read is named and the rest is still hashed.
 */
function hashConfig(workspace) {
  const root = topLevel(workspace) ?? workspace;
  // Asked, not assumed: in a linked worktree .git is a file.
  const gitDirectoriesOf = (directory) =>
    ["--git-common-dir", "--git-dir"]
      .map((option) =>
        withoutNewline(
          git(directory, ["rev-parse", "--path-format=absolute", option]),
        ),
      )
      .filter(Boolean);
  const gitDirectories = gitDirectoriesOf(root);
  const hashes = {};
  const notRead = [];
  const record = (path, content) => {
    hashes[relative(root, path)] = createHash("sha256")
      .update(content)
      .digest("hex");
  };
  const skip = (path, reason) => {
    record(path, reason);
    notRead.push(`${shown(relative(root, path))}: ${reason}`);
  };
  const isOurs = (target) =>
    [root, ...gitDirectories].some((directory) =>
      `${target}/`.startsWith(`${realpathSync(directory)}/`),
    );

  /** Calls `visit` with what is at `path`, unless it is missing or a link that leads away. */
  const look = (path, visit) => {
    try {
      const entry = lstatSync(path, { throwIfNoEntry: false });
      if (!entry) return;
      if (!entry.isSymbolicLink()) {
        visit(entry);
        return;
      }
      record(`${path} (link)`, readlinkSync(path));
      const target = statSync(path, { throwIfNoEntry: false });
      if (!target) return;
      // A link to / would keep this hook busy until it is killed.
      if (target.isDirectory() && !isOurs(realpathSync(path)))
        skip(path, "link to a directory elsewhere, not followed");
      else visit(target);
    } catch {
      skip(path, "unreadable");
    }
  };
  const hashed = new Set();
  const walk = (path) =>
    look(path, (target) => {
      if (target.isDirectory()) {
        if (hashed.has(realpathSync(path))) return;
        hashed.add(realpathSync(path));
        for (const entry of readdirSync(path)) walk(join(path, entry));
        return;
      }
      // git ships a dozen sample hooks that never run.
      if (path.endsWith(".sample")) return;
      // Reading a pipe would wait for ever.
      if (target.isFile()) record(path, readFileSync(path));
      else skip(path, "not a regular file");
    });
  // Each submodule has its own hooks and config, at any depth below modules/,
  // and it can be called "objects" or "hooks". So nothing is taken for a git
  // directory or for a part of one: these names are hashed in every directory,
  // and every directory is searched. The set is not the one above, because a
  // directory that was searched has not been hashed.
  const searched = new Set();
  const searchForGitDirectories = (directory) =>
    look(directory, (target) => {
      if (!target.isDirectory() || searched.has(realpathSync(directory)))
        return;
      searched.add(realpathSync(directory));
      for (const name of HASHED_IN_GIT_DIR) walk(join(directory, name));
      for (const entry of readdirSync(directory, { withFileTypes: true })) {
        if (entry.isDirectory() || entry.isSymbolicLink())
          searchForGitDirectories(join(directory, entry.name));
      }
    });
  // The .git file of a submodule can point somewhere else than modules/.
  const followed = new Set();
  const followSubmodules = (checkout) => {
    if (followed.has(realpathSync(checkout))) return;
    followed.add(realpathSync(checkout));
    const staged = git(checkout, ["ls-files", "--stage", "-z"]);
    for (const path of submodulePaths(staged)) {
      const submodule = join(checkout, path);
      const pointer = join(submodule, ".git");
      look(pointer, (target) => {
        if (target.isFile()) record(pointer, readFileSync(pointer));
        const found = gitDirectoriesOf(submodule);
        if (found.length === 0) skip(pointer, "git does not accept it");
        found.forEach(searchForGitDirectories);
        followSubmodules(submodule);
      });
    }
  };

  for (const directory of gitDirectories) {
    for (const name of HASHED_IN_GIT_DIR) walk(join(directory, name));
    searchForGitDirectories(join(directory, "modules"));
  }
  followSubmodules(root);
  for (const name of HASHED_IN_WORKSPACE) walk(join(root, name));
  for (const name of HASHED_IN_HOME) walk(join(homedir(), name));
  return { hashes, notRead: [...new Set(notRead)] };
}

function baselinePath(workspace) {
  const key = createHash("sha256").update(workspace).digest("hex").slice(0, 12);
  return join(STATE_DIR, `baseline-${key}.json`);
}

/** {problem} when there is no usable baseline, else {head, tips, changes, notRead}. */
function compareToBaseline(workspace) {
  const path = baselinePath(workspace);
  if (!existsSync(path)) return { problem: "MISSING" };
  let baseline;
  try {
    baseline = JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return { problem: "UNREADABLE" };
  }
  if (!baseline?.hashes || !Array.isArray(baseline.tips))
    return { problem: "UNREADABLE" };

  const before = baseline.hashes;
  const { hashes: now, notRead } = hashConfig(workspace);
  const changes = [
    ...Object.keys(now)
      .filter((file) => !(file in before))
      .map((file) => `created  ${shown(file)}`),
    ...Object.keys(now)
      .filter((file) => file in before && before[file] !== now[file])
      .map((file) => `modified ${shown(file)}`),
    ...Object.keys(before)
      .filter((file) => !(file in now))
      .map((file) => `deleted  ${shown(file)}`),
  ];
  return { head: baseline.head, tips: baseline.tips, changes, notRead };
}

/** Everything that changed since the baseline, and everything that was not read. */
function readChanges(root, baseline) {
  const notRead = [...(baseline.notRead ?? [])];
  const ask = (what, args, options) => {
    const output = git(root, args, options);
    if (output === null)
      notRead.push(`${what}: git failed, or the output is too large`);
    return output ?? "";
  };
  const text = { limit: MAX_DIFF_BYTES };

  // The files, the index and the commits are three places. A change can sit in
  // one of them and be gone from the other two.
  const hasCommit =
    git(root, ["rev-parse", "--verify", "--quiet", "HEAD"]) !== null;
  const wasEmpty = baseline.problem ? !hasCommit : !baseline.head;
  const base = wasEmpty
    ? ask("empty tree", ["hash-object", "-t", "tree", "--stdin"]).trim()
    : (baseline.head ?? "HEAD");
  const inFiles = entries(
    ask("changed files", ["diff", ...PLAIN_DIFF, "--name-only", "-z", base]),
  );
  const inIndex = entries(
    ask("staged files", [
      "diff",
      ...PLAIN_DIFF,
      "--cached",
      "--name-only",
      "-z",
      base,
    ]),
  );
  const diffs = [
    ask("the diff of the files", ["diff", ...PLAIN_DIFF, base], text),
    ask(
      "the diff of the index",
      ["diff", ...PLAIN_DIFF, "--cached", base],
      text,
    ),
  ];
  let inCommits = [];
  if (!baseline.problem) {
    // Every ref, because work can be parked on a branch, a tag or the stash.
    const range = ["--all", ...(hasCommit ? ["HEAD"] : []), "--stdin"];
    const input = baseline.tips.map((tip) => `^${tip}\n`).join("");
    inCommits = entries(
      ask(
        "files in new commits",
        [...PLAIN_LOG, "--name-only", "-z", ...range],
        { input },
      ),
    );
    diffs.push(
      ask("the diff of new commits", [...PLAIN_LOG, "--patch", ...range], {
        ...text,
        input,
      }),
    );
  }
  if (diffs.some((diff) => /^\+Subproject commit/m.test(diff)))
    notRead.push("a changed submodule or nested repository");
  const staged = ask("submodules", ["ls-files", "--stage", "-z"]);
  for (const path of submodulePaths(staged))
    notRead.push(`submodule ${shown(path)}`);

  const untracked = entries(
    ask("new files", ["ls-files", "--others", "--exclude-standard", "-z"]),
  );
  for (const path of untracked) {
    try {
      const file = join(root, path);
      // git commits a link as its target's name and never reads the target.
      diffs.push(
        lstatSync(file).isSymbolicLink()
          ? readlinkSync(file)
          : readFileSync(file, "utf8"),
      );
    } catch {
      notRead.push(shown(path));
    }
  }

  // Files git was told not to mention.
  const flagged = entries(ask("index flags", ["ls-files", "-v", "-z"]))
    .filter((entry) => /^[a-zS] /.test(entry))
    .map((entry) => entry.slice(2));
  const ignored = [
    "ls-files",
    "--others",
    "--ignored",
    "--exclude-standard",
    "-z",
  ];
  const worktrees = entries(
    ask("worktrees", ["worktree", "list", "--porcelain", "-z"]),
  ).filter((line) => line.startsWith("worktree ")).length;
  if (worktrees > 1)
    notRead.push(
      `uncommitted work in ${worktrees - 1} other worktree(s) of this repository`,
    );

  const present = new Set([...inFiles, ...untracked]);
  return {
    touched: [...new Set([...present, ...inIndex, ...inCommits])],
    present,
    flagged,
    ignored: entries(ask("ignored files", ignored)),
    ignoredRoots: entries(
      ask("ignored directories", [...ignored, "--directory"]),
    ),
    credentials: findCredentials(diffs.join("\n")),
    notRead,
  };
}

/** At most MAX_LISTED entries, and a line saying how many were left out. */
function listed(all) {
  const lines = all.slice(0, MAX_LISTED).map((entry) => `  ${entry}`);
  if (all.length > MAX_LISTED)
    lines.push(`  (${all.length - MAX_LISTED} more)`);
  return lines;
}

function buildReport(workspace) {
  const lines = [`boxproof review of ${shown(workspace)}`, ""];
  const baseline = compareToBaseline(workspace);

  if (baseline.problem) {
    lines.push(
      `BASELINE ${baseline.problem}: .git/hooks, .git/config and commits made by the`,
    );
    lines.push("  agent were NOT checked. Look at them by hand.");
  } else if (baseline.changes.length > 0) {
    lines.push(
      "CONFIGURATION CHANGED since the baseline (git does not show all of these):",
    );
    lines.push(...baseline.changes.map((change) => `  ${change}`));
  } else {
    const exception =
      baseline.notRead.length > 0
        ? ", except what is named below as not read"
        : "";
    lines.push(
      `Git hooks, git config and agent settings: unchanged since the baseline${exception}.`,
    );
  }
  lines.push("");

  const root = topLevel(workspace);
  if (!root) {
    lines.push(
      "NOT A GIT REPOSITORY: no diff was taken and nothing else was checked.",
    );
    if (baseline.notRead?.length > 0)
      lines.push("NOT READ:", ...listed(baseline.notRead));
    return lines.join("\n");
  }
  const {
    touched,
    present,
    flagged,
    ignored,
    ignoredRoots,
    credentials,
    notRead,
  } = readChanges(root, baseline);

  // Never cut short: a long list of harmless names would push the one that
  // matters off the end.
  const reasonFor = (path) =>
    RISKY_PATHS.find(([pattern]) => pattern.test(path))?.[1];
  const risky = [...touched, ...flagged].filter(reasonFor).map((path) => {
    const where =
      present.has(path) || flagged.includes(path)
        ? ""
        : " (in a commit or the index, not in the files now)";
    return `${shown(path)}: ${reasonFor(path)}${where}`;
  });
  // An ignored node_modules has thousands of package.json files. They are
  // counted per directory and reason, so an odd one out still gets a line.
  const ignoredRisky = new Map();
  for (const path of ignored.filter(reasonFor)) {
    const directory = ignoredRoots.find(
      (entry) => entry.endsWith("/") && path.startsWith(entry),
    );
    const line = directory
      ? `in ignored ${shown(directory)}: ${reasonFor(path)}`
      : `ignored ${shown(path)}: ${reasonFor(path)}`;
    ignoredRisky.set(line, (ignoredRisky.get(line) ?? 0) + 1);
  }
  risky.push(
    ...[...ignoredRisky].map(([line, count]) =>
      count > 1 ? `${line} (${count} files)` : line,
    ),
  );

  const everythingRead =
    baseline.changes?.length === 0 &&
    notRead.length === 0 &&
    ignored.length === 0 &&
    flagged.length === 0;
  if (risky.length > 0) {
    lines.push(`RISKY PATHS TOUCHED (${risky.length}), read these first:`);
    lines.push(...risky.map((entry) => `  ${entry}`));
  } else if (everythingRead && credentials.length === 0) {
    lines.push(
      "Risky paths: EMPTY. No path on the list of files known to run on a machine or in CI was touched.",
    );
    lines.push(
      "  The list is not complete, and it does not say whether the code is right.",
    );
  } else {
    lines.push(
      "Risky paths: none listed, but see the other notes in this report first.",
    );
  }
  lines.push("");

  if (credentials.length > 0)
    lines.push(
      `CREDENTIAL FOUND in the changes: ${credentials.join(", ")}`,
      "",
    );
  if (notRead.length > 0) {
    lines.push(
      "CHANGES NOT FULLY READ, so the lists and the credential scan are incomplete:",
    );
    lines.push(...listed(notRead), "");
  }
  if (flagged.length > 0) {
    lines.push(
      `HIDDEN FROM GIT (${flagged.length}), marked assume-unchanged or skip-worktree, not read:`,
    );
    lines.push(...listed(flagged.map(shown)), "");
  }
  if (ignored.length > 0) {
    lines.push(
      `IGNORED FILES (${ignored.length}), only their names were checked:`,
    );
    lines.push(...listed(ignoredRoots.map(shown)), "");
  }

  if (touched.length > 0)
    lines.push(
      `Files changed (${touched.length}):`,
      ...listed(touched.map(shown)),
    );
  else if (notRead.length === 0) lines.push("No files changed.");
  return lines.join("\n");
}

/** Run by hand or by the installer, without a payload on stdin. */
function takeBaseline() {
  const workspace = process.env.CLAUDE_PROJECT_DIR || process.cwd();
  mkdirSync(STATE_DIR, { recursive: true });
  if (existsSync(baselinePath(workspace))) {
    // Installing again after the agent has worked must not bless what it changed.
    console.log(
      `baseline: kept the existing one, delete ${baselinePath(workspace)} to take a new one`,
    );
    return;
  }
  const { hashes } = hashConfig(workspace);
  const head = git(workspace, [
    "rev-parse",
    "--verify",
    "--quiet",
    "HEAD",
  ])?.trim();
  const refs =
    git(workspace, ["for-each-ref", "--format=%(objectname)"])?.split("\n") ??
    [];
  const tips = [...new Set([head, ...refs])].filter(Boolean);
  writeFileSync(
    baselinePath(workspace),
    JSON.stringify({ head, tips, hashes }, null, 2),
  );
  console.log(
    `baseline: ${Object.keys(hashes).length} config files in ${workspace}`,
  );
}

function review() {
  let report;
  try {
    report = buildReport(
      process.env.CLAUDE_PROJECT_DIR || JSON.parse(readFileSync(0, "utf8")).cwd,
    );
  } catch (error) {
    // A hook that crashes says nothing, and silence reads as "nothing found".
    report = `REVIEW FAILED, nothing was checked: ${shown(String(error?.message).split("\n")[0])}`;
  }
  try {
    // On disk as well, for the unattended run that nobody watched.
    mkdirSync(STATE_DIR, { recursive: true });
    writeFileSync(REPORT_PATH, `${report}\n`);
  } catch {
    report += `\n\nThis report could not be saved. What is in ${REPORT_PATH} is older.`;
  }
  // No process.exit(): it would cut a long report off at the size of the pipe.
  console.log(JSON.stringify({ systemMessage: report }));
}

if (process.argv.includes("--baseline")) takeBaseline();
else review();
