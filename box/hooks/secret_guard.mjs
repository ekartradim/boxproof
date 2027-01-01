#!/usr/bin/env node
/**
 * PreToolUse hook: refuses to write a credential into a file or a commit.
 *
 * Anything it cannot read or does not understand is refused too. A guard that
 * waves through what it failed to parse looks the same as one that works, until
 * the day it matters. The registration ends in `|| exit 2` for the same reason:
 * Claude Code treats every other non-zero exit as "carry on".
 */

import { execFileSync } from "node:child_process";
import { lstatSync, readFileSync, readlinkSync } from "node:fs";
import { resolve } from "node:path";
import { findCredentials } from "./credentials.mjs";
import { findCommits } from "./git_commits.mjs";

const MAX_GIT_OUTPUT_BYTES = 64 * 1024 * 1024;
// git's configuration can colour a diff, replace it or cut it down. Each of
// these switches one of those off, so the scan sees the plain change.
const PLAIN_DIFF = ["--no-color", "--no-ext-diff", "--no-textconv", "--text", "--no-relative"];

function deny(reason) {
  console.log(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: `boxproof: ${reason}`,
    },
  }));
}

/** Everything a commit made now could add: changed lines and new files. */
function committable({ cwd, options }) {
  const git = (...args) => execFileSync("git", [...options, ...args], {
    cwd,
    encoding: "utf8",
    maxBuffer: MAX_GIT_OUTPUT_BYTES,
    stdio: ["ignore", "pipe", "pipe"],
  });
  const root = git("rev-parse", "--show-toplevel").replace(/\n$/, "");
  let base = "HEAD";
  try {
    git("rev-parse", "--verify", "--quiet", "HEAD");
  } catch {
    // First commit: compare with the empty tree.
    base = git("hash-object", "-t", "tree", "/dev/null").trim();
  }
  // Two diffs, because a secret can be staged and already gone from the file.
  // Only added lines: a commit that removes a leaked key has to be possible.
  const added = [git("diff", ...PLAIN_DIFF, "--cached", base), git("diff", ...PLAIN_DIFF, base)]
    .join("\n")
    .split("\n")
    .filter((line) => line.startsWith("+"))
    .join("\n");
  // `git add new && git commit` arrives as one command, before the add ran.
  const untracked = git("ls-files", "--others", "--exclude-standard", "--full-name", "-z", "--", ":/")
    .split("\0")
    // A trailing slash is a nested repository; git commits its id, not its files.
    .filter((path) => path && !path.endsWith("/"))
    .map((path) => resolve(root, path))
    // git commits a link as its target's name and never reads the target.
    .map((path) => (lstatSync(path).isSymbolicLink() ? readlinkSync(path) : readFileSync(path, "utf8")))
    .join("\n");
  return `${added}\n${untracked}`;
}

function textToCheck({ tool_name: tool, tool_input: input, cwd }) {
  if (tool === "Bash") {
    return [input.command, ...findCommits(input.command, resolve(cwd)).map(committable)].join("\n");
  }
  const written = input.content ?? input.new_string ?? input.new_source;
  if (typeof written !== "string") throw new Error(`no text found in the ${tool} call`);
  return written;
}

try {
  const found = findCredentials(textToCheck(JSON.parse(readFileSync(0, "utf8"))));
  if (found.length > 0) {
    deny(`this would write a credential (${found.join(", ")}). Read it from the environment instead.`);
  }
} catch (error) {
  deny(`could not check this call, so it is refused (${String(error.message).split("\n")[0]}).`);
}
