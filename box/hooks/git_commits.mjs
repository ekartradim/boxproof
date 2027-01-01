/**
 * Finds the `git commit` calls in a shell command, and where each one runs.
 *
 * Scanning one repository while the commit happens in another is a clean answer
 * about the wrong thing. So this reads the command the way a shell splits it,
 * follows `cd`, and keeps git's own global options. Whatever it cannot settle
 * from the text alone (a variable as a directory, an unknown option) throws,
 * and the caller refuses the command.
 */

import { homedir } from "node:os";
import { basename, resolve } from "node:path";

const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "eval"]);
const BRANCHING = new Set(["if", "then", "else", "elif", "case", "while", "until", "for", "do", "function"]);
const MENTIONS_COMMIT = /\bgit\b[\s\S]*\bcommit\b/;

// Global options of git that say where it works, and those that do not matter here.
const PLACE_WITH_VALUE = new Set(["-C", "--git-dir", "--work-tree"]);
const OTHER_WITH_VALUE = new Set(["--namespace", "--config-env"]);
const WITHOUT_VALUE = new Set(["-p", "--paginate", "-P", "--no-pager", "--no-replace-objects", "--no-optional-locks",
  "--no-advice", "--no-lazy-fetch", "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs"]);
// These change the place as well, or turn another word into "commit".
const CONFIG_THAT_MOVES_GIT = /^(core\.worktree|alias\.|include)/i;
const ENVIRONMENT_THAT_MOVES_GIT = /^GIT_(DIR|WORK_TREE|INDEX_FILE|COMMON_DIR|OBJECT_DIRECTORY|NAMESPACE|CONFIG\w*)=/;

const unsettled = (what) => new Error(`cannot tell where this commit happens: ${what}`);

/**
 * Splits a command into words and separators.
 *
 * A word is {text, dynamic}; dynamic means the shell computes part of it. The
 * insides of $(...) and backticks are commands too and come back in `nested`.
 */
function tokenize(source) {
  const tokens = [];
  const nested = [];
  let word = null;
  let at = 0;
  const add = (text, dynamic = false) => {
    word ??= { text: "", dynamic: false };
    word.text += text;
    word.dynamic ||= dynamic;
  };
  const endWord = () => {
    if (word) tokens.push(word);
    word = null;
  };
  const closing = (quote) => {
    const end = source.indexOf(quote, at);
    if (end < 0) throw unsettled("unbalanced quotes");
    const text = source.slice(at, end);
    at = end + 1;
    return text;
  };
  /** Steps over $(...) from just after the bracket, minding quotes inside it. */
  const substitution = () => {
    const start = at;
    for (let depth = 1; at < source.length; ) {
      const char = source[at++];
      if (char === "\\") at += 1;
      else if (char === "'") closing("'");
      else if (char === '"') doubleQuoted(() => {});
      else if (char === "(") depth += 1;
      else if (char === ")" && --depth === 0) return nested.push(source.slice(start, at - 1));
    }
    throw unsettled("unbalanced brackets");
  };
  /** A `$` or a backtick, with `at` just after it. */
  const expansion = (char) => {
    if (char === "`") nested.push(closing("`"));
    else if (source[at] === "(") {
      at += 1;
      substitution();
    }
  };
  const doubleQuoted = (emit) => {
    while (at < source.length) {
      const char = source[at++];
      if (char === '"') return;
      if (char === "\\" && '"\\$`\n'.includes(source[at])) emit(source[at++].replace("\n", ""));
      else if (char === "$" || char === "`") {
        expansion(char);
        emit(char, true);
      } else emit(char);
    }
    throw unsettled("unbalanced quotes");
  };

  while (at < source.length) {
    const char = source[at++];
    if (char === "\\") {
      if (source[at] !== "\n") add(source[at] ?? "");
      at += 1;
    } else if (char === "'") add(closing("'"));
    else if (char === '"') {
      add("");
      doubleQuoted(add);
    } else if (char === "$" || char === "`") {
      expansion(char);
      add(char, true);
    } else if (char === "#" && !word) {
      while (at < source.length && source[at] !== "\n") at += 1;
    } else if (char === " " || char === "\t") endWord();
    else if ("\n;&|(){}".includes(char) && !("{}".includes(char) && word)) {
      endWord();
      const doubled = "&|;".includes(char) && source[at] === char;
      if (doubled) at += 1;
      tokens.push({ separator: doubled ? char + char : char });
    } else if (char === "~" && !word) {
      const isHome = /[/\s]/.test(source[at] ?? " ");
      add(isHome ? homedir() : "~", !isHome);
    } else add(char, "*?[{".includes(char));
  }
  endWord();
  return { tokens, nested };
}

/** The global options that place a `git ... commit`, or null for another git command. */
function placeOfCommit(words) {
  const place = [];
  for (let i = 0; i < words.length; i += 1) {
    const { text, dynamic } = words[i];
    if (dynamic) throw unsettled(`git is called with ${text}`);
    if (!text.startsWith("-")) return text === "commit" ? place : null;
    const [name, attached] = text.startsWith("--") && text.includes("=")
      ? [text.slice(0, text.indexOf("=")), text.slice(text.indexOf("=") + 1)]
      : [text];
    if (WITHOUT_VALUE.has(text) || (name === "--exec-path" && attached)) continue;
    const isConfig = name === "-c";
    if (!isConfig && !PLACE_WITH_VALUE.has(name) && !OTHER_WITH_VALUE.has(name)) {
      throw unsettled(`unknown git option ${text}`);
    }
    const value = attached === undefined ? words[++i] : { text: attached, dynamic: false };
    if (!value || (value.dynamic && !OTHER_WITH_VALUE.has(name))) throw unsettled(`${name} is not a plain value`);
    if (isConfig && CONFIG_THAT_MOVES_GIT.test(value.text)) throw unsettled(`-c ${value.text}`);
    if (PLACE_WITH_VALUE.has(name)) place.push(name, value.text);
  }
  return null;
}

/** [{cwd, options}] for every `git commit` in the command. */
export function findCommits(command, cwd) {
  if (!MENTIONS_COMMIT.test(command)) return [];

  // The body of a here-document is data, often a commit message full of quotes.
  const bodies = [];
  const source = command.replace(/(<<-?\s*(['"]?)([\w-]+)\2[^\n]*\n)([\s\S]*?)^[\t ]*\3[ \t]*$/gm, (_, opening, _q, _n, body) => {
    bodies.push(body);
    return opening;
  });
  const { tokens, nested } = tokenize(source);
  if (tokens.some((token) => ENVIRONMENT_THAT_MOVES_GIT.test(token.text))) {
    throw unsettled("a GIT_ variable changes the repository");
  }

  const commits = [];
  const outer = [];
  let directory = cwd;
  // A cd that may not have happened leaves two possible places.
  let conditional = false;
  let branching = false;
  let words = [];
  let before = ";";
  const finish = (after) => {
    const program = words.findIndex(({ text }) => !/^\w+=/.test(text));
    const name = program < 0 ? "" : basename(words[program].text);
    branching ||= BRANCHING.has(name);
    const rest = words.slice(program + 1);

    const moves = words.findIndex(({ text }) => ["cd", "pushd", "popd"].includes(text));
    const wrapped = words.slice(Math.max(program, 0), moves).every(({ text }) => ["command", "builtin", "time", "!"].includes(text));
    if (moves >= 0 && (wrapped || branching)) {
      const target = words.slice(moves + 1).filter(({ text }) => !["--", "-P", "-L"].includes(text))[0];
      const settled = target && !target.dynamic && target.text !== "-" && words[moves].text !== "popd"
        && !branching && !["||", "|"].includes(before) && !["|", "&"].includes(after);
      directory = settled && directory !== null ? resolve(directory, target.text) : null;
      conditional = before === "&&";
    }
    const git = words.findIndex(({ text }) => basename(text) === "git");
    const place = git < 0 ? null : placeOfCommit(words.slice(git + 1));
    if (place) {
      if (directory === null) throw unsettled("the directory it changes to is not certain");
      commits.push({ cwd: directory, options: place });
    }
    const shell = words.findIndex(({ text }) => SHELLS.has(basename(text)));
    if (shell >= 0) {
      const scripts = [...words.slice(shell + 1).map(({ text }) => text), rest.map(({ text }) => text).join(" ")];
      const inside = [...scripts, ...bodies].filter((text) => MENTIONS_COMMIT.test(text));
      if (inside.length > 0) throw unsettled("it is inside a script passed to another shell");
    }
    words = [];
  };

  for (const token of [...tokens, { separator: ";" }]) {
    if (!token.separator) {
      words.push(token);
      continue;
    }
    const { separator } = token;
    finish(separator);
    if (separator === "(") outer.push(directory);
    if (separator === ")" && outer.length > 0) directory = outer.pop();
    if (conditional && !["&&", "("].includes(separator)) {
      directory = null;
      conditional = false;
    }
    before = separator;
  }
  for (const inner of nested) {
    if (MENTIONS_COMMIT.test(inner)) throw unsettled("it is inside a command substitution");
  }
  return commits;
}
