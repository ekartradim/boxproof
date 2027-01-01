/**
 * Finds the `git commit` calls in a shell command, and where each one runs.
 *
 * Scanning one repository while the commit happens in another is a clean answer
 * about the wrong thing. So this splits the command the way a shell does,
 * follows `cd`, and keeps git's own global options. It is not a shell. Whatever
 * it cannot settle from the text alone throws, and the caller refuses the
 * command.
 */

import { homedir } from "node:os";
import { basename, resolve } from "node:path";

const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "eval"]);
// Words that may stand before a program without changing what it does.
const BEFORE_A_PROGRAM = new Set(["if", "then", "else", "elif", "while", "until", "do"]);
const WRAPPERS = new Set(["command", "builtin", "time", "!"]);
const OTHER_BRANCHES = new Set(["case", "for", "function"]);
// These run another program, in a directory or with arguments not parsed here.
const LAUNCHERS = new Set(["env", "sudo", "doas", "xargs", "parallel", "find", "fd", "timeout", "nohup", "nice",
  "exec", "setsid", "stdbuf", "flock", "watch", "strace"]);
// Programs for which a here-document is text and not a script.
const TEXT_READERS = new Set(["cat", "tee", "git", "gh", "jq"]);

// Global options of git that say where it works, and those that do not matter here.
const PLACE_WITH_VALUE = new Set(["-C", "--git-dir", "--work-tree"]);
const CONFIG_WITH_VALUE = new Set(["-c", "--config-env"]);
const WITHOUT_VALUE = new Set(["-p", "--paginate", "-P", "--no-pager", "--no-replace-objects", "--no-optional-locks",
  "--no-advice", "--no-lazy-fetch", "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs"]);
// These change the place as well, or turn another word into "commit".
const CONFIG_THAT_MOVES_GIT = /^(core\.worktree|alias\.|include)/i;
const ENVIRONMENT_THAT_MOVES_GIT = /^GIT_(DIR|WORK_TREE|INDEX_FILE|COMMON_DIR|OBJECT_DIRECTORY|NAMESPACE|CONFIG\w*)=/;

const unsettled = (what) => new Error(`cannot tell where this commit happens: ${what}`);
const withoutQuoting = (text) => text.replace(/['"\\]/g, "");
/** Loose on purpose: for text whose role is unclear, a false alarm is the better mistake. */
const mentionsCommit = (text) => /\bgit\b[\s\S]*\bcommit\b/.test(withoutQuoting(text));
const isExpanded = ({ text, dynamic }) => dynamic && /[$`]/.test(text);
const mayBeCommit = (word) => word.text === "commit" || isExpanded(word);

/**
 * Splits a command into words, separators and here-documents.
 *
 * A word is {text, dynamic, nested}; dynamic means the shell computes part of
 * it, and nested holds the tokens of each $(...) in it. A here-document is
 * {body, nested}.
 *
 * With asText the source is the body of a here-document, where only expansions
 * count, and the result is the list of their tokens.
 */
function tokenize(source, asText = false) {
  let at = 0;

  const closing = (quote) => {
    const end = source.indexOf(quote, at);
    if (end < 0) throw unsettled("unbalanced quotes");
    const text = source.slice(at, end);
    at = end + 1;
    return text;
  };

  /** What follows a `$` or a backtick: the tokens of the commands in it. */
  const expansion = (char) => {
    if (char === "`") return [tokenize(closing("`").replace(/\\([\\`$])/g, "$1"))];
    if (source[at] !== "(") return [];
    if (source[at + 1] === "(") {
      const start = at;
      for (let depth = 0; at < source.length; ) {
        const bracket = source[at++];
        if (bracket === "(") depth += 1;
        if (bracket === ")" && --depth === 0) {
          if (mentionsCommit(source.slice(start, at))) throw unsettled("double brackets");
          return [];
        }
      }
      throw unsettled("unbalanced brackets");
    }
    at += 1;
    const tokens = commandList(true);
    // The `)` of a case pattern looks like the end of the substitution.
    if (tokens.some(({ text }) => text === "case")) throw unsettled("a case inside a command substitution");
    return [tokens];
  };

  /** Text in which only expansions count, up to the quote or to the end. */
  const expandedText = (emit, quoted) => {
    while (at < source.length) {
      const char = source[at++];
      if (char === '"' && quoted) return;
      if (char === "\\" && '"\\$`\n'.includes(source[at])) emit(source[at++].replace("\n", ""));
      else if (char === "$" || char === "`") emit(char, true, expansion(char));
      else emit(char);
    }
    if (quoted) throw unsettled("unbalanced quotes");
  };

  /** The delimiter after `<<`. Quoting any part of it makes the body literal. */
  const hereDocument = () => {
    const [opening, dash, delimiter] = /^(-?)[ \t]*((?:'[^'\n]*'|"[^"\n]*"|\\.|[^\s;&|<>()'"\\])+)/.exec(source.slice(at)) ?? [];
    if (!delimiter) throw unsettled("a here-document without a delimiter");
    at += opening.length;
    const name = withoutQuoting(delimiter);
    return { body: "", nested: [], name, literal: name !== delimiter, tabs: dash === "-" };
  };
  const readBody = (document) => {
    const lines = [];
    while (at < source.length) {
      const end = source.indexOf("\n", at);
      const line = source.slice(at, end < 0 ? source.length : end);
      at = end < 0 ? source.length : end + 1;
      if ((document.tabs ? line.replace(/^\t+/, "") : line) === document.name) {
        document.body = lines.join("\n");
        if (!document.literal) document.nested = tokenize(document.body, true);
        return;
      }
      lines.push(line);
    }
    throw unsettled("a here-document without an end");
  };

  function commandList(inSubstitution) {
    const tokens = [];
    const waiting = [];
    let word = null;
    let depth = 0;
    const add = (text, dynamic = false, nested = []) => {
      word ??= { text: "", dynamic: false, nested: [] };
      word.text += text;
      word.dynamic ||= dynamic;
      word.nested.push(...nested);
    };
    const endWord = () => {
      if (word) tokens.push(word);
      word = null;
    };

    while (at < source.length) {
      const char = source[at++];
      const isRedirection = char === "&" && (/[<>]$/.test(word?.text ?? "") || source[at] === ">");
      if (char === "\\") {
        if (source[at] !== "\n") add(source[at] ?? "");
        at += 1;
      } else if (char === "'") add(closing("'"));
      else if (char === '"') {
        add("");
        expandedText(add, true);
      } else if (char === "$" && source[at] === "'") {
        const [text] = /^'(?:[^'\\]|\\[\s\S])*'/.exec(source.slice(at)) ?? [];
        if (!text) throw unsettled("unbalanced quotes");
        at += text.length;
        add(text.includes("\\") ? "$" + text : text.slice(1, -1), text.includes("\\"));
      } else if (char === "$" || char === "`") add(char, true, expansion(char));
      else if (char === "#" && !word) {
        while (at < source.length && source[at] !== "\n") at += 1;
      } else if (char === " " || char === "\t") endWord();
      else if (char === "<" && source[at] === "<") {
        endWord();
        at += 1;
        if (source[at] === "<") at += 1;
        else {
          waiting.push(hereDocument());
          tokens.push(waiting.at(-1));
        }
      } else if ("\n;&|()".includes(char) && !isRedirection || ("{}".includes(char) && !word)) {
        endWord();
        if (char === "\n") waiting.splice(0).forEach(readBody);
        if (char === "(") depth += 1;
        if (char === ")" && --depth < 0 && inSubstitution) {
          if (waiting.length > 0) throw unsettled("a here-document without an end");
          return tokens;
        }
        const doubled = "&|;".includes(char) && source[at] === char;
        if (doubled) at += 1;
        tokens.push({ separator: doubled ? char + char : char });
      } else if (char === "~" && !word) {
        const isHome = /[/\s]/.test(source[at] ?? " ");
        add(isHome ? homedir() : "~", !isHome);
      } else add(char, "*?[{".includes(char));
    }
    endWord();
    if (inSubstitution) throw unsettled("unbalanced brackets");
    if (waiting.length > 0) throw unsettled("a here-document without an end");
    return tokens;
  }

  if (!asText) return commandList(false);
  const found = [];
  expandedText((_text, _dynamic, nested = []) => found.push(...nested), false);
  return found;
}

/** The global options that place a `git ... commit`, or null for another git command. */
function placeOfCommit(words) {
  const place = [];
  let doubt = null;
  for (let i = 0; i < words.length; i += 1) {
    const { text, dynamic } = words[i];
    if (!text.startsWith("-")) {
      if (dynamic) throw unsettled(`git is called with ${text}`);
      if (text !== "commit") return null;
      if (doubt) throw doubt;
      return place;
    }
    const [name, attached] = text.startsWith("--") && text.includes("=")
      ? [text.slice(0, text.indexOf("=")), text.slice(text.indexOf("=") + 1)]
      : [text];
    if (WITHOUT_VALUE.has(text) || (name === "--exec-path" && attached)) continue;
    if (!PLACE_WITH_VALUE.has(name) && !CONFIG_WITH_VALUE.has(name) && name !== "--namespace") {
      if (words.slice(i).some(mayBeCommit)) throw unsettled(`unknown git option ${text}`);
      return null;
    }
    const value = attached === undefined ? words[++i] : { text: attached, dynamic };
    if (!value) return null;
    if (CONFIG_WITH_VALUE.has(name) && CONFIG_THAT_MOVES_GIT.test(value.text)) throw unsettled(`${name} ${value.text}`);
    // Only a problem when this turns out to be a commit.
    if (value.dynamic) doubt ??= unsettled(`${name} is not a plain value`);
    if (PLACE_WITH_VALUE.has(name)) place.push(name, value.text);
  }
  return null;
}

/** The commits in one list of tokens. A cwd of null means it is not known. */
function commitsIn(tokens, cwd, command) {
  const commits = [];
  const outer = [];
  let directory = cwd;
  // A cd that may not have happened leaves two possible places.
  let conditional = false;
  let branching = false;
  let segment = [];
  let before = ";";

  const finish = (after) => {
    const words = segment.filter((token) => token.text !== undefined);
    const documents = segment.filter((token) => token.body !== undefined);
    const nested = segment.flatMap((token) => token.nested);
    segment = [];

    let start = 0;
    while (start < words.length && (/^\w+=/.test(words[start].text) || BEFORE_A_PROGRAM.has(words[start].text)
      || WRAPPERS.has(words[start].text))) {
      branching ||= BEFORE_A_PROGRAM.has(words[start].text);
      start += 1;
    }
    const program = words[start];
    const rest = words.slice(start + 1);
    const name = basename(program?.text ?? "");
    branching ||= OTHER_BRANCHES.has(name);

    if (["cd", "pushd", "popd"].includes(name)) {
      const target = rest.filter(({ text }) => !["--", "-P", "-L"].includes(text))[0];
      const settled = target && !target.dynamic && !/^[-+]/.test(target.text) && name !== "popd"
        && !branching && !["||", "|"].includes(before) && !["|", "&"].includes(after);
      directory = settled && directory !== null ? resolve(directory, target.text) : null;
      conditional = before === "&&";
    }

    if (name === "git") {
      const place = placeOfCommit(rest);
      if (place && directory === null) throw unsettled("the directory it runs in is not certain");
      if (place) commits.push({ cwd: directory, options: place });
    } else if (program) {
      const nameIsComputed = program.dynamic && /[$`*?{}[]/.test(name) && !["[", "[["].includes(name);
      if (nameIsComputed && rest.some(mayBeCommit)) throw unsettled(`the program is ${program.text}`);
      const git = rest.findIndex(({ text }) => basename(text) === "git");
      const afterGit = git < 0 ? [] : rest.slice(git + 1);
      const launched = LAUNCHERS.has(name)
        && (rest.some(({ text }) => text === "commit") || (git >= 0 && (afterGit.length === 0 || afterGit.some(isExpanded))));
      if (launched || afterGit.some(({ text }) => text === "commit")) throw unsettled(`git is started by ${name}`);
    }

    const shell = ["source", "."].includes(program?.text) ? start : words.findIndex(({ text }) => SHELLS.has(basename(text)));
    if (shell >= 0) {
      const scripts = words.slice(shell + 1);
      for (const text of [...scripts.map((word) => word.text), scripts.map((word) => word.text).join(" ")]) {
        findCommits(text, null);
      }
    }
    // What a shell is fed, or what a substitution puts in the place of a program.
    const isFed = shell >= 0 && (before === "|" || nested.length > 0);
    if ((isFed || program?.nested.length > 0) && mentionsCommit(command)) {
      throw unsettled("it may be inside a script passed to another shell");
    }
    const isText = TEXT_READERS.has(name) && shell < 0 && after !== "|";
    if (!isText && documents.some(({ body }) => mentionsCommit(body))) {
      throw unsettled(`it is in a here-document for ${name || "no program"}`);
    }
    for (const inner of nested) commitsIn(inner, null, command);
  };

  for (const token of [...tokens, { separator: ";" }]) {
    const { separator } = token;
    if (!separator) {
      segment.push(token);
      continue;
    }
    const definesFunction = separator === ")" && before === "(" && segment.length === 0;
    finish(separator);
    if (separator === "(") outer.push(directory);
    if (separator === ")" && outer.length > 0) directory = outer.pop();
    // The body runs later, from wherever the function is called.
    if (definesFunction) directory = null;
    if (conditional && !["&&", "("].includes(separator)) {
      directory = null;
      conditional = false;
    }
    before = separator;
  }
  if (commits.length > 0 && tokens.some(({ text }) => ENVIRONMENT_THAT_MOVES_GIT.test(text ?? ""))) {
    throw unsettled("a GIT_ variable changes the repository");
  }
  return commits;
}

/** [{cwd, options}] for every `git commit` in the command. */
export function findCommits(command, cwd) {
  let tokens;
  try {
    tokens = tokenize(command);
  } catch (error) {
    // Not understood. That only matters when git could be in it.
    if (/git|commit/.test(withoutQuoting(command))) throw error;
    return [];
  }
  return commitsIn(tokens, cwd, command);
}
