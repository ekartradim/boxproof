/**
 * Finds the `git commit` calls in a shell command, and where each one runs.
 *
 * This is an allowlist, not a shell parser. A parser that disagrees with the
 * real shell about one redirection or brace scans the wrong repository and
 * calls it clean. So there are two steps: a loose test whether the command
 * could commit at all, and, if it could, a strict grammar of literal words in
 * which there is nothing to disagree about. Everything else throws, and the
 * caller refuses the command.
 */

import { basename, resolve } from "node:path";

const REFUSAL =
  "this could make a commit, and it is not written in a form that can be checked." +
  ' Run the commit as a separate, plain command: git commit -m "message", git -C path commit -F file,' +
  ' or cd path && git commit -m "message", without variables, $(...), pipes, redirections or here-documents';

// git as a word, and not as a part of .gitignore, .git/config or git-lfs.
const GIT = /(?<![\w.-])git(?![\w./-])/;
// With these, the text of the command does not show what git is asked to do.
const RUNS_OTHER_TEXT =
  /\b(eval|source|xargs|alias)\b|(^|[\s;&|(])\.\s|\b(ba|z|da|k)?sh\s+(-\S+\s+)*-\w*c\b/;
const COMPUTED = /[$`*?{}[\]<>()]/;
const GIT_OPTIONS_WITH_VALUE = new Set([
  "-C",
  "--git-dir",
  "--work-tree",
  "--namespace",
]);

// Literal text only: bare characters without a meaning to any shell, '...',
// and "..." without expansions.
const WORD = /(?:[\w./:@%+,^=-]|'[^']*'|"(?:[^"\\$`]|\\["\\$`])*")+/y;
const BETWEEN_WORDS = /[ \t]+/y;
const SEPARATOR = /[ \t]*(&&|;)[ \t]*/y;

// Builtins and keywords that change what a later command in the line means,
// and programs that run their arguments.
const NOT_BESIDE_A_COMMIT = new Set([
  ".",
  "alias",
  "bash",
  "bind",
  "break",
  "builtin",
  "case",
  "command",
  "continue",
  "coproc",
  "dash",
  "declare",
  "do",
  "done",
  "elif",
  "else",
  "emulate",
  "enable",
  "env",
  "esac",
  "eval",
  "exec",
  "exit",
  "export",
  "fi",
  "for",
  "function",
  "hash",
  "if",
  "ksh",
  "let",
  "local",
  "logout",
  "popd",
  "pushd",
  "read",
  "readonly",
  "return",
  "select",
  "set",
  "setopt",
  "sh",
  "shift",
  "shopt",
  "source",
  "sudo",
  "then",
  "time",
  "trap",
  "typeset",
  "unalias",
  "unset",
  "until",
  "while",
  "xargs",
  "zsh",
]);

/** Whether git is asked for something that only the shell or a setting can tell. */
function asksGitForSomethingUnclear(text) {
  return text
    .split(GIT)
    .slice(1)
    .some((afterGit) => {
      const words = afterGit.trim().split(/\s+/);
      while (words[0]?.startsWith("-")) {
        const option = words.shift();
        if (/^(-c|--config-env)/.test(option)) return true;
        if (GIT_OPTIONS_WITH_VALUE.has(option)) words.shift();
      }
      return COMPUTED.test(words[0] ?? "");
    });
}

/** Loose on purpose: a false alarm costs one rewritten command. */
function couldCommit(command) {
  const text = command.replace(/\\\r?\n/g, "").replace(/['"\\]/g, "");
  return (
    (/\bcommit\b/.test(text) &&
      (text.includes("git") || COMPUTED.test(text))) ||
    text.includes("GIT_CONFIG") ||
    (GIT.test(text) && RUNS_OTHER_TEXT.test(text)) ||
    asksGitForSomethingUnclear(text)
  );
}

/** The command as [{words, after}], or a refusal when it is more than plain words. */
function plainCommands(command) {
  const source = command.trim();
  const commands = [];
  let at = 0;
  const next = (pattern) => {
    pattern.lastIndex = at;
    const match = pattern.exec(source);
    if (match) at = pattern.lastIndex;
    return match;
  };
  while (at < source.length || commands.at(-1)?.after) {
    const words = [];
    do {
      const word = next(WORD);
      if (!word) break;
      words.push(
        word[0].replace(
          /'([^']*)'|"((?:[^"\\]|\\.)*)"/gs,
          (_, single, double) => single ?? double.replace(/\\(.)/gs, "$1"),
        ),
      );
    } while (next(BETWEEN_WORDS));
    const after = next(SEPARATOR)?.[1];
    if (words.length === 0 || (!after && at < source.length))
      throw new Error(REFUSAL);
    commands.push({ words, after });
  }
  return commands;
}

/** [{cwd, options}] for every `git commit` in the command. */
export function findCommits(command, cwd) {
  if (!couldCommit(command)) return [];

  const commands = plainCommands(command);
  // After `cd x;` the next command runs whether or not the cd worked. In a
  // chain of && it runs only when everything before it did.
  const isOneChain = commands.every(({ after }) => after !== ";");
  const commits = [];
  let directory = cwd;
  for (const {
    words: [program, ...rest],
  } of commands) {
    if (program === "cd") {
      if (!isOneChain || rest.length !== 1 || /^(-|$)/.test(rest[0]))
        throw new Error(REFUSAL);
      directory = resolve(directory, rest[0]);
      continue;
    }
    const mentionsGit = rest.some((word) =>
      GIT.test(word.replace(/['"\\]/g, "")),
    );
    if (program !== "git") {
      if (
        program.includes("=") ||
        NOT_BESIDE_A_COMMIT.has(basename(program)) ||
        mentionsGit
      )
        throw new Error(REFUSAL);
      continue;
    }
    const options = rest[0] === "-C" ? rest.slice(0, 2) : [];
    const [subcommand, ...subcommandArguments] = rest.slice(options.length);
    if (!/^[a-z][a-z-]*$/.test(subcommand ?? "")) throw new Error(REFUSAL);
    if (subcommand === "commit") commits.push({ cwd: directory, options });
    // `git config alias.x commit`, and `git submodule foreach 'git commit'`.
    else if (
      subcommand === "config" ||
      (mentionsGit && subcommandArguments.join(" ").includes("commit"))
    ) {
      throw new Error(REFUSAL);
    }
  }
  return commits;
}
