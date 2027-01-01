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
// git runs the argument of these, whatever it is. Separate patterns, and not
// one that spans the command: it took minutes on a long one, and a hook that is
// stopped for its time lets the command through.
const GIT_RUNS_A_COMMAND = [
  [/\bsubmodule\b/, /\bforeach\b/],
  [/\brebase\b/, /\s(-\w*x|--exe?c?(?=[\s=]|$))/],
  [/\bbisect\b/, /\brun\b/],
  [/\bdifftool\b/, /\s(-\w*x|--ext)/],
  [/\bfilter-branch\b/],
];
const COMPUTED = /[$`*?{}[\]<>()]/;
const EXPANSION = /[$`*?{[]/;
// "$$" is how outline() marks one that stood in quotes.
const SUBSTITUTION = /\$[($]|`/;
// $(...) whose program and a later word are both computed, quoted or not.
const SUBSTITUTED_PROGRAM =
  /(\$\(|`)\s*[\w./-]*[$*?{[][^\s;&|()]*\s[^;&|()\n]*[$*?{[]/;
// $'\x67it'. The other escapes, such as $'\n', cannot spell a letter.
const SPELLED_WITH_ESCAPES = /\$'[^']*\\[xuUc0-7]/;
const SHELL = /\b(ba|z|da|k)?sh\b/;
// What can stand before the program in a command.
const BEFORE_A_PROGRAM =
  /^(\w+=.*|if|then|else|elif|while|until|do|time|command|builtin|exec|env|sudo|nohup|!|\{)$/;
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
const NOT_BESIDE_A_COMMIT = new Set(
  (
    ". alias bash bind break builtin case command continue coproc dash declare do done elif else emulate enable " +
    "env esac eval exec exit export fi for function hash if ksh let local logout popd pushd read readonly return " +
    "select set setopt sh shift shopt source sudo then time trap typeset unalias unset until while xargs zsh"
  ).split(" "),
);
// Subcommands that run their arguments, or can give "commit" another name.
const GIT_RUNS_ARGUMENTS = new Set(
  "bisect config difftool filter-branch for-each-repo hook mergetool rebase submodule".split(
    " ",
  ),
);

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
        const value = GIT_OPTIONS_WITH_VALUE.has(option) ? words.shift() : "";
        // Where a substitution ends is the shell's business.
        if (SUBSTITUTION.test(option + value)) return true;
      }
      return COMPUTED.test(words[0] ?? "");
    });
}

/**
 * The command with each quoted text as one word, without comments and without
 * here-documents that no shell reads. It is a guess at where programs stand,
 * and it only ever adds reasons to refuse.
 */
function outline(command) {
  const substitutions = [];
  const text = command.replace(
    /'([^']*)'|"((?:[^"\\]|\\[\s\S])*)"|<<<|<<-?[ \t]*(['"]?)(\w+)\3([^\n]*)\n(?:[\s\S]*?\n)?[ \t]*\4(?=\n|$)|\\([\s\S])|(?<=^|\s)#[^\n]*/g,
    (all, single, double, quote, delimiter, restOfLine, escaped) => {
      if (single !== undefined) return single.replace(/[^\w./=-]/g, "_");
      if (double !== undefined) {
        const word = double.replace(/[^\w./=$-]/g, "_");
        if (!SUBSTITUTION.test(double)) return word;
        substitutions.push(double);
        return "$$" + word;
      }
      if (delimiter !== undefined) {
        const isRun = SHELL.test(command) || (!quote && SUBSTITUTION.test(all));
        return isRun ? all : restOfLine;
      }
      return escaped === undefined ? " " : escaped.replace(/\W/, "_");
    },
  );
  return [text, ...substitutions].join("\n");
}

/** Whether a program is computed, and its arguments could make it a commit. */
function runsSomethingUnclear(outlined) {
  // Innermost first: a substitution holds a command of its own, and is one
  // computed word in the command around it.
  const pieces = [];
  let rest = outlined;
  let before;
  do {
    before = rest;
    rest = rest.replace(
      /(\$?)\(([^()]*)\)|`([^`]*)`/g,
      (_, dollar, inside, ticked) => {
        pieces.push(inside ?? ticked);
        return dollar || ticked !== undefined ? "$" : ";";
      },
    );
  } while (rest !== before);
  return [...pieces, rest]
    .flatMap((piece) => piece.split(/[\n;&|()]/))
    .some((piece) => {
      const words = piece.trim().split(/\s+/);
      while (words.length > 0 && BEFORE_A_PROGRAM.test(words[0])) words.shift();
      const [program = "", ...later] = words;
      return (
        EXPANSION.test(program) &&
        !/^\[\[?$/.test(program) &&
        later.some((word) => word === "commit" || EXPANSION.test(word))
      );
    });
}

/** Loose on purpose: a false alarm costs one rewritten command. */
function couldCommit(command) {
  const joined = command.replace(/\\\r?\n/g, "");
  const text = joined.replace(/['"\\]/g, "");
  const outlined = outline(joined);
  return (
    (/\bcommit\b/.test(text) &&
      (text.includes("git") || COMPUTED.test(text))) ||
    text.includes("GIT_CONFIG") ||
    (GIT.test(text) && RUNS_OTHER_TEXT.test(text)) ||
    (GIT.test(text) &&
      GIT_RUNS_A_COMMAND.some((words) =>
        words.every((word) => word.test(text)),
      )) ||
    SPELLED_WITH_ESCAPES.test(joined) ||
    // Both: the outline keeps a quoted path together, and the bare text shows
    // what is inside a quoted script.
    asksGitForSomethingUnclear(text) ||
    asksGitForSomethingUnclear(outlined) ||
    SUBSTITUTED_PROGRAM.test(text) ||
    runsSomethingUnclear(outlined)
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
    // /usr/bin/git is git as well.
    const isGit = basename(program) === "git";
    const options = isGit && rest[0] === "-C" ? rest.slice(0, 2) : [];
    const subcommand = isGit ? (rest[options.length] ?? "") : null;
    if (subcommand === "commit") {
      commits.push({ cwd: directory, options });
      continue;
    }
    // Not a commit itself, and it must not be able to start one either. Quoted
    // text may be a script. Only a commit message can hold anything.
    const startsOthers = isGit
      ? !/^[a-z][a-z-]*$/.test(subcommand) || GIT_RUNS_ARGUMENTS.has(subcommand)
      : program.includes("=") || NOT_BESIDE_A_COMMIT.has(basename(program));
    const mentionsGit = rest.some((word) =>
      GIT.test(word.replace(/['"\\]/g, "")),
    );
    const isComputed = [program, ...rest].some((word) => COMPUTED.test(word));
    if (startsOthers || mentionsGit || isComputed) throw new Error(REFUSAL);
  }
  return commits;
}
