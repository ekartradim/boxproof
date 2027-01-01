"""Which commits the secret hook accepts, and that it refuses every other form.

The commands here are only handed to the hook as text. None of them is run.
"""

import json
import time
import unittest

from support import FAKE_AWS_KEY, Sandbox, git


class CommitForms(Sandbox):
    def setUp(self):
        super().setUp()
        (self.workspace / "sub").mkdir()

    def answer(self, command):
        result = self.run_hook("secret_guard.mjs", {"tool_name": "Bash", "tool_input": {"command": command}})
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["hookSpecificOutput"] if result.stdout else {"permissionDecision": "none"}

    def assertAllowed(self, *commands):
        for command in commands:
            with self.subTest(command):
                self.assertEqual(self.answer(command)["permissionDecision"], "none")

    def assertRefused(self, *commands):
        """Because of the form: the repository holds no secret here."""
        for command in commands:
            with self.subTest(command):
                self.assertIn("Run the commit as a separate, plain command",
                              self.answer(command).get("permissionDecisionReason", ""))

    def assertSecretFound(self, *commands):
        for command in commands:
            with self.subTest(command):
                self.assertIn("would write a credential", self.answer(command).get("permissionDecisionReason", ""))

    def test_plain_commits_are_let_through(self):
        self.assertAllowed(
            'git commit -m "fix: it\'s done"', "git -C sub commit -m x", "cd sub && git commit -m x",
            'git add . && git commit -m "a # b { c > d | e & f"', "git commit -m 'costs $5 (`really`)' --amend",
            'git commit -m "first line\n\n- second; line"', 'git add -A; git commit -m "a \\"quoted\\" word" -m two',
            "npm test && git add . && git commit -m x && git push", "git commit -F message.txt")

    def test_plain_commits_are_checked_where_they_happen(self):
        other = self.workspace.parent / "other"
        other.mkdir()
        git(other, "init", "-q")
        (other / "config.py").write_text(FAKE_AWS_KEY)
        git(other, "add", "-A")
        self.assertAllowed("git commit -m x")
        self.assertSecretFound("git -C ../other commit -m x", "cd ../other && git commit -m x",
                               "cd .. && cd other && git commit -m x", "cd .. && git -C other commit -m x",
                               "git add . && git -C '../other' commit -m x",
                               "git commit -m x; git -C ../other commit -m x")

    def test_quotes_inside_a_word_change_nothing(self):
        (self.workspace / "README.md").write_text(FAKE_AWS_KEY)
        self.assertSecretFound("git comm''it -am x", "g''it com\"mit\" -am x")

    def test_commands_that_cannot_commit_are_left_alone(self):
        self.assertAllowed(
            'git -C "$DIR" status', "git log --oneline | head -3", "git ls-files > files",
            "for f in *; do wc -l $f; done", 'bash -c "npm test"', "find . -name '*.py' | xargs wc -l",
            "cat <<X > a\nit's text\nX", "git add *.py", "git log --grep commit", "grep -rn commit src | head",
            "ls .git/hooks | xargs echo", "git diff HEAD~1 -- 'a b'", "awk '{print $1, $2}' file",
            '[ "$a" = "$b" ] && echo "$a"', 'for f in *.py; do wc -l "$f"; done', "IFS=$'\\n' read -r a b",
            'name="$(basename "$file")" && echo "$name"', 'if [[ $a == b* ]]; then ls "$a"; fi', "git rebase main",
            "cat <<'X' > a\n$tool $argument\nX", "git submodule update --init", "echo $((a * b)) $((c))",
            "git checkout -b x && git push -u origin x", 'cd "$(git rev-parse --show-toplevel)" && ls')

    def test_redirection_is_not_an_argument_of_git(self):
        self.assertRefused("git >log commit -m x", "git -C sub 2>/dev/null commit -m x", ">log git commit -m x")

    def test_brace_expansion_is_not_a_group(self):
        self.assertRefused("{git,commit,-m,x}", "git {commit,-m,x}", "git com{mit,} -m x", "git -C {..,commit} -m x")

    def test_hash_inside_an_expansion_is_not_a_comment(self):
        self.assertRefused("echo ${x#y} && git commit -m x", "echo ${x:- #}; git commit -m x",
                           "# a\ngit commit -m x")

    def test_pipe_with_stderr(self):
        self.assertRefused("echo 'git commit -m x' |& sh", "cat script |& git commit -F -",
                           "git commit -m x | tail -3")

    def test_directory_that_is_not_certain(self):
        self.assertRefused("cd sub\ngit commit -m x", "{ cd sub; }; git commit -m x", "(cd sub) && git commit -m x",
                           "cd sub; git commit -m x", "false || cd sub && git commit -m x",
                           "cd - && git commit -m x", "cd $DIR && git commit -m x", "pushd sub && git commit -m x",
                           "cd sub & git commit -m x", "f() { git commit -m x; }; cd sub; f",
                           "command cd sub && git commit -m x")

    def test_configuration_that_renames_or_moves(self):
        self.assertRefused("git -c alias.x=commit x", 'git -c "$setting" x', "git --config-env=alias.x=NAME x",
                           "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.x git x", "export GIT_CONFIG_GLOBAL=f && git x",
                           "git config alias.x commit && git x", "GIT_DIR=../other/.git git commit -m x",
                           "git --git-dir=../other/.git commit -m x", "git -C .. -C sub commit -m x",
                           "git --new-option commit -m x")

    def test_here_document_with_a_continued_line(self):
        self.assertRefused("cat <<X\na\\\nX\ngit commit -m x\nX", "cat <<X\n$(git com\\\nmit -m x)\nX",
                           "echo '<<X'\ngit commit -m x\nX", "bash <<'X'\ngit commit -m x\nX",
                           "git commit -m \"$(cat <<'X'\nfix\nX\n)\"", "git com\\\nmit -m x")

    def test_double_brackets(self):
        self.assertRefused("echo $((1)) $(git commit -m x)", "$((git commit -m x) )",
                           "echo $(( $(git commit -m x) ))", "((1)); git commit -m x")

    def test_git_started_by_another_program(self):
        self.assertRefused("env -C sub git commit -m x", "sudo git commit -m x", "echo commit | xargs git",
                           "find . -exec git commit -m x \\;", "bash -c 'git commit -m x'", "timeout 9 git commit -m x",
                           "git submodule foreach 'git commit -m x'", "time git commit -m x", "eval git commit -m x")

    def test_git_under_a_path(self):
        self.assertAllowed("/usr/bin/git commit -m x", "cd sub && /usr/bin/git commit -m x")
        (self.workspace / "README.md").write_text(FAKE_AWS_KEY)
        self.assertSecretFound("/usr/bin/git commit -am x", "cd sub && /usr/bin/git commit -am x",
                               "cd sub && /usr/bin/git -C .. commit -am x")
        self.assertRefused("/usr/bin/git -c alias.x=commit x", "/usr/bin/git $verb")

    def test_git_that_runs_its_arguments(self):
        self.assertRefused("git submodule foreach 'git com\"\"mit -m x'", "git submodule --quiet foreach '$run'",
                           "git submodule foreach 'g=git; $g com$(echo mit)'", "git rebase -x 'git commit -m x' main",
                           "git rebase main --exec ./run", "git rebase -ix ./run main", "git bisect run ./run",
                           "git filter-branch --msg-filter ./run", "git difftool -y -x ./run",
                           "/usr/bin/git bisect run ./run", "git -C sub rebase -x ./run",
                           "git commit -m x && git grep -O'$run' x")

    def test_long_command_is_answered_in_time(self):
        """A hook that is stopped for its time lets the command through."""
        for repeated in ("git submodule ", "git rebase a ", "git difftool a ", "$(a ", "(", "<<A\nx\n", "'a' \"b\" "):
            with self.subTest(repeated):
                started = time.monotonic()
                self.answer(repeated * 4000)
                self.assertLess(time.monotonic() - started, 5)

    def test_program_that_is_not_spelled_out(self):
        self.assertRefused("$g $c -m x", '"$g" "$c"', "${g} ${c}", "$(echo git) $(echo com)mit", "`echo git` $c",
                           "gi? comm*", "{git,$c,-m} $x", "g$'\\x69't com$'\\x6d'it",
                           "timeout 9 $'\\147it' $'\\x63ommit'", "true && $g $c", "a=1 $g $c",
                           "if true; then $g $c; fi", 'echo "$($g $c)"', 'echo "$("$g" "$c")"',
                           "cat <<X\n$($g $c)\nX", "bash <<'X'\n$g $c\nX")

    def test_quoted_path_before_the_subcommand(self):
        self.assertRefused('git -C "a b" $c -m x', "git -C 'a b' \"$c\"", 'git -C "a b $(pwd)" $c',
                           'git -C "$(dirname "a b")" $c', "git --git-dir='a b' $c")

    def test_commit_that_is_not_spelled_out(self):
        self.assertRefused('git "$verb" -m x', "$git commit -m x", "$'\\x67it' commit -m x", "git c?mmit -m x",
                           "git `echo commit` -m x", "g\\it commit -m x")


if __name__ == "__main__":
    unittest.main()
