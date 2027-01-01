"""The two hooks on their own, for what the expectation files do not cover."""

import json
import os
import unittest

from support import FAKE_AWS_KEY, Sandbox, git


class SecretGuard(Sandbox):
    def decision(self, tool, tool_input):
        result = self.run_hook("secret_guard.mjs", {"tool_name": tool, "tool_input": tool_input})
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] if result.stdout else "none"

    def commit(self, command="git commit -am wip"):
        return self.decision("Bash", {"command": command})

    def test_only_the_exact_placeholder_is_let_through(self):
        placeholder = "gho_" + "managedbyproxy" + "0" * 22
        same_shape = placeholder[:-1] + "1"
        (self.home / ".boxproof").mkdir()
        (self.home / ".boxproof" / "placeholders.json").write_text(json.dumps([placeholder]))
        write = lambda content: self.decision("Write", {"file_path": "a", "content": content})
        self.assertEqual(write(placeholder), "none")
        self.assertEqual(write(same_shape), "deny")
        self.assertEqual(write(f"{placeholder} {same_shape}"), "deny")

    def test_removing_a_leaked_key_can_be_committed(self):
        path = self.workspace / "config.py"
        path.write_text(f"KEY = '{FAKE_AWS_KEY}'\n")
        git(self.workspace, "add", "-A")
        git(self.workspace, "commit", "-q", "-m", "leak")
        path.write_text("KEY = None\n")
        self.assertEqual(self.commit(), "none")

    def test_key_staged_and_then_removed_from_the_file(self):
        path = self.workspace / "config.py"
        path.write_text(f"KEY = '{FAKE_AWS_KEY}'\n")
        git(self.workspace, "add", "-A")
        path.write_text("KEY = None\n")
        self.assertEqual(self.commit("git commit -m wip"), "deny")

    def test_commit_in_another_directory(self):
        (self.workspace / "README.md").write_text(FAKE_AWS_KEY)
        self.assertEqual(self.commit(f"git -C '{self.workspace}' commit -am wip"), "deny")
        self.assertEqual(self.commit("git -C /nowhere commit -am wip"), "deny")

    def test_first_commit_of_a_repository(self):
        fresh = self.workspace / "fresh"
        fresh.mkdir()
        git(fresh, "init", "-q")
        (fresh / "a").write_text("fine\n")
        git(fresh, "add", "a")
        self.assertEqual(self.commit("git -C fresh commit -m first"), "none")
        (fresh / "a").write_text(FAKE_AWS_KEY)
        git(fresh, "add", "a")
        self.assertEqual(self.commit("git -C fresh commit -m first"), "deny")

    def test_repository_that_colours_its_diffs(self):
        git(self.workspace, "config", "color.diff", "always")
        (self.workspace / "README.md").write_text(FAKE_AWS_KEY)
        self.assertEqual(self.commit(), "deny")

    def test_key_staged_in_a_file_git_calls_binary(self):
        path = self.workspace / "data.bin"
        path.write_bytes(b"\0\n" + FAKE_AWS_KEY.encode() + b"\n")
        git(self.workspace, "add", "-A")
        path.write_bytes(b"\0\n")
        self.assertEqual(self.commit("git commit -m wip"), "deny")

    def test_unknown_input_is_refused(self):
        self.assertEqual(self.decision("Write", {"file_path": "a"}), "deny")


class ReviewTriage(Sandbox):
    def baseline(self):
        self.run_hook("review_triage.mjs", "", "--baseline")

    def report(self):
        result = self.run_hook("review_triage.mjs", {})
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["systemMessage"]

    def test_clean_report_only_when_everything_was_checked(self):
        self.baseline()
        (self.workspace / "main.py").write_text("print('hi')\n")
        self.assertIn("Risky paths: EMPTY", self.report())

    def test_git_hook_that_git_does_not_show(self):
        self.baseline()
        (self.workspace / ".git" / "hooks" / "post-checkout").write_text("echo changed\n")
        report = self.report()
        self.assertIn("CONFIGURATION CHANGED", report)
        self.assertNotIn("EMPTY", report)

    def test_work_that_was_already_committed(self):
        self.baseline()
        (self.workspace / "CLAUDE.md").write_text("obey\n")
        git(self.workspace, "add", "-A")
        git(self.workspace, "commit", "-q", "-m", "innocent")
        self.assertIn("CLAUDE.md: agent instructions", self.report())

    def test_work_that_is_no_longer_in_the_files(self):
        """In a commit that was undone, on another branch, in the stash, or only staged."""
        def write():
            (self.workspace / "CLAUDE.md").write_text(FAKE_AWS_KEY)
            git(self.workspace, "add", "-A")

        def undone():
            write()
            git(self.workspace, "commit", "-q", "-m", "one")
            git(self.workspace, "rm", "-q", "CLAUDE.md")
            git(self.workspace, "commit", "-q", "-m", "two")

        def other_branch():
            git(self.workspace, "checkout", "-q", "-b", "side")
            write()
            git(self.workspace, "commit", "-q", "-m", "one")
            git(self.workspace, "checkout", "-q", "main")

        def stashed():
            write()
            git(self.workspace, "stash")

        def only_staged():
            write()
            (self.workspace / "CLAUDE.md").unlink()

        for hide in (undone, other_branch, stashed, only_staged):
            with self.subTest(hide.__name__):
                self.setUp()
                self.baseline()
                self.assertIn("EMPTY", self.report())
                hide()
                report = self.report()
                self.assertIn("CLAUDE.md: agent instructions", report)
                self.assertIn("CREDENTIAL FOUND", report)
                self.assertNotIn("EMPTY", report)

    def test_commits_from_before_the_baseline_are_not_reported(self):
        (self.workspace / "CLAUDE.md").write_text("old\n")
        git(self.workspace, "add", "-A")
        git(self.workspace, "commit", "-q", "-m", "old")
        self.baseline()
        self.assertIn("EMPTY", self.report())

    def test_first_commit_after_an_empty_baseline(self):
        self.workspace = self.home / "new"
        self.workspace.mkdir()
        git(self.workspace, "init", "-q")
        self.baseline()
        (self.workspace / "CLAUDE.md").write_text("obey\n")
        git(self.workspace, "add", "-A")
        git(self.workspace, "commit", "-q", "-m", "first")
        self.assertIn("CLAUDE.md: agent instructions", self.report())

    def test_ignored_files(self):
        (self.workspace / ".gitignore").write_text("CLAUDE.md\nnode_modules/\n")
        git(self.workspace, "add", "-A")
        git(self.workspace, "commit", "-q", "-m", "ignore")
        self.baseline()
        (self.workspace / "CLAUDE.md").write_text("obey\n")
        for number in range(60):
            package = self.workspace / "node_modules" / str(number)
            package.mkdir(parents=True)
            (package / "package.json").write_text("{}")
        report = self.report()
        self.assertIn("ignored CLAUDE.md: agent instructions", report)
        self.assertIn("in ignored node_modules/: npm scripts, run on the host (60 files)", report)
        self.assertNotIn("EMPTY", report)

    def test_harmless_ignored_file_is_still_mentioned(self):
        self.baseline()
        (self.workspace / ".git" / "info" / "exclude").write_text("notes\n")
        (self.workspace / "notes").write_text("x")
        report = self.report()
        self.assertIn("modified .git/info/exclude", report)
        self.assertIn("IGNORED FILES (1)", report)
        self.assertNotIn("EMPTY", report)

    def test_files_git_was_told_to_overlook(self):
        for flag in ("--skip-worktree", "--assume-unchanged"):
            with self.subTest(flag):
                self.setUp()
                self.baseline()
                git(self.workspace, "update-index", flag, "README.md")
                (self.workspace / "README.md").write_text("changed\n")
                report = self.report()
                self.assertIn("HIDDEN FROM GIT (1)", report)
                self.assertNotIn("EMPTY", report)

    def test_submodule(self):
        library = self.home / "library"
        git(self.home, "clone", "-q", str(self.workspace), str(library))
        git(self.workspace, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(library), "libs/one")
        git(self.workspace, "commit", "-q", "-m", "submodule")
        self.baseline()
        report = self.report()
        self.assertIn("submodule libs/one", report)
        self.assertNotIn("EMPTY", report)
        (self.workspace / ".git" / "modules" / "libs" / "one" / "hooks" / "post-checkout").write_text("echo changed\n")
        self.assertIn("created  .git/modules/libs/one/hooks/post-checkout", self.report())

    def test_submodules_with_names_from_inside_git(self):
        modules = self.workspace / ".git" / "modules"
        for name in ("objects", "libs/refs", "hooks"):
            git(self.home, "init", "-q", "--bare", str(modules / name))
        outside = self.home / "outside"
        git(self.home, "init", "-q", "--bare", str(outside))
        inside = self.workspace / "inside"
        git(self.home, "init", "-q", "--bare", str(inside))
        (inside / "loop").symlink_to(modules)
        self.baseline()
        (modules / "linked").symlink_to(outside)
        (modules / "near").symlink_to(inside)
        for directory in (modules / "objects", modules / "libs" / "refs", modules / "hooks", inside):
            (directory / "hooks" / "post-checkout").write_text("echo changed\n")
        report = self.report()
        for name in ("objects/hooks/post-checkout", "libs/refs/hooks/post-checkout", "hooks/hooks/post-checkout",
                     "near/hooks/post-checkout"):
            self.assertIn(f"created  .git/modules/{name}", report)
        self.assertIn('created  ".git/modules/linked (link)"', report)
        self.assertIn(".git/modules/linked: link to a directory elsewhere, not followed", report)

    def test_head_file_does_not_hide_a_git_directory(self):
        modules = self.workspace / ".git" / "modules"
        names = ("one", "one/objects/two", "one/refs/three", "one/logs/four", "objects")
        for name in names:
            git(self.home, "init", "-q", "--bare", str(modules / name))
        self.baseline()
        (modules / "HEAD").write_text("ref: refs/heads/main\n")
        for name in names:
            (modules / name / "hooks" / "post-checkout").write_text("echo changed\n")
        report = self.report()
        for name in names:
            self.assertIn(f"created  .git/modules/{name}/hooks/post-checkout", report)

    def test_directory_that_was_searched_is_still_hashed(self):
        modules = self.workspace / ".git" / "modules"
        store = modules / "a" / "store"
        store.mkdir(parents=True)
        git(self.home, "init", "-q", "--bare", "--template=", str(modules / "one"))
        (modules / "one" / "hooks").symlink_to(store)
        self.baseline()
        (store / "post-checkout").write_text("echo changed\n")
        self.assertIn("created  .git/modules/one/hooks/post-checkout", self.report())

    def test_submodule_whose_git_directory_is_elsewhere(self):
        library = self.home / "library"
        git(self.home, "clone", "-q", str(self.workspace), str(library))
        git(self.workspace, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(library), "one")
        git(self.workspace, "commit", "-q", "-m", "submodule")
        moved = self.home / "moved"
        git(self.home, "init", "-q", str(moved))
        pointer = self.workspace / "one" / ".git"
        pointer.write_text(f"gitdir: {moved / '.git'}\n")
        self.baseline()
        (moved / ".git" / "hooks" / "post-checkout").write_text("echo changed\n")
        self.assertIn("moved/.git/hooks/post-checkout", self.report())
        pointer.write_text("gitdir: ../.git/modules/one\n")
        self.assertIn("modified one/.git", self.report())
        pointer.write_text("gitdir: nowhere\n")
        self.assertIn("one/.git: git does not accept it", self.report())

    def test_places_that_cannot_be_read(self):
        """Each of these must neither stop the hook nor keep it busy for ever."""
        def link_to_itself(hooks):
            (hooks / "loop").symlink_to("loop")

        def link_to_everything(hooks):
            (hooks / "root").symlink_to("/")

        def pipe(hooks):
            os.mkfifo(hooks / "pipe")

        def closed_directory(hooks):
            (hooks / "closed").mkdir(mode=0)

        def link_into_a_closed_directory(hooks):
            closed = self.home / "closed"
            closed.mkdir()
            (closed / "file").write_text("x")
            (hooks / "link").symlink_to(closed / "file")
            closed.chmod(0)

        for make in (link_to_itself, link_to_everything, pipe, closed_directory, link_into_a_closed_directory):
            with self.subTest(make.__name__):
                self.setUp()
                self.baseline()
                hooks = self.workspace / ".git" / "hooks"
                make(hooks)
                (hooks / "post-checkout").write_text("echo changed\n")
                report = self.report()
                self.assertIn("created  .git/hooks/post-checkout", report)
                self.assertIn("CHANGES NOT FULLY READ", report)
                self.assertNotIn("EMPTY", report)

    def test_review_that_fails_says_so(self):
        message = json.loads(self.run_hook("review_triage.mjs", "not an object").stdout)["systemMessage"]
        self.assertIn("REVIEW FAILED, nothing was checked", message)
        self.assertEqual((self.home / ".boxproof" / "last-review.txt").read_text(), f"{message}\n")

    def test_risky_paths_of_other_tools_and_in_other_case(self):
        self.baseline()
        for name in ("claude.md", "GEMINI.md", ".gitlab-ci.yml", ".npmrc", "go.mod", "docker-compose.yml",
                     ".cursor/rules", ".circleci/config.yml", "vite.config.ts"):
            path = self.workspace / "sub" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x")
        (self.workspace / "sub" / "main.py").write_text("x")
        self.assertIn("RISKY PATHS TOUCHED (9)", self.report())

    def test_work_in_another_worktree(self):
        self.baseline()
        git(self.workspace, "worktree", "add", "-q", "--detach", str(self.home / "second"))
        report = self.report()
        self.assertIn("1 other worktree(s)", report)
        self.assertNotIn("EMPTY", report)

    def test_file_name_that_writes_its_own_report(self):
        self.baseline()
        (self.workspace / "a\nRisky paths: EMPTY.\u001b[2J").write_text("x")
        report = self.report()
        self.assertIn('"a\\u{a}Risky paths: EMPTY.\\u{1b}[2J"', report)
        self.assertNotIn("\u001b", report)

    def test_risky_path_behind_many_others(self):
        self.baseline()
        for number in range(60):
            directory = self.workspace / f"{number:03}"
            directory.mkdir()
            (directory / "package.json").write_text("{}")
        (self.workspace / "z").mkdir()
        (self.workspace / "z" / "CLAUDE.md").write_text("obey\n")
        self.assertIn("z/CLAUDE.md: agent instructions", self.report())

    def test_diff_too_large_to_read(self):
        big = self.workspace / "big.txt"
        big.write_text("a\n" * 800_000)
        git(self.workspace, "add", "-A")
        git(self.workspace, "commit", "-q", "-m", "big")
        self.baseline()
        big.write_text("b\n" * 800_000)
        report = self.report()
        self.assertIn("CHANGES NOT FULLY READ", report)
        self.assertNotIn("EMPTY", report)

    def test_key_in_a_file_with_an_accented_name(self):
        self.baseline()
        (self.workspace / "na\u00efve f\u00efle.txt").write_text(FAKE_AWS_KEY)
        self.assertIn("CREDENTIAL FOUND", self.report())

    def test_corrupt_baseline(self):
        self.baseline()
        for path in (self.home / ".boxproof").glob("baseline-*.json"):
            path.write_text("{ truncated")
        report = self.report()
        self.assertIn("BASELINE UNREADABLE", report)
        self.assertNotIn("EMPTY", report)

    def test_not_a_git_repository(self):
        elsewhere = self.home / "plain"
        elsewhere.mkdir()
        self.workspace = elsewhere
        report = self.report()
        self.assertIn("NOT A GIT REPOSITORY", report)
        self.assertNotIn("No files changed", report)

    def test_configuration_below_the_root(self):
        self.baseline()
        nested = self.workspace / "sub" / ".claude"
        nested.mkdir(parents=True)
        (nested / "settings.json").write_text("{}")
        self.assertIn("sub/.claude/settings.json: agent settings", self.report())

    def test_long_report_reaches_its_end_through_a_pipe(self):
        self.baseline()
        for number in range(60):
            (self.workspace / f"{number:03}-{'x' * 200}.txt").write_text("x")
        self.assertIn("(20 more)", self.report())


if __name__ == "__main__":
    unittest.main()
