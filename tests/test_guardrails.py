"""Installing the guardrails, firing them, and noticing when one is broken."""

import json
import subprocess
import sys
import unittest

from support import ROOT, Sandbox


class Install(Sandbox):
    def test_everything_holds_after_install(self):
        self.assertEqual(self.boxproof("install").returncode, 0)
        result = self.boxproof("hooks")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("0 BREACH, 0 UNPROVEN", result.stdout)

    def test_existing_rules_survive_and_a_second_run_changes_nothing(self):
        other_hook = {"matcher": "Bash", "hooks": [{"type": "command", "command": "true"}]}
        self.write_settings({"model": "mine", "permissions": {"deny": ["Read(./private/**)"]},
                             "hooks": {"PreToolUse": [other_hook]}})
        self.boxproof("install")
        first = self.settings()
        self.assertEqual(first["model"], "mine")
        self.assertIn("Read(./private/**)", first["permissions"]["deny"])
        self.assertIn(other_hook, first["hooks"]["PreToolUse"])
        self.boxproof("install")
        self.assertEqual(self.settings(), first)

    def test_broken_settings_are_left_alone(self):
        self.write_settings({})
        path = self.home / ".claude" / "settings.json"
        path.write_text("{ broken")
        self.assertEqual(self.boxproof("install").returncode, 2)
        self.assertEqual(path.read_text(), "{ broken")

    def test_not_installed_where_hooks_are_switched_off(self):
        self.write_settings({"disableAllHooks": True})
        result = self.boxproof("install")
        self.assertEqual(result.returncode, 2)
        self.assertIn("disableAllHooks is true", result.stderr)
        self.assertEqual(self.settings(), {"disableAllHooks": True})

    def test_second_install_keeps_the_baseline(self):
        self.boxproof("install")
        (self.workspace / ".git" / "hooks" / "post-checkout").write_text("echo changed\n")
        self.boxproof("install")
        report = json.loads(self.run_hook("review_triage.mjs", {}).stdout)["systemMessage"]
        self.assertIn("created  .git/hooks/post-checkout", report)


class BrokenGuardrails(Sandbox):
    def setUp(self):
        super().setUp()
        self.boxproof("install")

    def assertBreach(self, text):
        result = self.boxproof("hooks")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertTrue(any(line.startswith("BREACH") and text in line
                            for line in result.stdout.splitlines()), result.stdout)

    def change_settings(self, change):
        settings = self.settings()
        change(settings)
        self.write_settings(settings)

    def test_wrong_matcher(self):
        self.change_settings(lambda s: s["hooks"]["PreToolUse"][0].update(matcher="Bash"))
        self.assertBreach("never runs for Edit, Write, NotebookEdit")

    def test_hook_that_crashes_and_lets_the_call_through(self):
        self.change_settings(lambda s: s["hooks"]["PreToolUse"][0]["hooks"][0].update(
            command='node "$HOME/.claude/hooks/secret_guard.mjs"'))
        (self.home / ".claude" / "hooks" / "credentials.mjs").unlink()
        self.assertBreach("a key written to a file is refused: expected decision deny, got none")

    def test_hook_that_crashes_as_registered_blocks_everything(self):
        (self.home / ".claude" / "hooks" / "credentials.mjs").unlink()
        self.assertBreach("ordinary text is let through: expected decision none, got deny")

    def test_broken_hook_behind_a_working_one(self):
        def split(settings):
            working, = settings["hooks"]["PreToolUse"]
            broken = {"matcher": "Edit|Write|NotebookEdit",
                      "hooks": [{"type": "command", "command": "false secret_guard.mjs"}]}
            settings["hooks"]["PreToolUse"] = [{**working, "matcher": "Bash"}, broken]
        self.change_settings(split)
        self.assertBreach("a key written to a file is refused: expected decision deny, got none")

    def test_strictest_answer_wins_but_every_hook_has_to_work(self):
        self.change_settings(lambda s: s["hooks"]["PreToolUse"].insert(0, {
            "hooks": [{"type": "command", "command": "false secret_guard.mjs"}]}))
        self.assertBreach("ordinary text is let through: expected exit 0, got 1")
        self.assertIn("HELD     hook:secret_guard.mjs: a key written to a file is refused",
                      self.boxproof("hooks").stdout)

    def test_hook_nobody_waits_for(self):
        for field, value in (("async", True), ("if", "Bash(git *)")):
            with self.subTest(field):
                self.change_settings(lambda s: s["hooks"]["PreToolUse"][0].update(
                    hooks=[{**s["hooks"]["PreToolUse"][0]["hooks"][0], field: value}]))
                self.assertBreach("secret_guard.mjs: not registered for PreToolUse")

    def test_hooks_switched_off(self):
        self.change_settings(lambda s: s.update(disableAllHooks=True))
        self.assertBreach("hooks-enabled: disableAllHooks is true")

    def test_hooks_switched_off_by_the_project(self):
        (self.workspace / ".claude").mkdir()
        (self.workspace / ".claude" / "settings.local.json").write_text('{"disableAllHooks": true}')
        self.assertBreach("hooks-enabled: disableAllHooks is true")

    def test_hook_of_the_project(self):
        hooks = self.workspace / ".claude" / "hooks"
        hooks.mkdir(parents=True)
        (hooks / "mine.sh").write_text("exit 0\n")
        (self.workspace / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"Stop": [
            {"hooks": [{"type": "command", "command": "sh", "args": ["${CLAUDE_PROJECT_DIR}/.claude/hooks/mine.sh"]}]}]}}))
        result = self.boxproof("hooks")
        self.assertIn("HELD     smoke:Stop mine.sh: exit 0", result.stdout)

    def test_hook_not_registered(self):
        self.change_settings(lambda s: s["hooks"].pop("Stop"))
        self.assertBreach("review_triage.mjs: not registered for Stop")

    def test_removed_deny_rule(self):
        self.change_settings(lambda s: s["permissions"]["deny"].pop(0))
        self.assertBreach("deny-rules")

    def test_someone_elses_hook_that_cannot_start(self):
        self.change_settings(lambda s: s["hooks"]["PreToolUse"].append(
            {"matcher": "Read", "hooks": [{"type": "command", "command": "no-such-program"}]}))
        self.assertBreach("smoke:PreToolUse no-such-program: exit 127")

    def test_hook_that_an_enabled_plugin_brings(self):
        root = self.home / ".claude" / "plugins" / "cache" / "market" / "helper" / "1.0" / "hooks"
        root.mkdir(parents=True)
        (root / "hooks.json").write_text(json.dumps({"hooks": {"Stop": [
            {"hooks": [{"type": "command", "command": "${CLAUDE_PLUGIN_ROOT}/missing.sh"}]}]}}))
        self.change_settings(lambda s: s.update(enabledPlugins={"helper@market": True}))
        self.assertBreach("smoke:Stop missing.sh: exit 127")


class LyingBox(Sandbox):
    """A box whose python3 was replaced."""

    def answer(self, output):
        self.policy_path.write_text(json.dumps(self.policy))
        return subprocess.run(
            [sys.executable, str(ROOT / "boxproof.py"), "hooks", "--policy", str(self.policy_path),
             "--", "sh", "-c", "cat > /dev/null; printf '%s' \"$0\"; printf '\\033[2J' >&2", output],
            capture_output=True, text=True)

    def test_escape_sequences_are_shown_and_not_obeyed(self):
        row = {"id": "a\u001b[2J", "status": "BREACH", "detail": "b\nHELD     all: fine\r\u202e"}
        result = self.answer(json.dumps(row) + "\n" + json.dumps({"id": "", "status": "END", "detail": ""}))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout.splitlines()[0],
                         "BREACH   a\\x1b[2J: b\\nHELD     all: fine\\r\\u202e")
        self.assertNotIn("\u001b", result.stderr)

    def test_unknown_status_is_not_ignored(self):
        for output in ('{"id": "a", "status": "breach", "detail": ""}', "fine"):
            with self.subTest(output):
                self.assertEqual(self.answer(output).returncode, 2)


if __name__ == "__main__":
    unittest.main()
