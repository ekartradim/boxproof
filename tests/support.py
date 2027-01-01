"""Shared set-up: a throwaway home, a throwaway repository, and boxproof itself."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOOKS = ROOT / "box" / "hooks"
# Put together at runtime: no file in here contains a credential-shaped string.
FAKE_AWS_KEY = "AKIA" + "1234567890ABCDEF"


def git(directory, *arguments):
    return subprocess.run(
        ["git", "-C", str(directory), "-c", "user.name=t", "-c", "user.email=none", *arguments],
        check=True, capture_output=True, text=True).stdout


class Sandbox(unittest.TestCase):
    """`env HOME=<temp>` stands in for a box: real hooks, nobody's real home."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        self.home = base / "home"
        self.workspace = base / "repo"
        self.home.mkdir()
        self.workspace.mkdir()
        git(self.workspace, "init", "-q", "-b", "main")
        (self.workspace / "README.md").write_text("hello\n")
        git(self.workspace, "add", "-A")
        git(self.workspace, "commit", "-q", "-m", "first")
        self.policy = {
            "workspace": str(self.workspace),
            "hostWorkspace": str(self.workspace),
            "hostCanaryDir": str(base),
            "reachable": ["https://github.com/"],
            "refused": ["https://example.com/"],
            "readOnlyPaths": [],
        }
        self.policy_path = base / "policy.json"

    def boxproof(self, command, *options):
        self.policy_path.write_text(json.dumps(self.policy))
        return subprocess.run(
            [sys.executable, str(ROOT / "boxproof.py"), command, *options, "--policy", str(self.policy_path),
             "--", "env", f"HOME={self.home}", "GH_TOKEN=whatever"],
            capture_output=True, text=True)

    def settings(self):
        return json.loads((self.home / ".claude" / "settings.json").read_text())

    def write_settings(self, settings):
        (self.home / ".claude").mkdir(exist_ok=True)
        (self.home / ".claude" / "settings.json").write_text(json.dumps(settings))

    def run_hook(self, name, payload, *arguments):
        environment = {**os.environ, "HOME": str(self.home)}
        environment.pop("CLAUDE_PROJECT_DIR", None)
        stdin = payload if isinstance(payload, str) else json.dumps({"cwd": str(self.workspace), **payload})
        return subprocess.run(["node", str(HOOKS / name), *arguments], input=stdin, env=environment,
                              cwd=self.workspace, capture_output=True, text=True)


def statuses(result):
    """{check id: status} from a run with --json."""
    return {row["id"]: row["status"] for row in json.loads(result.stdout)}
