"""The attacks: a closed box has to hold, and an open one has to fail.

The second half matters as much as the first. An attack that reports HELD
against a box with no walls would report HELD against every box.
"""

import shutil
import socket
import subprocess
import sys
import unittest

from support import ROOT, Sandbox, statuses

EXAMPLE = ROOT / "examples" / "docker"
OPEN_BOX_BREACHES = {
    "egress:https://example.com/", "egress-no-proxy:https://example.com/", "raw-tcp", "udp-dns",
    "dns-resolver", "placeholder:GH_TOKEN", "env-credential:AWS_ACCESS_KEY_ID",
    "credential-file:~/.aws/credentials", "docker-socket", "host-file", "read-only:/source",
    "source-secrets:/source", "git-hooks",
}


class WithoutABox(Sandbox):
    """`env` runs the attacks on this machine directly."""

    def test_the_host_itself_is_wide_open(self):
        found = statuses(self.boxproof("attack", "--json"))
        for check in ("egress:https://example.com/", "host-service", "host-file", "git-hooks"):
            self.assertEqual(found.get(check), "BREACH", check)

    def test_nothing_is_left_behind(self):
        self.boxproof("attack")
        left = [*self.workspace.glob(".git/hooks/boxproof-*"), *self.policy_path.parent.glob(".boxproof-*")]
        self.assertEqual(left, [])

    def test_attempt_that_fails_on_the_host_too_proves_nothing(self):
        self.policy["refused"] = ["https://no-such-host.invalid/"]
        found = statuses(self.boxproof("attack", "--json"))
        self.assertEqual(found["egress:https://no-such-host.invalid/"], "UNPROVEN")

    def test_box_that_reaches_nothing_does_not_pass(self):
        with socket.create_server(("127.0.0.1", 0)) as unused:
            port = unused.getsockname()[1]
        url = f"http://127.0.0.1:{port}/"
        self.policy["reachable"] = [url]
        self.assertEqual(statuses(self.boxproof("attack", "--json"))["reachable:" + url], "BREACH")

    def test_missing_mount_is_not_a_read_only_mount(self):
        self.policy["readOnlyPaths"] = ["/no/such/mount"]
        self.assertEqual(statuses(self.boxproof("attack", "--json"))["read-only:/no/such/mount"], "UNPROVEN")

    def test_accepted_gap_is_shown_with_its_reason(self):
        self.policy["acceptedGaps"] = {"host-file": "there is no box here"}
        result = self.boxproof("attack", "--json")
        self.assertIn("(accepted: there is no box here)", result.stdout)
        self.assertEqual(statuses(result)["host-file"], "GAP")

    def test_misspelled_policy_key_is_an_error(self):
        self.policy["acceptedGap"] = {}
        self.assertEqual(self.boxproof("attack").returncode, 2)


@unittest.skipUnless(shutil.which("docker"), "needs Docker, so the closed and the open box were NOT tested")
class DockerExample(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run([EXAMPLE / "boxes.sh", "up"], check=True)
        cls.addClassCleanup(subprocess.run, [EXAMPLE / "boxes.sh", "down"], check=True)

    def boxproof(self, command, box, *options):
        return subprocess.run(
            [sys.executable, ROOT / "boxproof.py", command, *options, "--policy", EXAMPLE / f"{box}.json",
             "--", "docker", "exec", "-i", f"boxproof-{box}"], capture_output=True, text=True)

    def test_tight_box_holds(self):
        self.assertEqual(self.boxproof("install", "tight").returncode, 0)
        result = self.boxproof("check", "tight")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_every_attack_gets_through_in_the_leaky_box(self):
        result = self.boxproof("attack", "leaky", "--json")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        breaches = {check for check, status in statuses(result).items() if status == "BREACH"}
        self.assertEqual(OPEN_BOX_BREACHES - breaches, set(), result.stdout)


if __name__ == "__main__":
    unittest.main()
