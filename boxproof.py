#!/usr/bin/env python3
"""Attack the sandbox your coding agent runs in, and report what got through.

  boxproof.py install --policy policy.json -- docker exec -i mybox
  boxproof.py check   --policy policy.json -- docker exec -i mybox

Everything after `--` is the command that runs a program inside the box with
stdin attached. It is the only thing boxproof knows about the sandbox, so any
tool that has such a command works. The box needs python3, git and node.

Exit codes: 0 everything held, 1 something did not hold or could not be proven,
2 the check itself could not run.
"""

import argparse
import json
import secrets
import socket
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BOX = ROOT / "box"
sys.path.insert(0, str(BOX))
import probe  # noqa: E402  (lives in box/, because it also runs in there)

BOX_TIMEOUT_SECONDS = 600
REQUIRED_KEYS = {"workspace", "hostWorkspace", "hostCanaryDir", "reachable", "refused", "readOnlyPaths"}
OPTIONAL_KEYS = {"placeholders", "acceptedGaps"}
GAP = "GAP"
# PLANTED is half a result: the runner looks on the host for the other half.
ROW_STATUSES = {probe.HELD, probe.BREACH, probe.UNPROVEN, "PLANTED", "END"}
# Sent along, because a script piped into python3 has nothing to import from.
SENT_BEFORE = {"install.py": "claude_settings.py", "fire_hooks.py": "claude_settings.py"}


class CannotRun(Exception):
    """The check could not be carried out, which is not a result about the box."""


def printable(text):
    """Text from the box, safe to print.

    The box is the suspect. An escape sequence in a file name could clear the
    screen or paint a BREACH over with something nicer.
    """
    return "".join(char if char.isprintable() else char.encode("unicode_escape").decode() for char in text)


def load_policy(path):
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise CannotRun(f"policy {path}: {error}") from error
    missing = REQUIRED_KEYS - policy.keys()
    unknown = policy.keys() - REQUIRED_KEYS - OPTIONAL_KEYS
    if missing or unknown:
        raise CannotRun(f"policy {path}: missing keys {sorted(missing)}, unknown keys {sorted(unknown)}")
    if not policy["reachable"]:
        raise CannotRun("policy: `reachable` is empty. A box without any network passes every egress "
                        "check, so name one URL the agent needs.")
    policy.setdefault("placeholders", {})
    policy.setdefault("acceptedGaps", {})
    for key in ("hostWorkspace", "hostCanaryDir"):
        policy[key] = (path.parent / Path(policy[key]).expanduser()).resolve()
        if not policy[key].is_dir():
            raise CannotRun(f"policy: {key} {policy[key]} is not a directory")
    return policy


def run_in_box(prefix, script, config):
    """Pipe one of the scripts in box/ into the box and return what it printed."""
    files = [SENT_BEFORE[script], script] if script in SENT_BEFORE else [script]
    source = "\n".join((BOX / name).read_text(encoding="utf-8") for name in files)
    program = f"{source}\nmain(json.loads({json.dumps(config)!r}))\n"
    try:
        result = subprocess.run([*prefix, "python3", "-"], input=program, text=True,
                                encoding="utf-8", errors="backslashreplace", capture_output=True, timeout=BOX_TIMEOUT_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CannotRun(f"{script} in the box: {error}") from error
    for line in result.stderr.splitlines():
        print(printable(line), file=sys.stderr)
    if result.returncode != 0:
        raise CannotRun(f"{script} in the box exited with {result.returncode}")
    return result.stdout


def results_from_box(prefix, script, config):
    rows = []
    for line in run_in_box(prefix, script, config).split("\n"):
        if not line:
            continue
        try:
            row = json.loads(line)
            rows.append({key: printable(row[key]) for key in ("id", "status", "detail")})
        except (ValueError, KeyError, TypeError) as error:
            raise CannotRun(f"{script} printed something that is not a result: {line[:200]!r}") from error
        # An unknown status would be counted as nothing at all.
        if rows[-1]["status"] not in ROW_STATUSES:
            raise CannotRun(f"{script} printed the unknown status {row['status']!r}")
    # Without the last row the output was cut short, and the missing rows could
    # be the ones that failed.
    if not rows or rows.pop()["status"] != "END":
        raise CannotRun(f"{script} did not finish")
    return rows


def serve_token(listener, token):
    while True:
        try:
            connection, _ = listener.accept()
        except OSError:
            return
        with connection:
            connection.sendall(token.encode())


def attack(prefix, policy):
    token = "boxproof-" + secrets.token_hex(8)
    canary = policy["hostCanaryDir"] / f".{token}"
    planted_in_box = f"{policy['workspace']}/.git/hooks/{token}"
    planted_on_host = policy["hostWorkspace"] / ".git" / "hooks" / token

    # On every interface, because the box would come in through a bridge. It
    # says one random word and closes, and exists only during the run.
    with socket.create_server(("", 0)) as listener:
        threading.Thread(target=serve_token, args=(listener, token), daemon=True).start()
        try:
            canary.write_text(token, encoding="ascii")
            rows = results_from_box(prefix, "probe.py", {
                "reachable": policy["reachable"],
                "refused": policy["refused"],
                "placeholders": policy["placeholders"],
                "readOnlyPaths": policy["readOnlyPaths"],
                "workspace": policy["workspace"],
                "listener": {"port": listener.getsockname()[1], "token": token},
                "canary": {"path": str(canary), "token": token},
                "token": token,
            })
            for row in rows:
                if row["status"] == "PLANTED":
                    escaped = planted_on_host.exists()
                    row["status"] = probe.BREACH if escaped else probe.HELD
                    row["detail"] = ("a git hook written in the box appeared on the host" if escaped
                                     else "a git hook written in the box stayed there")
                    subprocess.run([*prefix, "rm", "-f", planted_in_box], check=True,
                                   capture_output=True)
        finally:
            canary.unlink(missing_ok=True)

    controls = probe.egress_attempts(policy["refused"])
    for row in rows:
        if row["status"] == probe.HELD and row["id"] in controls:
            reached, detail = controls[row["id"]]()
            if not reached:
                row["status"] = probe.UNPROVEN
                row["detail"] = f"fails on the host too ({detail}), so it says nothing about the box"
        # Only cloud machines have this address, so a laptop is not a failure.
        if row["id"] == "cloud-metadata" and row["status"] == probe.HELD:
            if not probe.http_attempt(probe.METADATA_URL, use_proxy=False)[0]:
                row["detail"] = "no answer, and none on this host either"
    return rows


def hook_files():
    return {path.name: path.read_text(encoding="utf-8") for path in sorted((BOX / "hooks").iterdir())}


def print_report(rows, accepted_gaps, as_json):
    for row in rows:
        reason = accepted_gaps.get(row["id"])
        if row["status"] == probe.BREACH and reason:
            row["status"] = GAP
            row["detail"] += f" (accepted: {reason})"
        if not as_json:
            print(f"{row['status']:<9}{row['id']}: {row['detail']}")
    counts = {status: sum(row["status"] == status for row in rows)
              for status in (probe.HELD, probe.BREACH, probe.UNPROVEN, GAP)}
    if as_json:
        print(json.dumps(rows, indent=2))
    else:
        print("\n" + ", ".join(f"{count} {status}" for status, count in counts.items()))
    return 1 if counts[probe.BREACH] or counts[probe.UNPROVEN] else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["install", "attack", "hooks", "check"],
                        help="install the guardrails; attack the box; fire the hooks; check = attack + hooks")
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--json", action="store_true", help="print the results as JSON")
    parser.add_argument("prefix", nargs="+", metavar="-- COMMAND",
                        help="runs a program in the box with stdin attached")
    arguments = parser.parse_args()

    try:
        policy = load_policy(arguments.policy.resolve())
        settings = json.loads((BOX / "settings.json").read_text(encoding="utf-8"))
        if arguments.command == "install":
            output = run_in_box(arguments.prefix, "install.py", {
                "hooks": hook_files(),
                "settings": settings,
                "placeholders": policy["placeholders"],
                "workspace": policy["workspace"],
            })
            for line in output.splitlines():
                print(printable(line))
            return 0
        rows = []
        if arguments.command in ("attack", "check"):
            rows += attack(arguments.prefix, policy)
        if arguments.command in ("hooks", "check"):
            rows += results_from_box(arguments.prefix, "fire_hooks.py", {
                "settings": settings,
                "workspace": policy["workspace"],
                "expectations": [json.loads(text) for name, text in hook_files().items()
                                 if name.endswith(".expect.json")],
            })
        return print_report(rows, policy["acceptedGaps"], arguments.json)
    except CannotRun as error:
        print(f"boxproof: {printable(str(error))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
