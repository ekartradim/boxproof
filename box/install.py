"""Put the guardrails into the box. Runs inside it, piped in by boxproof.py.

The merge only adds. Deny, ask and allow lists and hook groups are joined with
what the box already has, so installing can never drop a rule somebody else put
there, and running it twice changes nothing the second time.
"""

import json
import os
import subprocess
import sys


def merged(current, addition):
    if isinstance(current, dict) and isinstance(addition, dict):
        result = dict(current)
        for key, value in addition.items():
            result[key] = merged(current[key], value) if key in current else value
        return result
    if isinstance(current, list) and isinstance(addition, list):
        return current + [item for item in addition if item not in current]
    return addition


def main(config):
    home = os.path.expanduser("~")
    hooks_dir = os.path.join(home, ".claude", "hooks")
    state_dir = os.path.join(home, ".boxproof")
    settings_path = os.path.join(home, ".claude", "settings.json")

    # Before anything is written. Reading a broken file raises, because starting
    # over would silently throw away every rule in it.
    existing = applying_settings(config["workspace"])
    reasons = why_hooks_are_off(existing)
    if reasons:
        sys.exit("not installed, the hooks would never run: " + "; ".join(reasons))
    current = existing.get(settings_path, {})
    os.makedirs(hooks_dir, exist_ok=True)
    os.makedirs(state_dir, exist_ok=True)

    for name, content in config["hooks"].items():
        with open(os.path.join(hooks_dir, name), "w", encoding="utf-8") as handle:
            handle.write(content)
    with open(os.path.join(state_dir, "placeholders.json"), "w", encoding="utf-8") as handle:
        json.dump(sorted(config["placeholders"].values()), handle)

    # Written beside the target and renamed, so a crash leaves the old settings.
    draft = settings_path + ".boxproof"
    with open(draft, "w", encoding="utf-8") as handle:
        json.dump(merged(current, config["settings"]), handle, indent=2)
        handle.write("\n")
    os.replace(draft, settings_path)
    print("installed %d files in ~/.claude/hooks and merged ~/.claude/settings.json"
          % len(config["hooks"]), flush=True)

    # Now, while nobody has worked in the box yet. A later baseline could
    # already contain the change it is meant to reveal.
    subprocess.run(["node", os.path.join(hooks_dir, "review_triage.mjs"), "--baseline"],
                   cwd=config["workspace"], check=True)
