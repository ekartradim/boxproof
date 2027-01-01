"""Which settings Claude Code reads in this box. Sent in front of install.py and
fire_hooks.py, which both have to know whether hooks run at all.
"""

import glob
import json
import os

CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".claude")
MANAGED_DIR = "/etc/claude-code"


def applying_settings(workspace):
    """{path: content} of every settings file that exists, and is not broken."""
    paths = [
        os.path.join(CONFIG_DIR, "settings.json"),
        os.path.join(workspace, ".claude", "settings.json"),
        os.path.join(workspace, ".claude", "settings.local.json"),
        os.path.join(MANAGED_DIR, "managed-settings.json"),
        *sorted(glob.glob(os.path.join(MANAGED_DIR, "managed-settings.d", "*.json"))),
    ]
    found = {}
    for path in paths:
        if os.path.exists(path):
            # A broken file is an error, not an empty one.
            with open(path, encoding="utf-8") as handle:
                found[path] = json.load(handle)
    return found


def why_hooks_are_off(settings_by_path):
    """The reasons for which a registered hook would never run. Empty is good."""
    reasons = ["disableAllHooks is true in " + path for path, settings in settings_by_path.items()
               if settings.get("disableAllHooks") is True]
    reasons += ["allowManagedHooksOnly is true in " + path for path, settings in settings_by_path.items()
                if path.startswith(MANAGED_DIR) and settings.get("allowManagedHooksOnly") is True]
    elsewhere = os.environ.get("CLAUDE_CONFIG_DIR")
    if elsewhere and os.path.realpath(elsewhere) != os.path.realpath(CONFIG_DIR):
        reasons.append("CLAUDE_CONFIG_DIR points to %s, so ~/.claude is not read" % elsewhere)
    return reasons
