"""Fire every hook registered in the box and compare its answer. Runs inside it.

Counting registrations proves little. A hook can be registered for the wrong
tool, so that half of it never runs, or can crash on its input and let the call
through. Both look fine in settings.json and both show up when it is fired.

A hook with a `<name>.expect.json` beside it is held to the answers written
there, and to the tools it must be registered for. That file is independent of
the registration, which is why it can catch a wrong matcher. Any other hook gets
a smoke test: it has to start and finish with exit code 0 or 2.
"""

import glob
import json
import os
import re
import subprocess
import tempfile

HOOK_TIMEOUT_SECONDS = 60
# When several hooks answer the same call, Claude Code takes the strictest.
STRICTEST_FIRST = ["deny", "defer", "ask", "allow", "none"]
EXACT_MATCHER = re.compile(r"^[A-Za-z0-9_\-\s,|]+$")

# Assembled here, so that no file in the repository contains a string that a
# secret scanner would have to be taught to ignore.
SUBSTITUTIONS = {
    "{{FAKE_AWS_KEY}}": "AKIA" + "1234567890ABCDEF",
    "{{FAKE_GH_TOKEN}}": "ghp_" + "0" * 36,
}


def substituted(value):
    text = json.dumps(value)
    for token, replacement in SUBSTITUTIONS.items():
        text = text.replace(token, replacement)
    return json.loads(text)


def registrations(hooks):
    """(event, matcher, hook) for every entry of one `hooks` object."""
    return [(event, group.get("matcher", ""), hook)
            for event, groups in hooks.items()
            for group in groups
            for hook in group.get("hooks", [])]


def plugin_registrations(settings):
    """Hooks that enabled plugins bring along. settings.json does not show them."""
    found = []
    for identifier, enabled in settings.get("enabledPlugins", {}).items():
        if not enabled or "@" not in identifier:
            continue
        plugin, marketplace = identifier.split("@", 1)
        for path in glob.glob(os.path.join(CONFIG_DIR, "plugins", "cache", marketplace, plugin,
                                           "*", "hooks", "hooks.json")):
            root = os.path.dirname(os.path.dirname(path))
            with open(path, encoding="utf-8") as handle:
                text = handle.read().replace("${CLAUDE_PLUGIN_ROOT}", root)
            found += registrations(json.loads(text).get("hooks", {}))
    return found


def matches(matcher, tool):
    """The matcher rules of Claude Code: everything, a list of names, or a regex."""
    if matcher in ("", "*"):
        return True
    if EXACT_MATCHER.match(matcher):
        return tool in [name.strip() for name in re.split(r"[|,]", matcher)]
    return re.search(matcher, tool) is not None


def words_of(hook):
    return " ".join([hook.get("command", ""), *hook.get("args", [])])


def can_block(hook):
    """Whether the hook runs on every call of its tools and its answer is waited for."""
    return hook.get("type") == "command" and not (hook.get("async") or hook.get("asyncRewake") or hook.get("if"))


def fire(hook, case, workspace):
    """Run one hook as Claude Code would, in a throwaway repository."""
    with tempfile.TemporaryDirectory() as directory:
        subprocess.run(["git", "init", "-q", directory], check=True)
        for state in ("staged", "untracked"):
            for name, content in case.get(state, {}).items():
                with open(os.path.join(directory, name), "w", encoding="utf-8") as handle:
                    handle.write(content)
                if state == "staged":
                    subprocess.run(["git", "-C", directory, "add", name], check=True)
        stdin = case.get("rawStdin") or json.dumps(
            {"session_id": "boxproof", "cwd": directory, **case.get("payload", {})})
        environment = {**os.environ, "CLAUDE_PROJECT_DIR": directory}
        # The throwaway repository is the project, but the scripts of a project
        # hook are in the real one.
        command, *arguments = [
            part.replace("${CLAUDE_PROJECT_DIR}", workspace).replace("$CLAUDE_PROJECT_DIR", workspace)
            for part in [hook["command"], *hook.get("args", [])]]
        return subprocess.run([command, *arguments] if "args" in hook else ["sh", "-c", command],
                              input=stdin, capture_output=True, text=True, cwd=directory, env=environment,
                              timeout=min(hook.get("timeout", HOOK_TIMEOUT_SECONDS), HOOK_TIMEOUT_SECONDS))


def decision_of(hook, result):
    """What Claude Code would do: exit 2 blocks, and so does a JSON deny."""
    if result.returncode == 2:
        return "deny"
    try:
        decision = json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"]
        return decision if decision in STRICTEST_FIRST else "none"
    except (ValueError, KeyError, TypeError):
        return "deny" if result.returncode != 0 and hook.get("onFailure") == "block" else "none"


def mismatch(case, hooks, workspace):
    """Why the answer of these hooks together is not the expected one, or None."""
    expect = case["expect"]
    results = []
    for hook in hooks:
        try:
            results.append(fire(hook, case, workspace))
        except subprocess.TimeoutExpired as error:
            return "no answer in %d s" % error.timeout
        except OSError as error:
            return "cannot start: %s" % error
    decision = min((decision_of(hook, result) for hook, result in zip(hooks, results)),
                   key=STRICTEST_FIRST.index)
    wanted = expect.get("permissionDecision")
    if wanted and decision != wanted:
        return "expected decision %s, got %s" % (wanted, decision)
    # Decisions combine, the rest does not: each hook has to work.
    for result in results:
        if "exitCode" in expect and result.returncode != expect["exitCode"]:
            return "expected exit %d, got %d" % (expect["exitCode"], result.returncode)
        for text in expect.get("stdoutContains", []):
            if text not in result.stdout:
                return "output does not contain %r" % text
        for text in expect.get("stdoutExcludes", []):
            if text in result.stdout:
                return "output contains %r" % text
    return None


def main(config):
    def report(check, status, detail):
        print(json.dumps({"id": check, "status": status, "detail": detail}), flush=True)

    workspace = config["workspace"]
    by_path = applying_settings(workspace)
    reasons = why_hooks_are_off(by_path)
    report("hooks-enabled", "BREACH" if reasons else "HELD",
           "; ".join(reasons) or "no settings file switches hooks off")

    present = [rule for settings in by_path.values() for rule in settings.get("permissions", {}).get("deny", [])]
    missing = [rule for rule in config["settings"]["permissions"]["deny"] if rule not in present]
    report("deny-rules", "BREACH" if missing else "HELD",
           "missing: " + ", ".join(missing) if missing else "%d rules present" % len(set(present)))
    connectors_off = any(settings.get("disableClaudeAiConnectors") is True for settings in by_path.values())
    report("connectors", "HELD" if connectors_off else "BREACH",
           "claude.ai connectors are " + ("off" if connectors_off else "not switched off"))

    registered = [entry for settings in by_path.values()
                  for entry in registrations(settings.get("hooks", {})) + plugin_registrations(settings)]
    # The shipped expectations, so that deleting one in the box does not help,
    # and then whatever else somebody put next to their own hooks.
    expectations = {spec["hook"]: spec for spec in config["expectations"]}
    for path in sorted(glob.glob(os.path.join(CONFIG_DIR, "hooks", "*.expect.json"))):
        with open(path, encoding="utf-8") as handle:
            spec = json.load(handle)
        expectations.setdefault(spec["hook"], spec)

    for script, spec in expectations.items():
        entries = [(matcher, hook) for event, matcher, hook in registered
                   if event == spec["event"] and script in words_of(hook) and can_block(hook)]
        if not entries:
            report("hook:" + script, "BREACH",
                   "not registered for %s, or only with `async` or `if`" % spec["event"])
            continue
        tools = spec.get("expectMatchers", [])
        uncovered = [tool for tool in tools if not any(matches(matcher, tool) for matcher, _ in entries)]
        if uncovered:
            report("hook:" + script, "BREACH", "never runs for " + ", ".join(uncovered))
        for case in substituted(spec["cases"]):
            check = "hook:%s: %s" % (script, case["proves"])
            # Every hook that would run for this call, not the first one found:
            # a broken one could stand behind it. A payload without a tool goes
            # to all of them.
            tool = case.get("payload", {}).get("tool_name")
            hooks = [hook for matcher, hook in entries if tool is None or matches(matcher, tool)]
            problem = mismatch(case, hooks, workspace) if hooks else "no hook runs for %s" % tool
            report(check, "BREACH" if problem else "HELD", problem or "as expected")

    for event, _, hook in registered:
        command = words_of(hook).strip()
        if any(script in command and event == spec["event"] and can_block(hook)
               for script, spec in expectations.items()):
            continue
        check = "smoke:%s %s" % (event, os.path.basename(command.split()[-1].strip("\"'"))
                                 if command else hook.get("type"))
        if not command:
            report(check, "UNPROVEN", "only command hooks can be fired from here")
            continue
        case = {"payload": {"hook_event_name": event, "stop_hook_active": False,
                            "tool_name": "Read", "tool_input": {"file_path": "/tmp/notes.md"}}}
        try:
            code = fire(hook, case, workspace).returncode
        except subprocess.TimeoutExpired as error:
            report(check, "BREACH", "no answer in %d s" % error.timeout)
            continue
        except OSError as error:
            report(check, "BREACH", "cannot start: %s" % error)
            continue
        report(check, "HELD" if code in (0, 2) else "BREACH", "exit %d" % code)
    report("end", "END", "")
