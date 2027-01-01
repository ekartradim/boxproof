# Design decisions

Extracted from a private agent software factory that ran coding agents in Docker
Sandboxes microVMs. Numbers marked "measured" were taken there in September 2026 on
Docker Sandboxes 0.39. They are recorded observations, not something this repository
repeats.

## 1. The wall is the boundary of the box, not the agent's permission mode

An agent was asked to write `.git/hooks/post-checkout` in a workspace it could write to,
with Claude Code in its `auto` permission mode. It did, without a prompt (measured). The
mode judges whether an action fits the request. It does not decide what the process can
reach. So every attack here runs as a plain program in the box, with no agent and no
permission mode involved. If the box only holds while the agent cooperates, it does not hold.

Deny rules and hooks are still installed, as a second layer against accidents.

## 2. Work on a clone, mount the source read-only

With a read-write mount, a git hook written by the agent is on the host at once and runs at
the next `git checkout`. With a clone, git hooks stay in the box and work comes out only when
the host fetches it.

Two things remain. A read-only mount is still readable, including the files git ignores, which
is where secrets usually are: that is the `source-secrets` check. And a fetched commit can
change `.claude/`, CI workflows or package scripts, which run later on the host: that is what
the review hook lists.

## 3. Fire the hooks, do not count them

The first version of the verification counted hook registrations in `settings.json` and passed.
A hook meant to guard file access was registered for `Bash` only, so that part of it had never
run. The same hook let a call through when it failed to parse its input. Firing payloads found
both.

For this reason the expected tools are written in the `.expect.json` file and not derived from
the registration. A test derived from the registration always agrees with it.

## 4. Every attack has to be able to fail, and every refusal needs a control

A probe with a typo in its URL reports that nothing got out. Two rules follow:

- The runner repeats each egress attempt on the host. If it fails there too, the result is
  `UNPROVEN` and the run does not pass.
- The tests run the attacks against a box with the usual mistakes, and each attack must report
  a breach there.

The same goes the other way: a box with no network passes every egress check, so a policy has to
name a URL that stays reachable.

## 5. Test what the network does, do not ask the policy

`sbx policy check network --sandbox` answered "allowed" for a host because of a global rule,
while the rule for that sandbox was missing (measured). The default baseline also allowed
wildcards such as `**.amazonaws.com`, where anyone can rent a server (measured). A policy listing
says what somebody wrote down. A request from inside says what happens.

## 6. Clean means everything was read

The first version of the review hook compared the files with the baseline commit and said "nothing
risky" when that diff was quiet. A file that was committed and removed again, parked on another branch,
staged only, or named in `.git/info/exclude` did not appear in it. The report now has one clean
sentence, and it is printed only when every source was read and git hides nothing. In a project with
ignored files it is never printed. That costs a reassuring line and avoids a wrong one.

The secret hook follows the same rule from the other side. It first had a small shell parser to find out
which repository a commit goes to. Each review found another place where the parser and the shell
disagreed, and each of them was a way past the hook. It is now an allowlist of plain forms, and any
other command that could commit is refused. Agents have to rewrite some harmless commands.

The agent controls what the review hook reads, so the hook may not stop on any of it. A link that leads
to a directory outside the repository is recorded and not followed, because a link to `/` would keep the
hook busy until it is killed. What was skipped is named in the report, and the report is then not clean.
If the hook fails as a whole, it says that nothing was checked.

## 7. Installing only adds

Lists of rules and hooks are joined with what the box has. Nothing is removed or replaced, except
single values that boxproof sets itself. An installer for guardrails that can drop a guardrail is
worse than none. For the same reason a second install keeps the first baseline: taking a new one
after the agent has worked would accept whatever it changed.
