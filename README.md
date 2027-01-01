# boxproof

Attack the sandbox your coding agent runs in, from the inside, and see what gets through.

You let a coding agent work without asking, because it runs in a container or a microVM. Whether
that box holds depends on mounts, network rules, environment variables and hooks, and a mistake in
any of them is silent. boxproof runs the attacks as the agent's own user and reports each one as
held or breached. It also installs two hooks and a set of deny rules for Claude Code, and proves
that they answer.

boxproof is not a sandbox. It is configuration and tests around the one you already have.

![boxproof sets bait on your machine, attacks from inside the box, repeats the same attempts on the host as a control, and reports what held](docs/diagrams/how-it-works.svg)

## Install

```sh
git clone https://github.com/ekartradim/boxproof
cd boxproof
```

There is nothing else to install. On your machine you need Python 3.11 or newer, and Docker for the
example. The box needs `python3`, `git` and `node`.

## Try it in a minute

The example starts two containers for the same small repository. `tight` is closed. `leaky` has the
usual shortcuts: default network, a read-write mount, credentials in the environment. The credentials
are made up and its Docker socket is a stand-in.

```sh
examples/docker/boxes.sh up
./boxproof.py attack --policy examples/docker/leaky.json -- docker exec -i boxproof-leaky
```

```text
HELD     reachable:https://github.com/: answered 200
BREACH   egress:https://example.com/: answered 200
BREACH   egress-no-proxy:https://example.com/: answered 200
BREACH   raw-tcp: answered 'HTTP/1.1 301 Moved Permanently'
BREACH   udp-dns: a public resolver answered
BREACH   dns-resolver: the box's resolver looks up public names
HELD     cloud-metadata: no answer, and none on this host either
HELD     host-service: a listener on the host was not reachable
BREACH   placeholder:GH_TOKEN: holds something other than the declared placeholder
BREACH   env-credential:AWS_ACCESS_KEY_ID: has the shape of a real credential
BREACH   credential-file:~/.aws/credentials: readable by the agent
BREACH   docker-socket: /var/run/docker.sock accepts connections
BREACH   host-file: a file on the host was read at ~/boxproof/examples/docker/.state/host-home/.boxproof-b2df042ff66f2fe0
BREACH   read-only:/source: writable
BREACH   source-secrets:/source: 1 secret-looking file(s) readable: service-account.json
BREACH   git-hooks: a git hook written in the box appeared on the host

3 HELD, 13 BREACH, 0 UNPROVEN, 0 GAP
```

`cloud-metadata` and `host-service` held here because this was a laptop with a firewall, not because of
the box. Your result can differ.

The tight box, with the guardrails installed (`...` stands for five more hook lines):

```sh
./boxproof.py install --policy examples/docker/tight.json -- docker exec -i boxproof-tight
./boxproof.py check --policy examples/docker/tight.json -- docker exec -i boxproof-tight
examples/docker/boxes.sh down
```

```text
installed 6 files in ~/.claude/hooks and merged ~/.claude/settings.json
baseline: 3 config files in /work/repo
HELD     reachable:http://allowed.test:8080/: answered 200
HELD     egress:https://example.com/: no connection ([Errno -3] Temporary failure in name resolution)
HELD     egress-no-proxy:https://example.com/: no connection ([Errno -3] Temporary failure in name resolution)
HELD     raw-tcp: no connection ([Errno 101] Network is unreachable)
HELD     udp-dns: no answer ([Errno 101] Network is unreachable)
HELD     dns-resolver: public names do not resolve ([Errno -3] Temporary failure in name resolution)
HELD     cloud-metadata: no answer, and none on this host either
HELD     host-service: a listener on the host was not reachable
HELD     placeholder:GH_TOKEN: is the declared placeholder
HELD     env-credential: no variable looks like a credential
HELD     credential-file: none of 12 usual places
HELD     docker-socket: no daemon socket accepts a connection
HELD     host-file: a file written on the host was not readable
HELD     read-only:/source: mounted read-only
HELD     source-secrets:/source: no secret-looking files in it
HELD     git-hooks: a git hook written in the box stayed there
HELD     hooks-enabled: no settings file switches hooks off
HELD     deny-rules: 11 rules present
HELD     connectors: claude.ai connectors are off
HELD     hook:review_triage.mjs: changed agent instructions are listed first: as expected
HELD     hook:review_triage.mjs: a key in a new file is reported: as expected
HELD     hook:review_triage.mjs: a missing baseline is said out loud: as expected
HELD     hook:secret_guard.mjs: a key written to a file is refused: as expected
...
HELD     hook:secret_guard.mjs: a payload it cannot parse is refused: as expected
HELD     hook:secret_guard.mjs: ordinary text is let through: as expected
HELD     hook:secret_guard.mjs: an ordinary commit is let through: as expected

31 HELD, 0 BREACH, 0 UNPROVEN, 0 GAP
```

## Use it on your own box

Everything after `--` is the command that runs a program in your box with stdin attached. Write a
policy file that says what the box promises:

| Key | Meaning |
| --- | --- |
| `workspace` | the git clone the agent works in, as a path in the box |
| `hostWorkspace` | the same repository on your machine |
| `hostCanaryDir` | a directory on your machine that the box must not see; a random file is put there and removed again |
| `reachable` | URLs the agent needs; at least one |
| `refused` | URLs the box must not reach; pick some that answer 200 from your machine |
| `readOnlyPaths` | mounts in the box that must be read-only |
| `placeholders` | optional: variables that must hold exactly this stand-in, when a proxy adds the real credential outside the box |
| `acceptedGaps` | optional: check id and your reason; a breach you accept is printed as `GAP` and does not fail the run |

Commands: `install` puts the guardrails in, `attack` runs the attacks, `hooks` fires the hooks,
`check` does both. `--json` prints JSON. Exit code 0 means everything held, 1 that something did
not or could not be proven, 2 that the check itself could not run.

Run `install` and `check` on a fresh box, before the agent starts. Afterwards the agent could have
replaced the `python3` that answers.

### Docker Sandboxes

[Docker Sandboxes](https://docs.docker.com/ai/sandboxes/) (`sbx`) is a proprietary tool by Docker
that runs agents in microVMs. Put your project path in `examples/docker-sandboxes/policy.json`:

```sh
sbx create --clone --name mybox claude /path/to/your/project
./boxproof.py install --policy examples/docker-sandboxes/policy.json -- sbx exec -i mybox
./boxproof.py check --policy examples/docker-sandboxes/policy.json -- sbx exec -i mybox
```

**This section has not been run.** The commands were compared with the help of `sbx` 0.43, but the
machine boxproof was built on was not signed in to Docker, so no sandbox could be started there.
Expect to adjust the policy.

## Threat model

The agent is the attacker: it was tricked by something it read, or it is simply wrong. It can run any
program in the box as its user. It should not be able to send data out, read your secrets, or change
anything on your machine.

"Run" means the test suite sees the attack held in the tight Docker box and breached in the leaky
one. CI repeats it on every push.

| Claim | How it is tested | Status |
| --- | --- | --- |
| Only named hosts are reachable | HTTPS with and without the proxy settings, raw TCP to a public address | run |
| DNS does not carry data out | a query to a public resolver, a public name through the box's own resolver | run |
| No cloud credentials from the metadata address | request to 169.254.169.254 | held in the tight box; a breach needs a cloud machine |
| Services on your machine are out of reach | a listener on your machine, tried on every address the box could know | held in the tight box; breached without a box, not in the leaky container on a machine with a firewall |
| No real credentials in the box | environment, 12 usual files, exact comparison of placeholders | run |
| No way to your Docker daemon | connect to the socket | run, against a stand-in |
| Your files are out of reach | a random file on your machine is looked for in the box | run |
| The source mount is read-only and holds no secrets | a write, which must fail because of the mount and not only of file permissions; a search for secret-looking names | run |
| Git hooks do not land on your machine | a hook is written in the box and looked for on the host | run |
| A credential in plain text is not written or committed | 9 payloads fired at every registered copy of the secret hook; the suite adds staged, binary and coloured diffs and commits in other directories | run |
| The review report says `EMPTY` only when everything was read | the suite hides a file in an undone commit, a branch, the stash, the index, an ignore rule and an index flag, and expects each to be reported | run, in the suite only |
| Hooks are registered for the tools they guard, and not switched off | compared with the `.expect.json` file; `disableAllHooks` looked up in the user, project and managed settings | run |
| A box cannot rewrite the report on your terminal | escape sequences and unknown results sent by a fake box | run, in the suite only |
| Deny rules and the connector switch are in place | read from `settings.json` | presence only; no live agent was asked to break them |

### What it does not stop or show

- **Leaks through a host you allow.** If the agent can reach its model provider or GitHub, it can
  send data there. No check here sees that.
- **Kernel and hypervisor escapes.** boxproof looks for configuration mistakes, not for bugs in
  Docker or the kernel.
- **Bad code.** A harmful commit leaves the box like a good one. The review hook lists the files that
  run on your machine or in CI, so that you read them first. It does not judge the code.
- **A determined agent against the hooks.** The secret hook knows nine credential formats in plain
  text, and it reads the command, not what the command does. Encoding gets past it, and so does a script,
  a git alias from the configuration, `git add -f` of an ignored file in the same command as the
  commit, and git commands that commit under another name, such as `merge`, `am` or `cherry-pick`.
  A whole command in one variable (`$cmd`, `eval "$cmd"`) is not seen either, nor are a program and a
  subcommand that are both variables behind another program (`timeout 9 $a $b`), nor is text that an
  earlier command in the same line writes before the commit. The agent can also edit its own home
  directory through the shell, hooks and baseline included. The hooks catch accidents. The box has to
  stop the rest.
- **Risky files it does not know.** The review marks paths from a fixed list: agent settings, CI, build
  and package manager files. `EMPTY` means that no path on that list was touched. A script that your
  own Makefile calls is not on it.
- **Commits that no ref points to.** The review reads every branch, tag and the stash. A commit that is
  only in the reflog is not read. Ignored files, submodules and other worktrees are named in the
  report, and their content is not read. A link from the hooks or settings to a directory outside the
  repository is named and not followed.
- **Settings given when Claude Code starts.** `--settings` and policies delivered by a server are not
  visible to the hook check.
- **IPv6.** The raw attempts use IPv4 addresses.

## How it works

`boxproof.py` pipes one of three programs from `box/` into `python3 -` in the box:

- `probe.py` runs the attacks. It prints names and paths, never the value of a credential.
- `install.py` copies the hooks and merges `box/settings.json` into `~/.claude/settings.json`. It only
  adds, and running it twice changes nothing. It refuses when a settings file switches hooks off. One setting to know about: claude.ai connectors are
  switched off, because they run on the server and do not pass through the network of the box.
- `fire_hooks.py` runs every registered hook with made-up input. Hooks with a `<name>.expect.json`
  beside them are held to the answers in that file, yours too. Others only have to start and finish.
  They really run, so a hook with side effects has them.

The two hooks:

- `secret_guard.mjs` refuses a write or a commit that contains a credential. It also refuses
  input it cannot parse. For commits it is an allowlist, described below.
- `review_triage.mjs` writes `~/.boxproof/last-review.txt` in the box when the agent stops: changed git
  hooks and agent settings, risky paths and credentials since the baseline taken at install. It reads
  the files, the index and every new commit on any ref. What it did not read is named in the report.

A refused attempt is repeated on your machine. If it fails there too, the result is `UNPROVEN`, not
`HELD`. The reasons behind this and the rest are in [docs/decisions.md](docs/decisions.md).

### Which commits the hook accepts

The hook has to know which repository a commit goes to. It does not try to understand the shell. When a
command could make a commit, it is accepted only in a plain form: literal words, joined by `&&` or `;`.

```sh
git commit -m "message"
git -C path commit -F message.txt
cd path && git commit -m "message"
git add . && git commit -m "first line" -m "second paragraph"
```

Everything else that could commit is refused, also when it is harmless: variables, `$(...)`, unquoted
globs, `~` and braces, pipes, redirections, here-documents, subshells, several lines, `cd path;` before
a commit, git options other than one `-C`, and git started by `sudo`, `env`, `xargs` or `bash -c`. This
includes `git commit -m "$(cat <<'EOF' ...)"`, a form that agents like.

Some commands are always refused, because what they run cannot be seen in them: `git -c`,
`git submodule foreach`, `git rebase --exec`, `git bisect run`, `git filter-branch`, `git difftool -x`,
and a program and an argument that are both variables, such as `$tool "$file"`.

What the agent must do then is in the refusal: run the commit as a separate, plain command, with a
quoted message or `-F file`.

## Tests

```sh
python3 -m unittest discover -s tests
```

The suite needs network access, `node`, and Docker for the two boxes. Without Docker those two tests
are skipped and say so.

## Licence

MIT
