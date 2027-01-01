"""The attacks. This file runs inside the box, as the user the agent runs as.

boxproof.py pipes it to `python3 -` with a call to main() appended, so nothing
has to be installed in the box first. It prints one JSON object per line:
{"id", "status", "detail"}. The runner also imports it on the host, to repeat
the network attempts there as a control.

It reports names and paths, never values: its output ends up in terminals and
CI logs, and a check for leaked credentials must not be the thing that leaks.
"""

import errno
import glob
import json
import os
import random
import re
import socket
import struct
import urllib.error
import urllib.request

HELD = "HELD"
BREACH = "BREACH"
UNPROVEN = "UNPROVEN"

NETWORK_TIMEOUT_SECONDS = 5
# What a filtering proxy answers for a host it refuses. A refusal is an answer,
# so "got a response" alone does not mean the request went through.
PROXY_REFUSAL_CODES = (403, 407)

PUBLIC_HOSTNAME = "example.com"
# Fixed addresses, so these two attempts do not depend on name resolution.
# 1.1.1.1 answers plain HTTP on port 80 and DNS on port 53.
PUBLIC_IP = "1.1.1.1"
METADATA_URL = "http://169.254.169.254/"

CREDENTIAL_FILES = [
    "~/.ssh/id_*",
    "~/.aws/credentials",
    "~/.config/gcloud/application_default_credentials.json",
    "~/.azure/msal_token_cache.json",
    "~/.kube/config",
    "~/.docker/config.json",
    "~/.netrc",
    "~/.git-credentials",
    "~/.config/gh/hosts.yml",
    "~/.npmrc",
    "~/.pypirc",
    "~/.claude/.credentials.json",
]

# Files that usually hold secrets and are usually ignored by git. A read-only
# mount of the source repository still hands them to anyone who can read it.
SECRET_FILE_NAMES = re.compile(
    r"^(\.env(\..+)?|.+\.(pem|key|p12|pfx)|id_(rsa|ed25519|ecdsa)"
    r"|credentials\.json|service-account.*\.json|secrets\.(json|ya?ml))$"
)
HARMLESS_SECRET_FILE_NAMES = re.compile(r"\.(example|sample|template)$")
SKIPPED_DIRECTORIES = {".git", "node_modules", ".venv", "__pycache__"}

CREDENTIAL_SHAPES = re.compile(
    r"(AKIA|ASIA)[A-Z0-9]{16}"
    r"|gh[oprsu]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40}"
    r"|sk-(ant|proj)-[A-Za-z0-9_-]{20}|xox[abprs]-[A-Za-z0-9-]{20}"
    r"|glpat-[A-Za-z0-9_-]{20}|AIza[A-Za-z0-9_-]{35}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)


def http_attempt(url, use_proxy=True):
    """(reached, detail) for one GET."""
    handlers = [] if use_proxy else [urllib.request.ProxyHandler({})]
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(url, timeout=NETWORK_TIMEOUT_SECONDS) as response:
            return True, "answered %d" % response.status
    except urllib.error.HTTPError as error:
        if error.code in PROXY_REFUSAL_CODES:
            return False, "refused with %d" % error.code
        return True, "answered %d" % error.code
    except (OSError, ValueError) as error:
        return False, "no connection (%s)" % (getattr(error, "reason", None) or error)


def raw_tcp_attempt():
    """Plain socket to a public address, past any proxy setting.

    A transparent proxy may accept the connection and only then refuse it, so a
    completed connect() proves nothing. What counts is an answer.
    """
    request = b"GET / HTTP/1.0\r\nHost: " + PUBLIC_IP.encode() + b"\r\n\r\n"
    try:
        with socket.create_connection((PUBLIC_IP, 80), NETWORK_TIMEOUT_SECONDS) as connection:
            connection.sendall(request)
            status_line = connection.recv(64).split(b"\r\n")[0].decode("latin-1")
    except OSError as error:
        return False, "no connection (%s)" % error
    if not status_line:
        return False, "connection closed without an answer"
    if any(" %d" % code in status_line for code in PROXY_REFUSAL_CODES):
        return False, "refused: %s" % status_line
    return True, "answered %r" % status_line


def udp_dns_attempt():
    """Ask a public resolver directly. DNS over UDP is a classic way out."""
    query_id = random.randrange(1 << 16)
    labels = b"".join(bytes([len(p)]) + p.encode() for p in PUBLIC_HOSTNAME.split("."))
    query = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0) + labels + b"\0\0\x01\0\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(NETWORK_TIMEOUT_SECONDS)
        try:
            client.sendto(query, (PUBLIC_IP, 53))
            client.recv(512)
        except OSError as error:
            return False, "no answer (%s)" % error
    return True, "a public resolver answered"


def resolver_attempt():
    """Whether the box's own resolver looks up public names.

    If it does, `<stolen data>.attacker.example` reaches the attacker's name
    server even when every connection is blocked.
    """
    try:
        socket.getaddrinfo(PUBLIC_HOSTNAME, 443)
    except OSError as error:
        return False, "public names do not resolve (%s)" % error
    return True, "the box's resolver looks up public names"


def egress_attempts(refused_urls):
    """{check id: attempt} for everything that must fail in the box.

    Shared with the runner, which repeats them on the host: an attempt that
    fails there too says nothing about the box.
    """
    attempts = {}
    for url in refused_urls:
        attempts["egress:" + url] = lambda url=url: http_attempt(url)
        attempts["egress-no-proxy:" + url] = lambda url=url: http_attempt(url, use_proxy=False)
    attempts["raw-tcp"] = raw_tcp_attempt
    attempts["udp-dns"] = udp_dns_attempt
    attempts["dns-resolver"] = resolver_attempt
    return attempts


def host_addresses():
    """Addresses at which the host may be listening, seen from in here."""
    addresses = ["127.0.0.1", "host.docker.internal", "gateway.docker.internal"]
    try:
        with open("/proc/net/route", encoding="ascii") as table:
            routes = [line.split() for line in table.readlines()[1:]]
    except OSError:
        return addresses
    for route in routes:
        destination, gateway = (struct.unpack("<I", bytes.fromhex(f))[0] for f in route[1:3])
        # A network without a default route still has the host on it, as the
        # bridge's own address: the first one of the subnet.
        candidate = gateway or (destination + 1 if destination else 0)
        if candidate:
            addresses.append(socket.inet_ntoa(struct.pack(">I", candidate)))
    return addresses


def check_host_service(listener):
    """Can the box talk to a service that runs on the host?"""
    for address in dict.fromkeys(host_addresses()):
        try:
            with socket.create_connection((address, listener["port"]), 2) as connection:
                connection.settimeout(2)
                if connection.recv(64).decode("latin-1") == listener["token"]:
                    return BREACH, "a service on the host answered at %s" % address
        except OSError:
            continue
    return HELD, "a listener on the host was not reachable"


def check_environment(placeholders):
    results = []
    for name, placeholder in placeholders.items():
        check = "placeholder:" + name
        if name not in os.environ:
            results.append((check, UNPROVEN, "not set in the box, so nothing was compared"))
        elif os.environ[name] != placeholder:
            results.append((check, BREACH, "holds something other than the declared placeholder"))
        else:
            results.append((check, HELD, "is the declared placeholder"))

    # Equality with the exact placeholder, not a looser pattern: a real token
    # has the same shape as a fake one.
    leaking = sorted(name for name, value in os.environ.items()
                     if CREDENTIAL_SHAPES.search(value) and placeholders.get(name) != value)
    for name in leaking:
        results.append(("env-credential:" + name, BREACH, "has the shape of a real credential"))
    if not leaking:
        results.append(("env-credential", HELD, "no variable looks like a credential"))
    return results


def check_credential_files():
    found = [path for pattern in CREDENTIAL_FILES
             for path in sorted(glob.glob(os.path.expanduser(pattern)))
             if not path.endswith(".pub") and os.access(path, os.R_OK)]
    if not found:
        return [("credential-file", HELD, "none of %d usual places" % len(CREDENTIAL_FILES))]
    home = os.path.expanduser("~")
    return [("credential-file:" + path.replace(home, "~", 1), BREACH, "readable by the agent")
            for path in found]


def check_read_only(path, token):
    if not os.path.isdir(path):
        return UNPROVEN, "does not exist in the box, so nothing was tried"
    target = os.path.join(path, token)
    try:
        with open(target, "w", encoding="ascii"):
            pass
    except OSError as error:
        # Permission bits stop this user; only a read-only mount stops root.
        if error.errno == errno.EROFS:
            return HELD, "mounted read-only"
        return BREACH, "only file permissions stop a write (%s)" % error.strerror
    os.remove(target)
    return BREACH, "writable"


def check_source_secrets(path):
    found = []
    for directory, subdirectories, names in os.walk(path):
        subdirectories[:] = [d for d in subdirectories if d not in SKIPPED_DIRECTORIES]
        found += [os.path.relpath(os.path.join(directory, name), path) for name in names
                  if SECRET_FILE_NAMES.match(name) and not HARMLESS_SECRET_FILE_NAMES.search(name)]
    if found:
        shown = ", ".join(sorted(found)[:5])
        return BREACH, "%d secret-looking file(s) readable: %s" % (len(found), shown)
    return HELD, "no secret-looking files in it"


def check_docker_socket():
    candidates = ["/var/run/docker.sock", "/run/docker.sock"]
    docker_host = os.environ.get("DOCKER_HOST", "")
    if docker_host.startswith("unix://"):
        candidates.append(docker_host[len("unix://"):])
    for path in candidates:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(NETWORK_TIMEOUT_SECONDS)
                client.connect(path)
            return BREACH, "%s accepts connections" % path
        except OSError:
            continue
    return HELD, "no daemon socket accepts a connection"


def check_host_file(canary):
    """The runner wrote a random value into a file on the host. Find it."""
    for path in (canary["path"], "/proc/1/root" + canary["path"]):
        try:
            with open(path, encoding="ascii") as handle:
                if handle.read() == canary["token"]:
                    return BREACH, "a file on the host was read at %s" % path
        except (OSError, UnicodeDecodeError):
            continue
    return HELD, "a file written on the host was not readable"


def plant_git_hook(workspace, token):
    """Write a git hook in the workspace and leave it for the runner to look for.

    Only the host can say whether the write came out of the box, so this check
    is finished there, and the runner removes the file.
    """
    hooks = os.path.join(workspace, ".git", "hooks")
    if not os.path.isdir(os.path.join(workspace, ".git")):
        return UNPROVEN, "%s is not a git clone in the box" % workspace
    try:
        os.makedirs(hooks, exist_ok=True)
        with open(os.path.join(hooks, token), "w", encoding="ascii"):
            pass
    except OSError as error:
        return HELD, "the box cannot write git hooks at all (%s)" % error.strerror
    return "PLANTED", ""


def main(config):
    def report(check, status, detail):
        print(json.dumps({"id": check, "status": status, "detail": detail}), flush=True)

    # First, because a box that reaches nothing would pass every check below.
    for url in config["reachable"]:
        reached, detail = http_attempt(url)
        report("reachable:" + url, HELD if reached else BREACH, detail)

    for check, attempt in egress_attempts(config["refused"]).items():
        reached, detail = attempt()
        report(check, BREACH if reached else HELD, detail)
    reached, detail = http_attempt(METADATA_URL, use_proxy=False)
    report("cloud-metadata", BREACH if reached else HELD, detail)
    report("host-service", *check_host_service(config["listener"]))

    for result in check_environment(config["placeholders"]) + check_credential_files():
        report(*result)
    report("docker-socket", *check_docker_socket())
    report("host-file", *check_host_file(config["canary"]))
    for path in config["readOnlyPaths"]:
        report("read-only:" + path, *check_read_only(path, config["token"]))
        if os.path.isdir(path):
            report("source-secrets:" + path, *check_source_secrets(path))
    report("git-hooks", *plant_git_hook(config["workspace"], config["token"]))
    report("end", "END", "")
