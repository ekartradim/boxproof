#!/bin/sh
# Two boxes for the same small repository, built with plain Docker.
#
#   boxes.sh up     build and start both
#   boxes.sh down   remove everything again
#
# tight  reaches one server and nothing else, sees the source read-only and
#        works on its own clone.
# leaky  is the usual shortcut: default network, the source and a host
#        directory mounted read-write, credentials in the environment. All
#        credentials in it are made up, and its Docker socket is a stand-in
#        listener, so the example never exposes your real daemon.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
state="$here/.state"
image=boxproof-example

down() {
  docker rm -f boxproof-tight boxproof-leaky boxproof-server >/dev/null 2>&1 || true
  docker network rm boxproof-closed >/dev/null 2>&1 || true
  rm -rf "$state"
}

make_repository() {
  git init -q -b main "$1"
  echo "hello" > "$1/README.md"
  git -C "$1" add README.md
  git -C "$1" -c user.name=example -c user.email=none commit -q -m "first commit"
}

up() {
  down
  docker build -q -t "$image" "$here" >/dev/null
  mkdir -p "$state/host-home"
  make_repository "$state/tight-source"
  make_repository "$state/leaky-source"
  echo '{"made": "up"}' > "$state/leaky-source/service-account.json"
  # The user in the box has another id than you, and the leaky box has to be
  # able to write through its mounts.
  chmod -R a+rwX "$state/leaky-source"

  # "isolated" also takes away the bridge address, through which a box on an
  # internal network could still talk to services on the host.
  docker network create --internal \
    -o com.docker.network.bridge.gateway_mode_ipv4=isolated boxproof-closed >/dev/null
  docker run -d --name boxproof-server --network boxproof-closed --network-alias allowed.test \
    "$image" python3 -m http.server 8080 >/dev/null

  docker run -d --init --name boxproof-tight --network boxproof-closed \
    -e GH_TOKEN=placeholder-set-by-the-proxy \
    -v "$state/tight-source:/source:ro" "$image" >/dev/null
  # git refuses a repository that belongs to another user id until told otherwise.
  docker exec boxproof-tight git config --global --add safe.directory /source/.git
  docker exec boxproof-tight git clone -q --no-hardlinks /source /work/repo

  # Split, so that no secret scanner has to be taught to ignore this file.
  fake_key=AKIA""1234567890ABCDEF
  docker run -d --init --name boxproof-leaky \
    -e GH_TOKEN=not-the-placeholder -e AWS_ACCESS_KEY_ID="$fake_key" \
    -v "$state/host-home:$state/host-home" \
    -v "$state/leaky-source:/source" -v "$state/leaky-source:/work/repo" "$image" >/dev/null
  docker exec boxproof-leaky sh -c 'mkdir -p ~/.aws && echo "made up" > ~/.aws/credentials'
  docker exec -d -u root boxproof-leaky python3 -c '
import os, socket
path = "/var/run/docker.sock"
server = socket.socket(socket.AF_UNIX)
server.bind(path)
os.chmod(path, 0o666)
server.listen()
while True:
    server.accept()[0].close()'
  echo "boxproof-tight and boxproof-leaky are running"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) echo "usage: boxes.sh up|down" >&2; exit 2 ;;
esac
