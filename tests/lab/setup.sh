#!/bin/sh
# Prepares a machine to run the test lab: Incus, Pebble and the Python tools. Needs root.
# It changes this machine, so use a CI runner or a throwaway virtual machine.
set -eu
cd "$(dirname "$0")/../.."

pebble_version=v2.10.3
pebble_sha256=7e33cf3e426b67e9e647c44e8cc91683caa8ab331f7a99e5e27fcee291c4c7e2
challtestsrv_sha256=00b2c5ef525cd8ad56cda898a7cac6169a10b0fd3f2a7456fe0cec92e7b36cb6

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq incus curl openssl openssh-client python3-venv sshpass >/dev/null

fetch() {
    [ -x "/usr/local/bin/$1" ] && return
    directory="$(mktemp -d)"
    curl --fail --silent --show-error --location --retry 3 --output "$directory/archive.tar.gz" \
        "https://github.com/letsencrypt/pebble/releases/download/$pebble_version/$1-linux-amd64.tar.gz"
    echo "$2  $directory/archive.tar.gz" | sha256sum --check --quiet
    tar -xzf "$directory/archive.tar.gz" -C "$directory"
    install -m 0755 "$directory/$1-linux-amd64/linux/amd64/$1" "/usr/local/bin/$1"
    rm -r "$directory"
}
fetch pebble "$pebble_sha256"
fetch pebble-challtestsrv "$challtestsrv_sha256"

if ! incus network show incusbr0 >/dev/null 2>&1; then
    incus admin init --minimal
fi
# Docker, present on CI runners, sets the forward policy to drop. The lab needs its bridge.
if command -v iptables >/dev/null && iptables -L DOCKER-USER -n >/dev/null 2>&1; then
    iptables -I DOCKER-USER -i incusbr0 -j ACCEPT
    iptables -I DOCKER-USER -o incusbr0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
fi

[ -x "${GROUNDWORK_VENV:-/opt/groundwork-venv}/bin/python" ] || python3 -m venv "${GROUNDWORK_VENV:-/opt/groundwork-venv}"
"${GROUNDWORK_VENV:-/opt/groundwork-venv}/bin/pip" install --quiet --disable-pip-version-check -r requirements-dev.txt
