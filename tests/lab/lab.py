#!/usr/bin/env python3
"""A disposable data centre: one clean server, one backup server, one certificate authority.

    lab.py up ubuntu-26.04     start clean machines and write an inventory for them
    lab.py play [ARGS]         run ansible-playbook against the server
    lab.py pause               shut the machines down, for example to free memory
    lab.py resume              start them again
    lab.py down                delete everything

The target is an ordinary system with systemd and sshd, reached over real SSH. The certificates
come from Pebble, the test server of Let's Encrypt.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
RUN = Path(os.environ.get("GROUNDWORK_LAB_DIR", "/var/tmp/groundwork-lab"))
IMAGES = {
    "ubuntu-26.04": "images:ubuntu/26.04",
    "ubuntu-24.04": "images:ubuntu/24.04",
    "debian-13": "images:debian/13",
}
TARGET = "gw-target"
STORAGE = "gw-storage"
DOMAINS = ("blog.groundwork.test", "www.blog.groundwork.test", "shop.groundwork.test")
VENV = Path(os.environ.get("GROUNDWORK_VENV", "/opt/groundwork-venv"))


def run(*args: str, check: bool = True, **kwargs) -> subprocess.CompletedProcess[str]:
    kwargs.setdefault("stdout", subprocess.PIPE)
    kwargs.setdefault("stderr", subprocess.STDOUT)
    # `incus launch` reads a configuration from its input if there is one.
    kwargs.setdefault("stdin", subprocess.DEVNULL)
    result = subprocess.run(args, text=True, check=False, **kwargs)
    if check and result.returncode != 0:
        sys.exit(f"{' '.join(args)} failed with {result.returncode}:\n{result.stdout}")
    return result


def inside(machine: str, script: str, *, check: bool = True, timeout: float = 600) -> str:
    """Run a script as root, bypassing SSH and the firewall of the machine."""
    return run(
        "incus", "exec", machine, "--", "sh", "-euc", script, check=check, timeout=timeout,
    ).stdout  # fmt: skip


def address(machine: str) -> str:
    for _ in range(120):
        data = json.loads(run("incus", "list", f"^{machine}$", "--format=json").stdout)
        for name, interface in (
            ((data[0]["state"] or {}).get("network") or {}).items() if data else ()
        ):
            if name == "lo":
                continue
            for entry in interface["addresses"]:
                if entry["family"] == "inet" and entry["scope"] == "global":
                    return entry["address"]
        time.sleep(0.5)
    sys.exit(f"{machine} did not get an address")


def keep_address(machine: str) -> None:
    """A lease ends after an hour. A resumed lab would get other addresses than its inventory has."""
    run(
        "incus", "config", "device", "override", machine, "eth0", f"ipv4.address={address(machine)}"
    )


def bridge_address() -> str:
    return run("incus", "network", "get", "incusbr0", "ipv4.address").stdout.split("/")[0].strip()


def wait_for_boot(machine: str) -> None:
    for _ in range(120):
        state = run(
            "incus", "exec", machine, "--", "systemctl", "is-system-running", check=False
        ).stdout.strip()
        if state in ("running", "degraded"):
            return
        time.sleep(0.5)
    sys.exit(f"{machine} did not finish booting")


def start_target(system: str, *, vm: bool) -> None:
    memory = os.environ.get("GROUNDWORK_LAB_MEMORY", "2GiB")
    options = ["--vm", "-c", "security.secureboot=false"] if vm else ["-c", "security.nesting=true"]
    run("incus", "launch", IMAGES[system], TARGET, "-c", f"limits.memory={memory}", *options)
    keep_address(TARGET)
    wait_for_boot(TARGET)
    key = (RUN / "id_ed25519.pub").read_text().strip()
    # What a hosting provider does before handing a server over: sshd, a user, a key.
    # Password login starts enabled, so the tests can see that it gets switched off.
    inside(
        TARGET,
        f"""
        export DEBIAN_FRONTEND=noninteractive
        apt-get update -qq
        apt-get install -y -qq openssh-server sudo python3 >/dev/null
        useradd --create-home --shell /bin/bash ops
        echo 'ops:{secrets.token_urlsafe(18)}' | chpasswd
        echo 'ops ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/ops
        install -d -m 0700 -o ops -g ops /home/ops/.ssh
        echo '{key}' > /home/ops/.ssh/authorized_keys
        chown ops:ops /home/ops/.ssh/authorized_keys
        echo 'PasswordAuthentication yes' > /etc/ssh/sshd_config.d/50-cloud-init.conf
        systemctl enable --now ssh.service
        systemctl restart ssh.service
        """,
    )


def start_storage() -> None:
    run("incus", "launch", "images:alpine/3.24", STORAGE, "-c", "limits.memory=256MiB")
    keep_address(STORAGE)
    key = (RUN / "backup_ed25519.pub").read_text().strip()
    inside(
        STORAGE,
        f"""
        for try in 1 2 3 4 5; do apk add --quiet openssh && break; sleep 2; done
        adduser -D -s /sbin/nologin vault
        echo 'vault:{secrets.token_hex(16)}' | chpasswd 2>/dev/null
        mkdir -p /home/vault/.ssh /srv/vault/repository
        echo '{key}' > /home/vault/.ssh/authorized_keys
        chown -R vault:vault /home/vault/.ssh /srv/vault/repository
        chmod 700 /home/vault/.ssh
        chmod 755 /srv/vault
        sed -i 's/^Subsystem.*/Subsystem sftp internal-sftp/' /etc/ssh/sshd_config
        printf 'Match User vault\\n  ChrootDirectory /srv/vault\\n  ForceCommand internal-sftp\\n  AllowTcpForwarding no\\n' >> /etc/ssh/sshd_config
        rc-update add sshd default
        rc-service sshd start
        """,
    )


def keypair(name: str) -> None:
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(RUN / name))


def background(name: str, args: list[str], **environment: str) -> None:
    log = open(RUN / f"{name}.log", "w", encoding="utf-8")  # noqa: SIM115
    process = subprocess.Popen(
        args, stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True,
        env={**os.environ, **environment},
    )  # fmt: skip
    (RUN / f"{name}.pid").write_text(str(process.pid))


def create_acme_server_certificate(bridge: str) -> None:
    run(
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-days", "365", "-subj", "/CN=lab ACME server",
        "-addext", f"subjectAltName=IP:{bridge}",
        "-keyout", str(RUN / "acme.key"), "-out", str(RUN / "acme.crt"),
    )  # fmt: skip


def start_certificate_authority() -> None:
    bridge = bridge_address()
    if not (RUN / "acme.crt").exists():
        create_acme_server_certificate(bridge)
    config = {
        "pebble": {
            "listenAddress": f"{bridge}:14000",
            "managementListenAddress": f"{bridge}:15000",
            "certificate": str(RUN / "acme.crt"),
            "privateKey": str(RUN / "acme.key"),
            "httpPort": 80,
            "tlsPort": 443,
            "externalAccountBindingRequired": False,
        }
    }
    (RUN / "pebble.json").write_text(json.dumps(config))
    background(
        "challtestsrv",
        [
            "/usr/local/bin/pebble-challtestsrv", "-dnsserver", "127.0.0.1:8053",
            "-defaultIPv4", address(TARGET), "-defaultIPv6", "", "-http01", "", "-https01", "",
            "-tlsalpn01", "", "-doh", "", "-management", "127.0.0.1:8055",
        ],
    )  # fmt: skip
    background(
        "pebble",
        [
            "/usr/local/bin/pebble",
            "-config",
            str(RUN / "pebble.json"),
            "-dnsserver",
            "127.0.0.1:8053",
        ],
        PEBBLE_VA_NOSLEEP="1",
        PEBBLE_WFE_NONCEREJECT="0",
    )
    context = ssl.create_default_context(cafile=str(RUN / "acme.crt"))
    for _ in range(60):
        try:
            with urllib.request.urlopen(
                f"https://{bridge}:15000/roots/0", context=context
            ) as answer:
                (RUN / "root.pem").write_bytes(answer.read())
                return
        except OSError:
            time.sleep(0.5)
    sys.exit("Pebble did not start:\n" + (RUN / "pebble.log").read_text())


def write_hosts() -> None:
    hosts = Path("/etc/hosts")
    kept = [line for line in hosts.read_text().splitlines() if "groundwork.test" not in line]
    if (RUN / "state.json").exists():
        kept.append(f"{address(TARGET)} {' '.join(DOMAINS)}")
    hosts.write_text("\n".join(kept) + "\n")


def write_inventory() -> None:
    target, storage, bridge = address(TARGET), address(STORAGE), bridge_address()
    scan = ""
    for host in (target, storage):
        for _ in range(30):
            lines = run("ssh-keyscan", "-t", "ed25519", host, stderr=subprocess.DEVNULL).stdout
            if "ssh-ed25519" in lines:
                scan += lines
                break
            time.sleep(1)
    (RUN / "known_hosts").write_text(scan)
    run("incus", "file", "push", str(RUN / "acme.crt"), f"{TARGET}/etc/ssl/lab-acme.crt")

    variables = RUN / "inventory" / "group_vars" / "all"
    variables.mkdir(parents=True)
    # JSON is valid YAML, so no YAML library is needed here.
    (RUN / "inventory" / "hosts.yml").write_text(
        json.dumps(
            {
                "wordpress": {
                    "hosts": {
                        TARGET: {
                            "ansible_host": target,
                            "ansible_user": "ops",
                            "ansible_ssh_private_key_file": str(RUN / "id_ed25519"),
                            "ansible_ssh_common_args": f"-o UserKnownHostsFile={RUN}/known_hosts",
                        }
                    }
                }
            }
        )
    )
    (variables / "main.yml").write_text(
        json.dumps(
            {
                "groundwork_sites": [
                    {
                        "name": "blog",
                        "domain": DOMAINS[0],
                        "aliases": [DOMAINS[1]],
                        "php": "8.4",
                        "admin_email": "editor@example.com",
                        "title": "Blog",
                    },
                    {
                        "name": "shop",
                        "domain": DOMAINS[2],
                        "php": "8.4",
                        "admin_email": "owner@example.com",
                        "title": "Shop",
                    },
                ],
                "groundwork_acme_email": "ops@example.com",
                "groundwork_acme_agree_tos": True,
                "groundwork_acme_directory": f"https://{bridge}:14000/dir",
                "groundwork_acme_ca_bundle": "/etc/ssl/lab-acme.crt",
                "groundwork_verify_ca_path": str(RUN / "root.pem"),
                "groundwork_backup_repository": f"sftp:vault@{storage}:/repository",
                "groundwork_mariadb_buffer_pool": "128M",
                # The tests log in and guess passwords from the same address.
                "groundwork_trusted_networks": [f"{bridge}/32"],
            }
        )
    )
    vault = variables / "vault.yml"
    vault.write_text(
        json.dumps(
            {
                "groundwork_site_secrets": {
                    name: {
                        "admin_password": secrets.token_urlsafe(24),
                        "salt_seed": secrets.token_urlsafe(48),
                    }
                    for name in ("blog", "shop")
                },
                "groundwork_backup_password": secrets.token_urlsafe(32),
                "groundwork_backup_ssh_key": (RUN / "backup_ed25519").read_text(),
                "groundwork_backup_known_hosts": "\n".join(
                    line for line in scan.splitlines() if line.startswith(storage)
                ),
            }
        )
    )
    # The tests need these values too. The lab directory is readable by root only.
    shutil.copy(vault, RUN / "secrets.json")
    (RUN / "vault-password").write_text(secrets.token_urlsafe(32))
    run(
        str(VENV / "bin" / "ansible-vault"), "encrypt", str(vault),
        "--vault-password-file", str(RUN / "vault-password"),
    )  # fmt: skip


def play_command(*args: str) -> list[str]:
    return [
        str(VENV / "bin" / "ansible-playbook"),
        "--inventory", str(RUN / "inventory" / "hosts.yml"),
        "--vault-password-file", str(RUN / "vault-password"),
        *args,
    ]  # fmt: skip


def play_environment() -> dict[str, str]:
    return {
        **os.environ,
        "ANSIBLE_CONFIG": str(PROJECT / "ansible.cfg"),
        "ANSIBLE_ROLES_PATH": str(PROJECT / "roles"),
        "ANSIBLE_FORCE_COLOR": "0",
        "LC_ALL": "C.UTF-8",
    }


def up(system: str, *, vm: bool) -> None:
    down()
    RUN.mkdir(parents=True, mode=0o700)
    keypair("id_ed25519")
    keypair("backup_ed25519")
    start_storage()
    start_target(system, vm=vm)
    start_certificate_authority()
    write_inventory()
    (RUN / "state.json").write_text(json.dumps({"system": system, "vm": vm}))
    write_hosts()
    print(f"{system} is ready at {address(TARGET)}")


def pause() -> None:
    stop_certificate_authority()
    for machine in (TARGET, STORAGE):
        run("incus", "stop", machine, check=False)


def resume() -> None:
    for machine in (STORAGE, TARGET):
        run("incus", "start", machine, check=False)
    address(STORAGE)
    wait_for_boot(TARGET)
    # Pebble invents a new root at every start. Certificates issued before need the old one.
    known = (RUN / "root.pem").read_text()
    start_certificate_authority()
    (RUN / "root.pem").write_text((RUN / "root.pem").read_text().rstrip() + "\n" + known)
    renew_account()
    write_hosts()


def renew_account() -> None:
    """Pebble forgets its accounts when it stops. Let's Encrypt does not, so only the lab needs this."""
    inside(
        TARGET,
        f"""
        cd /etc/letsencrypt 2>/dev/null && ls renewal/*.conf >/dev/null 2>&1 || exit 0
        rm -rf accounts
        REQUESTS_CA_BUNDLE=/etc/ssl/lab-acme.crt certbot register --non-interactive --agree-tos \
            --email ops@example.com --server https://{bridge_address()}:14000/dir
        account=$(basename "$(dirname "$(find accounts -name regr.json)")")
        sed -i "s/^account = .*/account = $account/" renewal/*.conf
        """,
    )


def stop_certificate_authority() -> None:
    for name in ("pebble", "challtestsrv"):
        pid_file = RUN / f"{name}.pid"
        if pid_file.exists():
            pid = int(pid_file.read_text())
            command = Path(f"/proc/{pid}/cmdline")
            # The number may belong to another program by now.
            if command.exists() and b"pebble" in command.read_bytes():
                os.kill(pid, signal.SIGTERM)


def down() -> None:
    stop_certificate_authority()
    for machine in (TARGET, STORAGE):
        run("incus", "delete", "--force", machine, check=False)
    shutil.rmtree(RUN, ignore_errors=True)
    write_hosts()


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    commands = parser.add_subparsers(dest="command", required=True)
    start = commands.add_parser("up")
    start.add_argument("system", choices=sorted(IMAGES))
    start.add_argument("--vm", action="store_true", help="a virtual machine instead of a container")
    play = commands.add_parser("play")
    play.add_argument("arguments", nargs=argparse.REMAINDER)
    for name in ("pause", "resume", "down"):
        commands.add_parser(name)
    options = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("The lab manages machines and /etc/hosts, so it needs root.")
    match options.command:
        case "up":
            up(options.system, vm=options.vm)
        case "play":
            os.chdir(PROJECT)
            command = play_command(*(options.arguments or ["site.yml"]))
            os.execve(command[0], command, play_environment())
        case "pause":
            pause()
        case "resume":
            resume()
        case "down":
            down()


if __name__ == "__main__":
    main()
