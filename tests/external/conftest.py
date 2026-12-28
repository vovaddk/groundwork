"""Shared helpers. The tests look at a deployed server from another machine, like a visitor."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab"))

import lab

FIXTURES = Path(__file__).parent / "fixtures"
BLOG, WWW, SHOP = lab.DOMAINS


@pytest.fixture(scope="session", autouse=True)
def deployed() -> None:
    # A missing lab is a failure, never a skip: a green run must mean the tests really ran.
    assert (lab.RUN / "state.json").exists(), "start the lab first: tests/lab/lab.py up SYSTEM"


@pytest.fixture(scope="session")
def server() -> Callable[..., str]:
    """Run a shell script as root on the target, past SSH and the firewall."""

    def execute(script: str, **options) -> str:
        return lab.inside(lab.TARGET, script, **options)

    return execute


@pytest.fixture(scope="session")
def status() -> Callable[[str], int]:
    """Run a script on the target and return only its exit code."""

    def execute(script: str) -> int:
        return lab.run(
            "incus", "exec", lab.TARGET, "--", "sh", "-c", script, check=False,
            stdin=subprocess.DEVNULL,
        ).returncode  # fmt: skip

    return execute


@pytest.fixture
def visitor() -> Callable[[], requests.Session]:
    """Create browsers that trust the test CA and share no cookies with each other."""

    def create() -> requests.Session:
        session = requests.Session()
        session.verify = str(lab.RUN / "root.pem")
        return session

    return create


@pytest.fixture(scope="session")
def secrets() -> dict:
    return json.loads((lab.RUN / "secrets.json").read_text())


@pytest.fixture(scope="session")
def play() -> Callable[..., subprocess.CompletedProcess[str]]:
    def execute(*args: str, **options) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            lab.play_command(*args), cwd=lab.PROJECT, env=lab.play_environment(), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, **options,
        )  # fmt: skip

    return execute


def push(local: Path, remote: str, owner: str) -> None:
    lab.run("incus", "file", "push", str(local), f"{lab.TARGET}{remote}")
    lab.inside(lab.TARGET, f"chown {owner}:{owner} {remote}; chmod 0640 {remote}")


def eventually(check: Callable[[], bool], message: str, seconds: float = 15) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.3)
    pytest.fail(f"not within {seconds:.0f}s: {message}")


def refresh_ended(server) -> None:
    """dpkg starts a job that moves the sites to new PHP packages. Wait until it is done."""
    show = "test -e /run/gw-php-refresh || systemctl show -p ActiveState gw-php-refresh.service"
    ended = ("=inactive", "=failed")
    eventually(lambda: server(show).strip().endswith(ended), "the refresh has ended", 90)


def ssh(*options: str, user: str = "ops", key: bool = True, command: str = "true"):
    """Open a new SSH connection. Nothing is reused from Ansible."""
    args = [
        "ssh", "-F", "none", "-o", f"UserKnownHostsFile={lab.RUN}/known_hosts",
        "-o", "ControlPath=none", "-o", "ConnectTimeout=4", "-o", "IdentitiesOnly=yes",
    ]  # fmt: skip
    if key:
        args += ["-i", str(lab.RUN / "id_ed25519"), "-o", "BatchMode=yes"]
    return subprocess.run(
        [*args, *options, f"{user}@{lab.address(lab.TARGET)}", command],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False, timeout=30,
        stdin=subprocess.DEVNULL,
    )  # fmt: skip
