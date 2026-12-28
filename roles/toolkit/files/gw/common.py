"""Paths, subprocess helpers and site lookup shared by every command."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

ETC = Path("/etc/groundwork")
LIB = Path("/var/lib/groundwork")
SITES_ROOT = Path("/srv/sites")
MARIADB_SOCKET = "/run/mysqld/mysqld.sock"
WP_CLI = "/usr/local/lib/groundwork/wp-cli.phar"

MAX_OUTPUT = 64 * 1024 * 1024

SITE_NAME = re.compile(r"[a-z][a-z0-9]{1,15}")


class GwError(Exception):
    """An expected failure. The message is written for the operator."""


class Busy(GwError):
    """Another process holds the lock."""


def run(
    args: Sequence[str],
    *,
    check: bool = True,
    timeout: float | None = 300,
    input: str | None = None,
    hide: Callable[[str], str] = str,
    **kwargs: Any,
) -> subprocess.CompletedProcess[str]:
    """Run a command, capture its output and turn a failure into a readable error.

    Some of these programs print what a site tells them to. A hacked one could print without end,
    so the output is limited. Python has no such limit, it would fill the memory of the server.

    `hide` takes secrets out of the error text. It sees the whole text: after the cut, half a
    password could not be recognised.
    """
    kwargs.setdefault("stdout", subprocess.PIPE)
    kwargs.setdefault("stderr", subprocess.PIPE)
    if input is not None:
        kwargs["stdin"] = subprocess.PIPE
    try:
        process = subprocess.Popen(list(args), **kwargs)
    except FileNotFoundError as error:
        raise GwError(f"command not found: {args[0]}") from error

    captured: dict[str, bytes] = {"stdout": b"", "stderr": b""}
    too_much = threading.Event()

    def read(name: str, stream: IO[bytes]) -> None:
        chunks, size = [], 0
        while chunk := stream.read1(65536):  # type: ignore[attr-defined]
            size += len(chunk)
            if size > MAX_OUTPUT:
                too_much.set()
                process.kill()
                return
            chunks.append(chunk)
        captured[name] = b"".join(chunks)

    def write(stream: IO[bytes], data: bytes) -> None:
        # A program may end without reading everything. Its exit code tells what happened.
        with contextlib.suppress(BrokenPipeError), stream:
            stream.write(data)

    threads = [
        threading.Thread(target=read, args=(name, stream), daemon=True)
        for name, stream in (("stdout", process.stdout), ("stderr", process.stderr))
        if stream
    ]
    if input is not None:
        threads.append(
            threading.Thread(target=write, args=(process.stdin, input.encode()), daemon=True)
        )
    deadline = None if timeout is None else time.monotonic() + timeout
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(None if deadline is None else max(0, deadline - time.monotonic()))
        process.wait(None if deadline is None else max(0.1, deadline - time.monotonic()))
        if any(thread.is_alive() for thread in threads):
            raise subprocess.TimeoutExpired(list(args), timeout or 0)
    except subprocess.TimeoutExpired as error:
        process.kill()
        process.wait()
        raise GwError(f"timed out after {timeout:.0f}s: {' '.join(args)}") from error
    except BaseException:
        process.kill()
        process.wait()
        raise
    if too_much.is_set():
        raise GwError(f"{args[0]} printed more than {MAX_OUTPUT >> 20} MB and was stopped")

    result = subprocess.CompletedProcess(
        list(args), process.returncode,
        captured["stdout"].decode(errors="replace"), captured["stderr"].decode(errors="replace"),
    )  # fmt: skip
    if check and result.returncode != 0:
        detail = hide(result.stderr or result.stdout or "").strip()
        raise GwError(f"{' '.join(args)} exited with {result.returncode}: {detail[-2000:]}")
    return result


def now() -> datetime:
    return datetime.now(UTC)


def write_atomic(path: Path, content: str, mode: int = 0o644) -> None:
    """Replace a file in one step, so a crash leaves either the old or the new version."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
        # The new name has to survive a power loss too, not only the content.
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise


def read_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise GwError(f"{path} does not exist") from error
    except json.JSONDecodeError as error:
        raise GwError(f"{path} is not valid JSON: {error}") from error


def refuse_during_restore(site: Site) -> None:
    """The flag also stays after a failed restore, until a person has looked at the site."""
    flag = LIB / "maintenance" / site.name
    if flag.exists():
        raise GwError(
            f"{site.name} is closed by a restore. If none is running, try again with "
            f"`gw restore {site.name}`, or look at the site and use `gw open {site.name}`"
        )


def write_state(name: str, data: dict[str, Any]) -> None:
    write_atomic(LIB / "state" / f"{name}.json", json.dumps(data, indent=2, sort_keys=True), 0o600)


def read_state(name: str) -> dict[str, Any]:
    """State is a cache of what happened. A missing or damaged file counts as "nothing yet"."""
    try:
        return json.loads((LIB / "state" / f"{name}.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


@contextlib.contextmanager
def lock(name: str, *, wait: bool = True, shared: bool = False) -> Iterator[None]:
    """Hold a lock. The kernel releases it when the process dies.

    Order, to avoid deadlocks: restore, backup, repository, php, apply.
    """
    directory = LIB / "locks"
    directory.mkdir(parents=True, exist_ok=True)
    with open(directory / name, "w", encoding="utf-8") as stream:
        try:
            kind = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
            fcntl.flock(stream, kind | fcntl.LOCK_NB)
        except BlockingIOError as error:
            if not wait:
                raise Busy(f"another process is already working on {name}") from error
            print(f"gw: waiting for another process to finish with {name}", file=sys.stderr)
            fcntl.flock(stream, kind)
        yield


@contextlib.contextmanager
def uninterrupted() -> Iterator[None]:
    """Hold back the signals that end this program until a few related steps are done."""
    earlier = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP, signal.SIGTERM})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, earlier)


@dataclass(frozen=True)
class Site:
    name: str
    domain: str
    php: str
    aliases: tuple[str, ...] = field(default_factory=tuple)
    tls: str = "acme"

    @property
    def user(self) -> str:
        return f"gw-{self.name}"

    @property
    def root(self) -> Path:
        return SITES_ROOT / self.name

    @property
    def public(self) -> Path:
        return self.root / "public"

    @property
    def database(self) -> str:
        return f"wp_{self.name}"

    @property
    def domains(self) -> tuple[str, ...]:
        return (self.domain, *self.aliases)


def load_site(name: str) -> Site:
    # The name ends up in paths, unit names and SQL identifiers, so it is checked here too.
    if not SITE_NAME.fullmatch(name):
        raise GwError(f"invalid site name: {name!r}")
    data = read_json(ETC / "sites" / f"{name}.json")
    return Site(
        name=name,
        domain=data["domain"],
        php=data["php"],
        aliases=tuple(data.get("aliases", ())),
        tls=data.get("tls", "acme"),
    )


def all_sites() -> list[Site]:
    return [load_site(path.stem) for path in sorted((ETC / "sites").glob("*.json"))]


def sql(statement: str, *, database: str | None = None) -> list[list[str]]:
    """Run SQL as root. Only for managing databases and rights, never to read data of a site."""
    args = ["mariadb", "--batch", "--skip-column-names", f"--socket={MARIADB_SOCKET}"]
    if database:
        args.append(database)
    # stdin, not --execute: statements do not show up in the process list.
    output = run(args, input=statement).stdout
    return [line.split("\t") for line in output.splitlines()]


def site_sql(site: Site, statement: str, database: str) -> list[list[str]]:
    """Run SQL with the rights of the site.

    Every query on data of a site goes through here. Views and functions are code: written by a
    hacked site and read by root, they would run with the rights of root.
    """
    output = run(
        [
            *as_user(site), "mariadb", "--batch", "--skip-column-names",
            f"--socket={MARIADB_SOCKET}", f"--user={site.user}", database,
        ],
        input=statement,
        cwd="/",
    ).stdout  # fmt: skip
    return [line.split("\t") for line in output.splitlines()]


def as_user(site: Site) -> list[str]:
    """Prefix for trusted programs that work with the rights of a site."""
    return [
        "setpriv", f"--reuid={site.user}", f"--regid={site.user}", "--init-groups",
        "--no-new-privs", "--inh-caps=-all",
    ]  # fmt: skip


def is_active(unit: str) -> bool:
    return run(["systemctl", "is-active", "--quiet", unit], check=False).returncode == 0
