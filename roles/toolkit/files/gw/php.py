"""Move a site between PHP-FPM instances without dropping requests.

Every site has two slots, "a" and "b". Only one serves traffic. A new PHP version, or any other
pool change, is started in the idle slot, asked for a real page, and only then gets the traffic.
The Nginx upstream file is the single record of which slot is live.
"""

from __future__ import annotations

import hashlib
import re
import sys
import time
from dataclasses import replace
from pathlib import Path

from . import apply, common
from .common import GwError, Site, run, write_atomic

UPSTREAMS = Path("/etc/nginx/groundwork/upstreams")
SLOTS = ("a", "b")
# Requests may run for 120 seconds (request_terminate_timeout).
DRAIN_SECONDS = 130


def unit(site: Site, slot: str) -> str:
    return f"gw-php-{site.name}@{slot}.service"


def socket_path(site: Site, slot: str) -> str:
    return f"/run/gw-php/{site.name}/{slot}.sock"


def upstream_file(site: Site) -> Path:
    return UPSTREAMS / f"{site.name}.conf"


def render_upstream(site: Site, slot: str) -> str:
    return (
        "# Written by `gw php`. This file decides which PHP slot serves the site.\n"
        f"upstream gw_{site.name} {{\n"
        f"    server unix:{socket_path(site, slot)};\n"
        "}\n"
    )


def active_slot(site: Site) -> str | None:
    try:
        text = upstream_file(site).read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    match = re.search(rf"unix:/run/gw-php/{site.name}/([ab])\.sock;", text)
    return match.group(1) if match else None


def slot_directory(site: Site, slot: str) -> Path:
    return common.ETC / "php" / site.name / slot


def desired_hash(site: Site) -> str:
    """Everything that defines a running pool: PHP itself, the pool file and the unit file."""
    digest = hashlib.sha256(site.php.encode())
    for path in (
        common.ETC / "php" / site.name / "pool.conf",
        Path("/etc/systemd/system") / f"gw-php-{site.name}@.service",
    ):
        digest.update(b"\0" + path.read_bytes())
    digest.update(runtime_hash(site.php).encode())
    return digest.hexdigest()


def runtime_hash(version: str) -> str:
    """Identify the installed program, its extensions and their settings.

    A security update or a new extension changes nothing in the inventory, but a running pool
    keeps the old code in memory until it is replaced.
    """
    files = _runtime_files(version)
    digest = hashlib.sha256()
    for path in files:
        if path.suffix == ".ini":
            digest.update(f"{path}\0".encode() + path.read_bytes())
        else:
            info = path.stat()
            digest.update(f"{path}\0{info.st_size}\0{info.st_mtime_ns}\0".encode())
    return digest.hexdigest() if files else ""


def _runtime_files(version: str) -> list[Path]:
    binary = Path(f"/usr/sbin/php-fpm{version}")
    if not binary.exists():
        return []
    extensions = run([f"/usr/bin/php{version}", "-n", "-r", "echo PHP_EXTENSION_DIR;"]).stdout
    settings = Path(f"/etc/php/{version}/fpm").rglob("*.ini")
    return [binary, *sorted(Path(extensions).glob("*.so")), *sorted(settings)]


def slot_version(site: Site, slot: str) -> str | None:
    try:
        text = (slot_directory(site, slot) / "env").read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    match = re.search(r"^PHP_VERSION=([0-9]+\.[0-9]+)$", text, re.MULTILINE)
    return match.group(1) if match else None


def prepare_slot(site: Site, slot: str) -> None:
    template = (common.ETC / "php" / site.name / "pool.conf").read_text(encoding="utf-8")
    if "@SOCKET@" not in template:
        raise GwError(f"the pool file of {site.name} has no @SOCKET@ placeholder")
    directory = slot_directory(site, slot)
    write_atomic(directory / "pool.conf", template.replace("@SOCKET@", socket_path(site, slot)))
    write_atomic(directory / "env", f"PHP_VERSION={site.php}\n")
    run([f"/usr/sbin/php-fpm{site.php}", "--test", "--fpm-config", str(directory / "pool.conf")])


def _slot_files(site: Site, slot: str) -> dict[Path, str]:
    paths = [slot_directory(site, slot) / name for name in ("pool.conf", "env")]
    return {path: path.read_text(encoding="utf-8") for path in paths if path.exists()}


def judge_response(raw: str) -> str | None:
    """Return the reason why a FastCGI response is not acceptable, or None."""
    head, separator, body = raw.replace("\r\n", "\n").partition("\n\n")
    if not separator:
        return "no complete response from PHP"
    match = re.search(r"^Status:\s*(\d{3})", head, re.MULTILINE | re.IGNORECASE)
    status = int(match.group(1)) if match else 200
    if status >= 400:
        return f"PHP answered with status {status}"
    if status < 300 and not body.strip():
        return "PHP answered with an empty page"
    return None


def smoke_test(site: Site, slot: str) -> None:
    """Ask the new instance for the front page directly, before any visitor can reach it."""
    script = site.public / "index.php"
    if not script.exists():
        raise GwError(f"{script} does not exist, there is nothing to test PHP with")
    environment = {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "GATEWAY_INTERFACE": "CGI/1.1",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "SERVER_SOFTWARE": "groundwork",
        "REQUEST_METHOD": "GET",
        "REQUEST_URI": "/",
        "QUERY_STRING": "",
        "SCRIPT_NAME": "/index.php",
        "SCRIPT_FILENAME": str(script),
        "DOCUMENT_ROOT": str(site.public),
        "SERVER_NAME": site.domain,
        "SERVER_PORT": "443",
        "HTTP_HOST": site.domain,
        "HTTPS": "on",
        "REMOTE_ADDR": "127.0.0.1",
    }
    result = run(
        ["cgi-fcgi", "-bind", "-connect", socket_path(site, slot)],
        env=environment,
        check=False,
        timeout=60,
    )
    if result.returncode != 0:
        raise GwError(f"PHP {site.php} did not answer: {result.stderr.strip()}")
    problem = judge_response(result.stdout)
    if problem:
        raise GwError(f"PHP {site.php} failed the test request for {site.domain}: {problem}")


def _nginx_workers() -> set[str]:
    # Only children of Nginx itself. A process can call itself anything.
    try:
        master = Path("/run/nginx.pid").read_text().strip()
    except FileNotFoundError:
        return set()
    return set(run(["pgrep", "--parent", master], check=False).stdout.split())


def _drain_nginx(workers: set[str]) -> None:
    """The workers from before the reload still use the old socket. Wait until they are gone.

    `nginx -s reload` returns before the old workers have even been told to stop, so looking for
    workers that are shutting down could end the wait too early.
    """
    deadline = time.monotonic() + DRAIN_SECONDS
    while workers & _nginx_workers() and time.monotonic() < deadline:
        time.sleep(0.3)


def _go_live(site: Site, slot: str, previous: str | None) -> None:
    try:
        # The unit file may be newer than what systemd has in memory.
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "start", unit(site, slot)], timeout=60)
        smoke_test(site, slot)
        # Enabled before the switch: after a reboot in between, both slots start.
        run(["systemctl", "enable", unit(site, slot)])
        workers = _nginx_workers()
        write_atomic(upstream_file(site), render_upstream(site, slot))
        apply.apply("nginx")
    except GwError:
        run(["systemctl", "disable", "--now", unit(site, slot)], check=False)
        if previous is None:
            upstream_file(site).unlink(missing_ok=True)
        else:
            write_atomic(upstream_file(site), render_upstream(site, previous))
        raise

    version = slot_version(site, slot) or site.php
    write_atomic(common.ETC / "php-version" / site.name, version + "\n")
    if previous and previous != slot:
        _drain_nginx(workers)
        run(["systemctl", "disable", "--now", unit(site, previous)], timeout=200)


def _switch(site: Site, live: str | None) -> str:
    """Start `site.php` in the idle slot and give it the visitors."""
    target = SLOTS[1] if live == SLOTS[0] else SLOTS[0]
    # The idle slot may still be running if an earlier switch was interrupted.
    run(["systemctl", "stop", unit(site, target)], check=False, timeout=200)
    earlier = _slot_files(site, target)
    try:
        prepare_slot(site, target)
        _go_live(site, target, live)
    except GwError:
        # Leave the slot as it was, it may be the way back.
        for path, content in earlier.items():
            write_atomic(path, content)
        raise
    return target


def _remember(
    site: Site, slot: str, *, runtime: str, previous: str | None, wanted: str | None
) -> None:
    """Both hashes were taken before the pool started. Packages can change during a switch, and
    then the pool runs the older ones.

    `wanted` is empty after a rollback: the next deployment then compares again.
    """
    state = {"slot": slot, "version": site.php, "runtime": runtime}
    if previous:
        state["previous"] = previous
    if wanted:
        state["hash"] = wanted
    common.write_state(f"php-{site.name}", state)


def _settled_slot(site: Site) -> str | None:
    """The slot that has the visitors, also after an interrupted switch.

    If the switch died before Nginx was reloaded, this finishes it. Otherwise the slot in the
    file would not be the one that is in use.
    """
    common.refuse_during_restore(site)
    apply.apply("nginx")
    return active_slot(site)


def start_live_slot(site: Site) -> None:
    """Start the pool of a site that was stopped for a restore."""
    slot = active_slot(site)
    if slot is None or common.is_active(unit(site, slot)):
        return
    version = slot_version(site, slot) or site.php
    runtime = runtime_hash(version)
    run(["systemctl", "start", unit(site, slot)], timeout=60)
    state = common.read_state(f"php-{site.name}")
    if state.get("runtime") != runtime:
        # Packages were upgraded meanwhile. The pool has the new code, the next deployment compares.
        state.pop("hash", None)
        common.write_state(f"php-{site.name}", {**state, "runtime": runtime})


def deploy(name: str) -> bool:
    site = common.load_site(name)
    with common.lock(f"php-{name}"):
        live = _settled_slot(site)
        wanted = desired_hash(site)
        state = common.read_state(f"php-{name}")
        if (
            live
            and state.get("hash") == wanted
            and state.get("slot") == live
            and common.is_active(unit(site, live))
        ):
            return False
        running = slot_version(site, live) if live else None
        runtime = runtime_hash(site.php)
        slot = _switch(site, live)
        # Only another version is worth going back to. The idle slot is no reliable memory: the
        # next security update overwrites it.
        previous = running if running != site.php else state.get("previous")
        _remember(site, slot, runtime=runtime, previous=previous, wanted=wanted)
        return True


def rollback(name: str) -> str:
    """Return to the PHP version that served the site before."""
    site = common.load_site(name)
    with common.lock(f"php-{name}"):
        live = _settled_slot(site)
        version = common.read_state(f"php-{name}").get("previous")
        if live is None or version is None:
            raise GwError(f"{name} has no earlier PHP version to go back to")
        running = slot_version(site, live)
        site = replace(site, php=version)
        runtime = runtime_hash(version)
        slot = _switch(site, live)
        _remember(site, slot, runtime=runtime, previous=running, wanted=None)
        return version


def refresh() -> list[str]:
    """Move pools to the code that a package upgrade has just installed (started by dpkg).

    This is an ordinary switch, with the test request and without waiting visitors. If the new
    packages do not work, the site stays on the old code, which is still in memory.
    """
    refreshed, failed = [], []
    for site in common.all_sites():
        try:
            if _refresh_site(site):
                refreshed.append(site.name)
        except (GwError, OSError) as error:
            print(f"gw: {site.name} keeps running the old PHP: {error}", file=sys.stderr)
            failed.append(site.name)
    if failed:
        raise GwError(f"{', '.join(failed)}: the new PHP packages are not in use")
    return refreshed


def is_outdated(site: Site) -> bool:
    """Tell whether the pool still runs code from before a package upgrade."""
    slot, state = active_slot(site), common.read_state(f"php-{site.name}")
    version = slot_version(site, slot) if slot else None
    if not slot or not version or state.get("runtime", "") in ("", runtime_hash(version)):
        return False
    # After a reboot the pool has the new packages, although nobody noted that down.
    return _started(unit(site, slot)) < _installed(version)


def _started(name: str) -> float:
    show = ["systemctl", "show", "--timestamp=unix", "--property=ActiveEnterTimestamp", "--value"]
    return float(run([*show, name]).stdout.strip().lstrip("@") or 0)


def _installed(version: str) -> float:
    """Time of the last change to the program, its extensions or their settings."""
    return max(path.stat().st_ctime for path in _runtime_files(version))


def _refresh_site(site: Site) -> bool:
    with common.lock(f"php-{site.name}"):
        if (common.LIB / "maintenance" / site.name).exists():
            # Its PHP is stopped, and will start with the new packages.
            return False
        state = common.read_state(f"php-{site.name}")
        live = _settled_slot(site)
        running = slot_version(site, live) if live else None
        if running is None:
            return False
        runtime = runtime_hash(running)
        if runtime == state.get("runtime"):
            return False
        # The version that runs, not the one in the inventory: a rollback must stay.
        site = replace(site, php=running)
        wanted = desired_hash(site) if "hash" in state else None
        slot = _switch(site, live)
        _remember(site, slot, runtime=runtime, previous=state.get("previous"), wanted=wanted)
        return True
