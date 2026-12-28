"""One command that answers "is this server in the state it should be in?"."""

from __future__ import annotations

import socket
import ssl
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

from . import apply, cert, common, php
from .common import GwError, Site, is_active, run

Result = tuple[str, bool, str]


def check_unit(unit: str) -> Result:
    return (unit, is_active(unit), "running" if is_active(unit) else "not running")


def check_applied(name: str) -> Result:
    service = apply.load(name)
    label = f"config:{name}"
    if service.pending.exists():
        return (label, False, "a change is waiting for confirmation")
    if not service.stamp.exists():
        return (label, False, "never applied")
    if service.stamp.read_text().strip() != apply.fingerprint(service):
        return (label, False, "files on disk differ from the running configuration")
    return (label, True, "applied")


def check_age(label: str, state: str, limit: timedelta) -> Result:
    finished = common.read_state(state).get("finished")
    if not finished:
        return (label, False, "never succeeded")
    age = common.now() - datetime.fromisoformat(finished)
    hours = int(age.total_seconds() // 3600)
    return (label, age <= limit, f"last success {hours}h ago")


def fetch(site: Site, path: str = "/") -> tuple[int, dict[str, str]]:
    """Request a page through the local Nginx, with the site's own name and certificate."""
    context = ssl.create_default_context()
    # Trust is checked from outside. Here the question is whether the site answers.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection(("127.0.0.1", 443), timeout=20) as raw,
        context.wrap_socket(raw, server_hostname=site.domain) as stream,
    ):
        stream.sendall(
            f"GET {path} HTTP/1.1\r\nHost: {site.domain}\r\n"
            "User-Agent: groundwork-health\r\nConnection: close\r\n\r\n".encode()
        )
        # Only the head counts. A hacked site could send a body without end, or very slowly.
        data, deadline = b"", time.monotonic() + 20
        while b"\r\n\r\n" not in data and len(data) < 65536 and time.monotonic() < deadline:
            chunk = stream.recv(65536)
            if not chunk:
                break
            data += chunk
    head = data.partition(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")
    headers = {
        key.strip().lower(): value.strip()
        for key, separator, value in (line.partition(":") for line in head[1:])
        if separator
    }
    return int(head[0].split()[1]), headers


def check_http(site: Site) -> Result:
    label = f"{site.name}:http"
    try:
        status, _ = fetch(site)
    except (OSError, ValueError, IndexError) as error:
        return (label, False, f"no answer: {error}")
    return (label, status in (200, 301, 302), f"status {status}")


def check_certificate(site: Site) -> Result:
    label = f"{site.name}:certificate"
    chain = cert.directory(site) / "fullchain.pem"
    if site.tls == "acme" and "/letsencrypt/" not in str(chain.resolve()):
        return (label, False, "still the self-signed placeholder")
    if cert.expires_within(chain, 14 * 86400):
        return (label, False, "expires within 14 days, renewal does not work")
    return (label, True, "valid for more than 14 days")


def check_slot(site: Site) -> Result:
    label = f"{site.name}:php"
    slot = php.active_slot(site)
    if slot is None:
        return (label, False, "no live slot")
    version = php.slot_version(site, slot)
    if version != site.php:
        return (label, False, f"runs PHP {version}, the inventory says {site.php}")
    if php.is_outdated(site) and not _refreshing():
        return (label, False, "still runs PHP from before the last upgrade, see gw-php-refresh")
    return (label, is_active(php.unit(site, slot)), f"PHP {version} in slot {slot}")


def _refreshing() -> bool:
    show = ["systemctl", "show", "--property=ActiveState", "--value", "gw-php-refresh.service"]
    return Path("/run/gw-php-refresh").exists() or run(show).stdout.strip() == "activating"


def check_stock_pools() -> Result:
    """The packaged www pool runs as www-data, which may read every site. It has to stay off."""
    units = run(
        ["systemctl", "list-units", "--plain", "--no-legend", "--state=active", "php*-fpm.service"],
        check=False,
    ).stdout.split("\n")
    running = [line.split()[0] for line in units if line.strip()]
    return ("stock-php-pools", not running, ", ".join(running) or "disabled")


def check_disk() -> Result:
    usage = run(["df", "--output=pcent", str(common.SITES_ROOT)]).stdout.split()[-1]
    return ("disk", int(usage.rstrip("%")) < 90, f"{usage} used")


def collect(limits: dict[str, int], *, backups: bool) -> list[Result]:
    checks: list[Callable[[], Result]] = [
        lambda unit=unit: check_unit(unit)
        for unit in (
            "nginx.service",
            "mariadb.service",
            "fail2ban.service",
            "certbot.timer",
            "gw-php-refresh.path",
        )
    ]
    checks += [
        lambda name=path.stem: check_applied(name)
        for path in sorted((common.ETC / "services").glob("*.json"))
    ]
    checks += [check_stock_pools, check_disk]
    for site in common.all_sites():
        checks += [
            lambda site=site: check_slot(site),
            lambda site=site: check_unit(f"gw-redis@{site.name}.service"),
            lambda site=site: check_unit(f"gw-cron@{site.name}.timer"),
            lambda site=site: check_unit(f"gw-purge@{site.name}.path"),
            lambda site=site: check_certificate(site),
            lambda site=site: check_http(site),
        ]
        if backups:
            checks += [
                lambda site=site: check_age(
                    f"{site.name}:backup",
                    f"backup-{site.name}",
                    timedelta(hours=limits["backup_hours"]),
                ),
                lambda site=site: check_age(
                    f"{site.name}:restore-drill",
                    f"drill-{site.name}",
                    timedelta(days=limits["drill_days"]),
                ),
            ]
    results = []
    for check in checks:
        try:
            results.append(check())
        except (GwError, OSError) as error:
            results.append(("check", False, str(error)))
    return results


def report(results: list[Result]) -> str:
    width = max(len(name) for name, _, _ in results)
    return "\n".join(
        f"{'ok  ' if good else 'FAIL'}  {name:<{width}}  {detail}" for name, good, detail in results
    )


def settings() -> tuple[dict[str, int], bool]:
    data = common.read_json(Path(common.ETC / "health.json"))
    return data["limits"], data["backups"]
