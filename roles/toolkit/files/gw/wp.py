"""Run WP-CLI with the rights of a site, inside the same sandbox as its PHP service.

WP-CLI loads the plugins of the site, so it runs whatever a hacked site contains.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Sequence
from pathlib import Path

from . import common
from .common import GwError, Site


def php_version(site: Site) -> str:
    """The version that serves the site now, or the wanted one before the first switch."""
    try:
        return (common.ETC / "php-version" / site.name).read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return site.php


def sandbox(site: Site, text: str) -> list[str]:
    """Turn the sandbox file, also used by the units, into properties for systemd-run."""
    lines = (line.strip() for line in text.replace("@SITE@", site.name).splitlines())
    return [f"--property={line}" for line in lines if line and not line.startswith("#")]


def command(
    site: Site,
    args: Sequence[str],
    *,
    path: str | None = None,
    root: Path | None = None,
    database: str | None = None,
    terminal: bool = False,
) -> list[str]:
    """Build the command. `root` shows another copy of the site in the place of the live one."""
    rules = sandbox(site, (common.ETC / "sandbox.conf").read_text(encoding="utf-8"))
    if root:
        live = f"--property=BindPaths={site.root}"
        if live not in rules:
            raise GwError("the sandbox does not contain the directory of the site")
        # Read-only: code of the snapshot runs now, and must not change what gets restored later.
        rules[rules.index(live)] = f"--property=BindReadOnlyPaths={root}:{site.root}"
        # systemd ends it, also when nobody waits any more.
        rules.append("--property=RuntimeMaxSec=240")
    environment = {
        "HOME": f"{site.root}/home",
        "LANG": "C.UTF-8",
        "WP_CLI_DISABLE_AUTO_CHECK_UPDATE": "1",
        # WP-CLI would load any PHP file named in the home directory, before WordPress starts.
        "WP_CLI_CONFIG_PATH": "/dev/null",
        "WP_CLI_PACKAGES_DIR": "/usr/local/lib/groundwork/wp-cli-packages",
    }
    if database:
        environment["GROUNDWORK_DRILL_DB"] = database
    return [
        "systemd-run", "--quiet", "--collect", "--wait", "--service-type=exec",
        "--pty" if terminal else "--pipe", "--property=MemoryMax=1G", "--property=TasksMax=256",
        *rules,
        *(f"--setenv={key}={value}" for key, value in environment.items()),
        f"/usr/bin/php{php_version(site)}", common.WP_CLI, f"--path={path or site.public}", *args,
    ]  # fmt: skip


def execute(name: str, args: Sequence[str], path: str | None = None) -> None:
    site = common.load_site(name)
    if not args:
        raise GwError("usage: gw wp SITE -- COMMAND [ARGUMENTS]")
    # A terminal of its own, so the site cannot type into the terminal of root.
    terminal = sys.stdin.isatty() and sys.stdout.isatty()
    full = command(site, args, path=path, terminal=terminal)
    os.execvp(full[0], full)


def is_installed(name: str) -> bool:
    """Ask the database, not the code of the site."""
    site = common.load_site(name)
    return bool(common.site_sql(site, "SHOW TABLES LIKE 'wp\\_users';", site.database))
