"""Command line of the server-side tools.

Commands that change something print "changed" or "unchanged" as their last line. Ansible reads
that line, people can read it too.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import signal
import sys

from . import apply, backup, cert, health, php, wp
from .common import GwError


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gw", description="Operate a groundwork server.")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, text: str, *arguments: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text, description=text)
        for argument in arguments:
            command.add_argument(argument)
        return command

    add("baseline", "remember a configuration before the first change", "service")
    command = add("apply", "validate and load a configuration", "service")
    command.add_argument("--confirm", type=int, default=0, metavar="SECONDS")
    add("confirm", "accept a provisional configuration", "service")
    add("revert", "undo a provisional configuration", "service")
    add("revert-pending", "undo everything unconfirmed (runs at boot)")
    command = add("access-check", "check that the operator is inside the allowed networks")
    command.add_argument("--client", required=True)
    command.add_argument("--network", action="append", default=[])

    add("php-deploy", "bring a site to the PHP version of the inventory", "site")
    add("php-rollback", "return a site to its previous PHP version", "site")
    add("php-refresh", "reload pools after a package upgrade")
    add("cert-placeholder", "create the self-signed certificate of a site", "site")
    add("cert", "obtain a certificate and use it", "site")

    add("backup-init", "create the backup repository if it does not exist")
    command = add("backup", "back up one site", "site")
    command.add_argument(
        "--adopt", action="store_true", help="accept a new site next to old backups"
    )
    add("snapshots", "list the backups of a site", "site")
    add("backup-check", "read part of the stored backups back")
    command = add("drill", "restore a backup into a scratch database and check it", "site")
    command.add_argument("--snapshot", default="latest")
    command = add("restore", "replace a live site with a backup", "site")
    command.add_argument("--snapshot", default="latest")
    command.add_argument("--no-safety-backup", action="store_true")

    add("open", "open a site that a failed restore has left closed", "site")

    command = add("health", "check the state of the server")
    command.add_argument("--json", action="store_true")
    add("is-installed", "tell whether WordPress is installed (exit code)", "site")
    command = add("wp", "run WP-CLI as the user of a site", "site")
    command.add_argument("arguments", nargs=argparse.REMAINDER)
    command.add_argument("--path", help="another WordPress directory of the same site")
    return parser


def check_access(client: str, networks: list[str]) -> None:
    address = ipaddress.ip_address(client.split("%")[0])
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if networks and not any(address in ipaddress.ip_network(item) for item in networks):
        raise GwError(
            f"you are connected from {address}, which is not in {', '.join(networks)}. "
            "This firewall would lock you out, so nothing was changed."
        )


def dispatch(options: argparse.Namespace) -> bool | None:
    """Run a command. True or False says whether something changed, None says nothing."""
    match options.command:
        case "baseline":
            return apply.baseline(options.service)
        case "apply":
            return apply.apply(options.service, options.confirm)
        case "confirm":
            return apply.confirm(options.service)
        case "revert":
            return apply.revert(options.service)
        case "revert-pending":
            return apply.revert_all_pending()
        case "access-check":
            check_access(options.client, options.network)
        case "php-deploy":
            return php.deploy(options.site)
        case "php-rollback":
            print(f"{options.site} is back on PHP {php.rollback(options.site)}")
            return True
        case "php-refresh":
            return bool(php.refresh())
        case "cert-placeholder":
            return cert.placeholder(options.site)
        case "cert":
            return cert.issue(options.site)
        case "backup-init":
            return backup.init()
        case "backup":
            print(f"snapshot {backup.backup(options.site, adopt=options.adopt)}")
            return True
        case "snapshots":
            for line in backup.snapshots(options.site):
                print("  ".join(line))
        case "backup-check":
            backup.check_repository()
        case "drill":
            print(json.dumps(backup.drill(options.site, options.snapshot)))
        case "restore":
            result = backup.restore(
                options.site, options.snapshot, safety_backup=not options.no_safety_backup
            )
            print(json.dumps(result))
            return True
        case "open":
            backup.open_site(options.site)
            return True
        case "health":
            limits, backups = health.settings()
            results = health.collect(limits, backups=backups)
            if options.json:
                print(
                    json.dumps(
                        [dict(zip(("name", "ok", "detail"), r, strict=True)) for r in results]
                    )
                )
            else:
                print(health.report(results))
            if not all(good for _, good, _ in results):
                raise SystemExit(1)
        case "is-installed":
            raise SystemExit(0 if wp.is_installed(options.site) else 1)
        case "wp":
            arguments = options.arguments
            arguments = arguments[1:] if arguments[:1] == ["--"] else arguments
            wp.execute(options.site, arguments, options.path)
    return None


def main() -> int:
    options = _parser().parse_args()
    if os.geteuid() != 0:
        print("gw: run this command as root", file=sys.stderr)
        return 2
    # A lost connection or a stopped unit ends the program, but lets it tidy up first.
    for number in (signal.SIGHUP, signal.SIGTERM):
        if signal.getsignal(number) != signal.SIG_IGN:  # nohup
            signal.signal(number, lambda received, _: sys.exit(128 + received))
    try:
        changed = dispatch(options)
    except GwError as error:
        print(f"gw: {error}", file=sys.stderr)
        return 1
    if changed is not None:
        print("changed" if changed else "unchanged")
    return 0
