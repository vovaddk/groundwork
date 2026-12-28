"""Encrypted off-server backups, and restores that prove the backups are usable.

A backup counts only after it has been restored. `gw drill` downloads the latest snapshot, loads
it into a scratch database, compares every table with the row counts recorded at backup time and
starts WordPress on the result. `gw restore` runs the same checks before it touches the live site.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus, unquote

from . import common, php, wp
from .common import GwError, Site, as_user, lock, run, site_sql, sql, write_atomic

STAGING = common.LIB / "backup"
RESTORES = common.LIB / "restore"
MAINTENANCE = common.LIB / "maintenance"
CREATE = re.compile(rb"^CREATE TABLE `([^`]+)`")
# What a restore replaces. "home" too: WP-CLI and other programs load configuration from there.
PARTS = ("public", "home")
TABLE_NAME = re.compile(r"[A-Za-z0-9_$-]{1,64}")
INSERT = re.compile(rb"^INSERT INTO `([^`]+)`")


# --- restic -----------------------------------------------------------------------------------


def _settings() -> dict[str, Any]:
    return common.read_json(common.ETC / "backup.json")


def restic(
    settings: dict[str, Any], args: list[str], *, prefix: Sequence[str] = (), **kwargs: Any
) -> str:
    secrets = common.ETC / "secrets"
    command = ["restic", "--retry-lock", "10m"]
    if settings["repository"].startswith("sftp:"):
        # The host key is pinned. Accepting an unknown one would hand the data to whoever answers.
        command += [
            "-o",
            f"sftp.args=-i {secrets}/backup_ed25519 -o IdentitiesOnly=yes -o BatchMode=yes "
            f"-o UserKnownHostsFile={secrets}/backup_known_hosts -o StrictHostKeyChecking=yes "
            "-o ConnectTimeout=20",
        ]
    environment = {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "RESTIC_PASSWORD_FILE": str(secrets / "restic_password"),
        "RESTIC_CACHE_DIR": "/var/cache/groundwork/restic",
        **settings.get("environment", {}),
        # Not an argument: the address can hold a password, and every user can read the arguments
        # of a running program.
        "RESTIC_REPOSITORY": settings["repository"],
    }
    kwargs.setdefault("timeout", 6 * 3600)
    try:
        return run(
            [*prefix, *command, *args],
            env=environment,
            hide=lambda text: _redact(text, settings),
            **kwargs,
        ).stdout
    except GwError as error:
        raise GwError(f"restic {args[0]} failed: {error}") from error


def _redact(text: str, settings: dict[str, Any]) -> str:
    """Hide the login in the address and the keys of the storage, also in their encoded forms."""
    _, _, rest = settings["repository"].partition("://")
    login = rest.rpartition("@")[0]
    known = {login, login.partition(":")[2], *map(str, settings.get("environment", {}).values())}
    # A password with a bare slash splits the address in the wrong place, and the error quotes a
    # part of it: invalid port ":s3cret" after host.
    known |= {part for form in (login, unquote(login)) for part in re.split(r"[/?#@:]", form)}
    known |= {change(secret) for secret in known for change in (unquote, quote, quote_plus)}
    # The longest first: a short one could be a part of it, and its rest would stay.
    for secret in sorted(known, key=len, reverse=True):
        if len(secret) > 3:
            text = text.replace(secret, "***")
    # In case restic writes the login in a way of its own.
    return re.sub(r"://\S+@", "://***@", text)


def _repository(*, exclusive: bool = False) -> contextlib.AbstractContextManager[None]:
    """All sites share one repository. Whoever cleans it up needs it alone, so the others wait.

    restic has locks too, but it gives up after a while, and the backup of that night is missing.
    """
    return lock("repository", shared=not exclusive)


def _unlock(settings: dict[str, Any]) -> None:
    """Remove locks whose owner is dead. After a crash they would block every later run."""
    restic(settings, ["unlock"], check=False, timeout=600)


def init() -> bool:
    settings = _settings()
    _unlock(settings)
    try:
        restic(settings, ["cat", "config", "--no-lock"], timeout=120)
        return False
    except GwError as probe:
        try:
            restic(settings, ["init"], timeout=120)
        except GwError as error:
            raise GwError(f"the backup repository is not usable: {probe}\n{error}") from error
        return True


def _snapshot_filter(settings: dict[str, Any], site: Site) -> list[str]:
    return ["--host", settings["host"], "--tag", _tags(site)]


# --- backup -----------------------------------------------------------------------------------


def count_rows(lines: Iterator[bytes]) -> Iterator[tuple[bytes, dict[str, int]]]:
    """Pass a dump through and count the rows of each table (one INSERT per line)."""
    counts: dict[str, int] = {}
    for line in lines:
        if match := CREATE.match(line):
            counts.setdefault(match.group(1).decode(), 0)
        elif match := INSERT.match(line):
            table = match.group(1).decode()
            counts[table] = counts.get(table, 0) + 1
        yield line, counts


def dump_database(site: Site, target: Path) -> tuple[dict[str, int], str]:
    args = [
        *as_user(site), "mariadb-dump", f"--socket={common.MARIADB_SOCKET}",
        f"--user={site.user}", "--no-tablespaces", "--single-transaction", "--quick",
        "--skip-extended-insert", "--no-autocommit", "--hex-blob", "--routines", "--triggers",
        "--default-character-set=utf8mb4", site.database,
    ]  # fmt: skip
    digest = hashlib.sha256()
    counts: dict[str, int] = {}
    last = b""
    with (
        open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as output,
        open(target.with_suffix(".err"), "w+b") as errors,
        subprocess.Popen(args, stdout=subprocess.PIPE, stderr=errors, cwd="/") as process,
    ):
        assert process.stdout is not None
        watchdog = threading.Timer(6 * 3600, process.kill)
        watchdog.start()
        try:
            for line, counts in count_rows(iter(process.stdout)):  # noqa: B007
                output.write(line)
                digest.update(line)
                last = line
            if process.wait() != 0:
                errors.seek(0)
                detail = errors.read().decode(errors="replace")[-1000:]
                raise GwError(f"mariadb-dump failed: {detail}")
        finally:
            watchdog.cancel()
            process.kill()  # does nothing after a normal end
    target.with_suffix(".err").unlink()
    if b"Dump completed" not in last:
        raise GwError("mariadb-dump ended early, the dump is not complete")
    if not counts:
        raise GwError(f"the database of {site.name} has no tables, refusing to store an empty copy")
    return dict(counts), digest.hexdigest()


def attached_files(site: Site, database: str) -> list[str]:
    rows = site_sql(
        site,
        "SELECT meta_value FROM wp_postmeta WHERE meta_key = '_wp_attached_file';",
        database,
    )
    names = [row[0] for row in rows if row and row[0]]
    return [name for name in names if not name.startswith("/") and ".." not in Path(name).parts]


def count_missing(files: list[str], public: Path) -> int:
    uploads = public / "wp-content" / "uploads"
    return sum(1 for name in files if not os.path.lexists(uploads / name))


def _site_url(site: Site, database: str) -> str:
    rows = site_sql(
        site, "SELECT option_value FROM wp_options WHERE option_name = 'siteurl';", database
    )
    if len(rows) != 1:
        raise GwError(f"{database} has no siteurl option")
    return rows[0][0]


def _tags(site: Site, kind: str = "site") -> str:
    return f"groundwork,{kind}:{site.name}"


def _snapshots(site: Site) -> list[dict[str, Any]]:
    output = restic(
        _settings(),
        ["snapshots", *_snapshot_filter(_settings(), site), "--no-lock", "--json"],
        timeout=600,
    )
    return sorted(json.loads(output or "[]"), key=lambda item: item["time"])


def _refuse_to_bury_old_backups(site: Site) -> None:
    """On a rebuilt server the new, empty site must not become the latest backup."""
    if common.read_state(f"known-{site.name}"):
        return
    if _snapshots(site):
        raise GwError(
            f"the repository already has backups of {site.name}, made by an earlier server. "
            f"Bring them back with `gw restore {site.name} --no-safety-backup`, or keep the new "
            f"site and continue with `gw backup {site.name} --adopt`"
        )


def backup(name: str, *, adopt: bool = False) -> str:
    site = common.load_site(name)
    with lock(f"backup-{name}", wait=False):
        # In the middle of a restore the files and the database do not belong together.
        common.refuse_during_restore(site)
        _unlock(_settings())
        if not adopt:
            _refuse_to_bury_old_backups(site)
        # Written before the upload. If that ends with an error after the snapshot was stored, the
        # next run would take its own snapshot for one of an earlier server.
        common.write_state(f"known-{name}", {"since": common.now().isoformat(timespec="seconds")})
        with _repository():
            snapshot = _store(site, _tags(site))
        finished = common.now().isoformat(timespec="seconds")
        common.write_state(f"backup-{name}", {"snapshot": snapshot, "finished": finished})
    _prune()
    return snapshot


def _prune() -> None:
    """Delete what the retention rules no longer need, for all sites.

    This needs the repository alone. If another site is still uploading, that one cleans up after
    itself, and for this one too. Nobody has to wait, least of all a restore.
    """
    settings = _settings()
    if not settings.get("prune", True):
        return
    keep = settings["keep"]
    rules = [
        ("site", [f"--keep-{period}={keep[period]}" for period in keep]),
        ("safety", ["--keep-last=3"]),
    ]
    try:
        with lock("repository", wait=False):
            for kind, options in rules:
                tags = [f"--tag={_tags(site, kind)}" for site in common.all_sites()]
                host = ["--host", settings["host"], "--group-by", "host,tags"]
                restic(settings, ["forget", *host, *tags, *options])
            restic(settings, ["prune"])
    except common.Busy:
        print("gw: the repository is in use, old backups are deleted next time", file=sys.stderr)


def _without_links(directory: Path) -> list[str]:
    """Run a program that sees a directory read-only and cannot follow any link inside it.

    restic runs as root and opens files by their path. A hacked site could swap a directory for a
    link to the secrets of the server at the right moment, and find them in its next restore.
    """
    script = (
        'mount --bind "$1" "$1" && mount -o remount,bind,ro,nosymfollow "$1" && shift && exec "$@"'
    )
    return ["unshare", "--mount", "--propagation", "private", "sh", "-c", script, "sh",
            str(directory)]  # fmt: skip


def _store(site: Site, tags: str) -> str:
    settings = _settings()
    staging = STAGING / site.name
    staging.mkdir(parents=True, exist_ok=True, mode=0o700)
    dump = staging / "db.sql"
    try:
        tables, checksum = dump_database(site, dump)
        manifest = {
            "site": site.name,
            "domain": site.domain,
            "created": common.now().isoformat(timespec="seconds"),
            "tables": tables,
            "dump_sha256": checksum,
            "siteurl": _site_url(site, site.database),
            "missing_uploads": count_missing(attached_files(site, site.database), site.public),
        }
        write_atomic(staging / "manifest.json", json.dumps(manifest, indent=2), 0o600)
        output = restic(
            settings,
            [
                # Quiet: without it, hours of progress messages come before the summary.
                "backup", "--quiet", "--json", "--host", settings["host"], "--tag", tags,
                "--exclude", f"{site.public}/wp-content/cache",
                "--exclude", f"{site.public}/wp-content/upgrade",
                "--exclude", f"{site.root}/signal",
                "--exclude", f"{site.root}/sessions",
                "--exclude", f"{site.root}/incoming",
                "--exclude", f"{site.root}/previous-*",
                str(staging), str(site.root),
            ],
            prefix=_without_links(site.root),
        )  # fmt: skip
    finally:
        # The dump is plain text. It only stays here while restic reads it.
        dump.unlink(missing_ok=True)
    return _snapshot_id(output)


def _snapshot_id(output: str) -> str:
    for line in reversed(output.splitlines()):
        with contextlib.suppress(json.JSONDecodeError):
            message = json.loads(line)
            if message.get("message_type") == "summary" and message.get("snapshot_id"):
                return str(message["snapshot_id"])[:8]
    raise GwError("restic did not report a snapshot")


def check_repository() -> None:
    """Read part of the stored data back. Damage at the storage side shows up here."""
    settings = _settings()
    _unlock(settings)
    with _repository(exclusive=True):
        restic(settings, ["check", f"--read-data-subset={settings.get('check_subset', '5%')}"])
    common.write_state("backup-check", {"finished": common.now().isoformat(timespec="seconds")})


# --- restore ----------------------------------------------------------------------------------


def scratch_database(site: Site) -> str:
    return f"gw_restore_{site.name}"


def _grant_target(database: str) -> str:
    # An underscore is a wildcard in GRANT, so it has to be escaped.
    return "`" + database.replace("_", "\\_") + "`.*"


def _roll_back_prepared() -> None:
    """End prepared XA transactions. They keep their locks after the connection is gone.

    WordPress never uses them, so whoever left one behind wants to block something.
    """
    recover = (
        f"mariadb --batch --raw --skip-column-names --socket={common.MARIADB_SOCKET}"
        " --execute 'XA RECOVER' | od -An -v -tx1"
    )
    for name in parse_prepared(run(["sh", "-c", recover]).stdout):
        # One of a connection that is still open cannot be ended from here.
        with contextlib.suppress(GwError):
            sql(f"XA ROLLBACK {name};")


def parse_prepared(dump: str) -> list[str]:
    """Read the names of prepared transactions from a hex dump of XA RECOVER.

    A site chooses these names, and they may hold any byte, also quotes and line breaks. Their
    lengths come first, so nothing in a name can end it early. The result is plain hex for SQL.
    """
    names, data = [], bytes.fromhex("".join(dump.split()))
    while data:
        kind, first, second, rest = data.split(b"\t", 3)
        middle, end = int(first), int(first) + int(second)
        names.append(f"X'{rest[:middle].hex()}',X'{rest[middle:end].hex()}',{int(kind)}")
        data = rest[end + 1 :]
    return names


def _allow(site: Site, database: str, rights: str) -> None:
    """Give a site exactly these rights on a database. An empty string takes all of them."""
    target = f"ON {_grant_target(database)}"
    user = f"'{site.user}'@'localhost'"
    # REVOKE fails when there is nothing to revoke, so grant first. Both are safe to repeat.
    sql(
        f"GRANT ALL PRIVILEGES {target} TO {user}; REVOKE ALL PRIVILEGES {target} FROM {user};"
        + (f"GRANT {rights} {target} TO {user};" if rights else "")
    )


def _drop_scratch(site: Site) -> None:
    _allow(site, scratch_database(site), "")
    _roll_back_prepared()
    # The site could point a foreign key at a scratch table, and block the DROP with it.
    sql(f"SET foreign_key_checks = 0; DROP DATABASE IF EXISTS `{scratch_database(site)}`;")


def compare_tables(expected: dict[str, int], actual: dict[str, int]) -> list[str]:
    problems = [f"table {name} is missing" for name in sorted(expected.keys() - actual.keys())]
    problems += [f"unexpected table {name}" for name in sorted(actual.keys() - expected.keys())]
    problems += [
        f"table {name} has {actual[name]} rows instead of {expected[name]}"
        for name in sorted(expected.keys() & actual.keys())
        if expected[name] != actual[name]
    ]
    return problems


def _load_scratch(site: Site, dump: Path) -> None:
    database = scratch_database(site)
    _drop_scratch(site)
    sql(f"CREATE DATABASE `{database}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
    _allow(site, database, "ALL PRIVILEGES")
    _import(site, dump, database)


def _import(site: Site, dump: Path, database: str) -> None:
    # The dump holds data written by the site, so it is loaded with the rights of the site.
    with open(dump, "rb") as stream:
        run(
            [
                *as_user(site), "mariadb", f"--socket={common.MARIADB_SOCKET}",
                f"--user={site.user}", "--default-character-set=utf8mb4", database,
            ],
            stdin=stream,
            cwd="/",
            timeout=6 * 3600,
        )  # fmt: skip


def table_names(database: str) -> list[str]:
    rows = sql(
        "SELECT table_name FROM information_schema.tables "
        f"WHERE table_schema = '{database}' AND table_type = 'BASE TABLE';"
    )
    names = [row[0] for row in rows]
    for name in names:
        # The names go into SQL that runs as root. A site chooses them, so odd ones stop here.
        if not TABLE_NAME.fullmatch(name):
            raise GwError(f"{database} has a table with an unsupported name: {name!r}")
    return names


def _table_counts(site: Site, database: str) -> dict[str, int]:
    names = table_names(database)
    if not names:
        return {}
    query = " UNION ALL ".join(f"SELECT '{name}', COUNT(*) FROM `{name}`" for name in names)
    return {row[0]: int(row[1]) for row in site_sql(site, query + ";", database)}


def _sha256(path: Path) -> str:
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _download(site: Site, snapshot: str, target: Path) -> dict[str, Any]:
    """Fetch a snapshot and check that it is complete. The live site can keep running."""
    settings = _settings()
    _unlock(settings)
    restic(
        settings,
        [
            "restore",
            snapshot,
            *_snapshot_filter(settings, site),
            "--target",
            str(target),
            "--verify",
        ],
    )
    staged = target / str(STAGING).lstrip("/") / site.name
    files = target / str(site.root).lstrip("/")
    manifest = common.read_json(staged / "manifest.json")
    dump = staged / "db.sql"
    if manifest.get("site") != site.name:
        raise GwError(f"the snapshot belongs to {manifest.get('site')}, not to {site.name}")
    if _sha256(dump) != manifest["dump_sha256"]:
        raise GwError("the database dump differs from the one that was backed up")
    # User ids can differ on a rebuilt server. Names are what counts.
    run(["chown", "--recursive", "--no-dereference", f"{site.user}:{site.user}", str(files)])

    return manifest


def _verify(site: Site, manifest: dict[str, Any], target: Path) -> None:
    """Load the copy into the scratch database, count every table and start WordPress on it."""
    files = target / str(site.root).lstrip("/")
    dump = target / str(STAGING).lstrip("/") / site.name / "db.sql"
    _load_scratch(site, dump)
    database = scratch_database(site)
    problems = compare_tables(manifest["tables"], _table_counts(site, database))
    if problems:
        raise GwError("the restored database is not the one backed up: " + "; ".join(problems))

    public = files / "public"
    missing = count_missing(attached_files(site, database), public)
    if missing > manifest["missing_uploads"]:
        raise GwError(f"{missing} media files from the database are missing in the snapshot")

    # Code of the snapshot runs now. It may look at the tables that were counted, not change them.
    _allow(site, database, "SELECT")
    booted = run(
        wp.command(
            site,
            [
                "--skip-plugins", "--skip-themes", "eval",
                "global $wpdb; echo $wpdb->dbname, ' ', get_option('siteurl');",
            ],
            root=files,
            database=database,
        ),
        cwd="/",
    ).stdout.strip()  # fmt: skip
    if booted != f"{database} {manifest['siteurl']}":
        raise GwError(f"WordPress did not start on the restored copy, it printed: {booted!r}")


@contextlib.contextmanager
def _workspace(site: Site) -> Iterator[Path]:
    """A scratch directory and database that are gone afterwards, also after a failure."""
    target = RESTORES / site.name
    shutil.rmtree(target, ignore_errors=True)
    # Root only. The site must not touch the copy while it is being checked.
    RESTORES.mkdir(parents=True, exist_ok=True, mode=0o700)
    target.mkdir(mode=0o700)
    try:
        yield target
    finally:
        shutil.rmtree(target, ignore_errors=True)
        _drop_scratch(site)


def drill(name: str, snapshot: str = "latest") -> dict[str, Any]:
    site = common.load_site(name)
    with lock(f"restore-{name}", wait=False), _workspace(site) as target:
        with _repository():
            manifest = _download(site, snapshot, target)
        _verify(site, manifest, target)
        result = {
            "finished": common.now().isoformat(timespec="seconds"),
            "backup_created": manifest["created"],
            "tables": len(manifest["tables"]),
            "rows": sum(manifest["tables"].values()),
        }
        common.write_state(f"drill-{name}", result)
        return result


@dataclass
class Closure:
    """A site that is closed for a restore.

    Everything the next attempt has to know is in the flag file, because this process can be
    killed at any moment.
    """

    site: Site
    # The snapshot of the state before the first attempt.
    saved: str | None = None
    # closed: nothing was changed yet.
    # swapping: all tables move in one step. `gw_prev_...` was empty before it.
    # reloading: the live database is dropped and imported again. It may be incomplete.
    # replaced: the database is the restored one, the files may be on their way.
    phase: str = "closed"
    # The live database already comes from an earlier attempt, it is not the original one.
    replaced: bool = False

    @property
    def flag(self) -> Path:
        return MAINTENANCE / self.site.name

    @classmethod
    def load(cls, site: Site) -> Closure:
        try:
            data = json.loads((MAINTENANCE / site.name).read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return cls(site)
        phase = data["phase"]
        if phase == "swapping":
            phase = "replaced" if _has_tables(f"gw_prev_{site.name}") else "closed"
        return cls(site, data["saved"], phase, replaced=phase != "closed")

    def may_hold_the_only_copy(self) -> bool:
        """Tell whether the live database has to be saved before it is replaced."""
        if self.saved:
            return False
        # Killed right before or right after the old database was dropped. Nobody knows which.
        unknown = self.phase == "reloading" and _has_tables(self.site.database)
        return not self.replaced or unknown

    def write(self) -> None:
        write_atomic(self.flag, json.dumps({"phase": self.phase, "saved": self.saved}))

    def enter(self, phase: str) -> None:
        self.phase = phase
        self.write()

    def finish(self) -> None:
        self.flag.unlink(missing_ok=True)


def _has_tables(database: str) -> bool:
    count = f"SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = '{database}';"
    return sql(count) != [["0"]]


def _swap_database(site: Site, dump: Path, closure: Closure) -> str:
    """Put the checked scratch tables in the place of the live ones."""
    scratch, live, previous = scratch_database(site), site.database, f"gw_prev_{site.name}"
    both = f"IN ('{scratch}', '{live}')"
    extras = sql(
        "SELECT COUNT(*) FROM information_schema.tables "
        f"WHERE table_schema {both} AND table_type <> 'BASE TABLE' "
        f"UNION ALL SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema {both} "
        f"UNION ALL SELECT COUNT(*) FROM information_schema.routines WHERE routine_schema {both} "
        f"UNION ALL SELECT COUNT(*) FROM information_schema.events WHERE event_schema {both} "
        # A foreign key to a table that is missing or elsewhere. After the move it would tie the
        # old tables to the restored ones.
        "UNION ALL SELECT COUNT(*) FROM information_schema.referential_constraints AS c "
        f"WHERE c.constraint_schema {both} AND NOT EXISTS ("
        "SELECT 1 FROM information_schema.tables AS t WHERE t.table_schema = c.constraint_schema "
        "AND t.table_schema = c.unique_constraint_schema "
        "AND t.table_name = c.referenced_table_name);"
    )
    try:
        current = table_names(live)
    except GwError:
        current = None
    if current is None or any(int(row[0]) for row in extras):
        # Views, triggers and routines cannot move between databases, and those of a hacked site
        # must not survive, just like its odd table names. Load the dump, it was proven good.
        closure.enter("reloading")
        sql(
            "SET foreign_key_checks = 0;"
            f"DROP DATABASE IF EXISTS `{live}`;"
            f"CREATE DATABASE `{live}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
        )
        _import(site, dump, live)
        closure.enter("replaced")
        return "reloaded"
    if closure.replaced:
        # The live tables come from a failed restore. The original ones are in `previous`, or in
        # the safety backup.
        sql(f"SET foreign_key_checks = 0; DROP DATABASE IF EXISTS `{live}`;")
        current = []
    else:
        sql(
            f"SET foreign_key_checks = 0; DROP DATABASE IF EXISTS `{previous}`;"
            f"CREATE DATABASE `{previous}`;"
        )
        # `previous` is empty now. If this process dies, it tells the next one whether the tables
        # were moved or not.
        closure.enter("swapping")
    moves = [f"`{live}`.`{table}` TO `{previous}`.`{table}`" for table in current]
    moves += [f"`{scratch}`.`{table}` TO `{live}`.`{table}`" for table in table_names(scratch)]
    sql(f"CREATE DATABASE IF NOT EXISTS `{live}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
    # One RENAME statement: the server moves all tables or none of them.
    sql("RENAME TABLE " + ", ".join(moves) + ";")
    closure.enter("replaced")
    return "swapped"


def _end_sessions(site: Site) -> None:
    """End what the site still runs inside MariaDB. A procedure outlives the PHP that called it."""
    for _ in range(50):
        sql(f"KILL CONNECTION USER '{site.user}'@'localhost';")
        count = "SELECT COUNT(*) FROM information_schema.processlist WHERE user = "
        if sql(f"{count}'{site.user}';") == [["0"]]:
            _roll_back_prepared()
            return
        time.sleep(0.2)
    raise GwError(f"the database connections of {site.name} do not end")


@contextlib.contextmanager
def _closed(site: Site) -> Iterator[Closure]:
    """Stop everything that writes to the site. Visitors see a maintenance page meanwhile."""
    # Both slots: after an interrupted switch the old one may still be running.
    pools = [php.unit(site, slot) for slot in php.SLOTS]
    closure = Closure.load(site)
    closure.write()
    try:
        # PHP finishes running requests first, so an order in progress still gets saved.
        run(["systemctl", "stop", *_cron(site), *pools], timeout=1200)
        _end_sessions(site)
        yield closure
    except BaseException as error:
        # A half-restored shop stays closed. One that is still the original opens again.
        if closure.phase == "closed":
            try:
                _start(site)
            except GwError as second:
                raise GwError(f"{error}. {site.name} stays closed: {second}") from error
            closure.finish()
        raise
    try:
        _start(site)
    except GwError as error:
        raise GwError(f"{site.name} is restored but stays closed: {error}") from error
    os.sync()
    closure.finish()


def _cron(site: Site) -> list[str]:
    return [f"gw-cron@{site.name}.timer", f"gw-cron@{site.name}.service"]


def _start(site: Site) -> None:
    # A restore takes the rights away for a while, and may have been killed then.
    _allow(site, site.database, "ALL PRIVILEGES")
    php.start_live_slot(site)
    run(["systemctl", "start", _cron(site)[0]])


def open_site(name: str) -> None:
    """Open a site that a failed or killed restore has left closed. A person decided that."""
    site = common.load_site(name)
    with lock(f"restore-{name}", wait=False), lock(f"php-{name}"):
        if not (MAINTENANCE / name).exists():
            raise GwError(f"{name} is not closed")
        # On an empty database WordPress offers its installation to the first visitor.
        found = {"wp_options", "wp_users"} & set(table_names(site.database))
        if len(found) < 2 or Closure.load(site).phase == "reloading":
            raise GwError(f"the database of {name} is not complete, run `gw restore {name}` again")
        _start(site)
        Closure(site).finish()


def restore(name: str, snapshot: str = "latest", *, safety_backup: bool = True) -> dict[str, Any]:
    """Replace the live site with a snapshot that has passed every drill check."""
    site = common.load_site(name)
    _unlock(_settings())
    if snapshot == "latest":
        found = _snapshots(site)
        if not found:
            raise GwError(f"there is no backup of {name}")
        snapshot = str(found[-1]["id"])
    with lock(f"restore-{name}", wait=False), _workspace(site) as target:
        with _repository():
            manifest = _download(site, snapshot, target)
        restored = target / str(site.root).lstrip("/")
        # Copied now, because it takes time, into a directory that the live site cannot enter.
        incoming = site.root / "incoming"
        shutil.rmtree(incoming, ignore_errors=True)
        incoming.mkdir(mode=0o700)
        for part in PARTS:
            run(
                ["cp", "--archive", "-T", str(restored / part), str(incoming / part)],
                timeout=6 * 3600,
            )

        # No backup and no change of PHP in between: they would see half of each state. A backup
        # that is running ends first, and the repository is reserved before the site closes.
        with (
            lock(f"backup-{name}"),
            _repository(),
            lock(f"php-{name}"),
            _closed(site) as closure,
        ):
            try:
                if safety_backup and closure.may_hold_the_only_copy():
                    closure.saved = _save_current_state(site)
                    closure.write()
                # Not earlier: a hacked site that still runs could disturb the check. And code of
                # the snapshot runs now. If that one is hacked, it must not reach the live data.
                _allow(site, site.database, "")
                _verify(site, manifest, target)
                _end_sessions(site)
                _allow(site, site.database, "ALL PRIVILEGES")
                _replace(site, target, incoming, closure)
            except (GwError, OSError) as error:
                if closure.phase == "closed":
                    raise GwError(f"nothing was changed: {error}") from error
                hint = f" The state before is in snapshot {closure.saved}." if closure.saved else ""
                raise GwError(f"{name} stays closed, the restore failed: {error}.{hint}") from error
            finished = common.now().isoformat(timespec="seconds")
            common.write_state(f"known-{name}", {"since": finished})
            # The database is complete now, whatever an interrupted installation had left.
            write_atomic(common.LIB / "state" / f"installed-{name}", finished + "\n", 0o600)
        return {
            "snapshot": snapshot[:8],
            "created": manifest["created"],
            "safety_backup": closure.saved,
        }


def _save_current_state(site: Site) -> str:
    """The tag keeps this snapshot from ever becoming "latest"."""
    try:
        return _store(site, _tags(site, "safety"))
    except GwError as error:
        raise GwError(
            "the current state could not be saved first. "
            f"Use --no-safety-backup if the site is already lost. Reason: {error}"
        ) from error


def snapshots(name: str) -> list[tuple[str, str, str]]:
    """List what can be restored: id, time and reason."""
    site = common.load_site(name)
    found = []
    for kind, reason in (("site", "backup"), ("safety", "before a restore")):
        host = ["--host", _settings()["host"], "--tag", _tags(site, kind)]
        output = restic(_settings(), ["snapshots", *host, "--no-lock", "--json"], timeout=600)
        found += [(item["time"][:19], item["id"][:8], reason) for item in json.loads(output)]
    return sorted(found)


def _replace(site: Site, target: Path, incoming: Path, closure: Closure) -> None:
    dump = target / str(STAGING).lstrip("/") / site.name / "db.sql"
    keep = closure.replaced
    _swap_database(site, dump, closure)
    if not keep:
        for old in site.root.glob("previous-*"):
            shutil.rmtree(old, ignore_errors=True)
    previous = site.root / f"previous-{common.now():%Y%m%d%H%M%S}"
    previous.mkdir(mode=0o700)
    for part in PARTS:
        if (site.root / part).exists():
            (site.root / part).rename(previous / part)
        (incoming / part).rename(site.root / part)
    incoming.rmdir()
    # Now, because a site that runs again could hold on to a table and block this.
    _drop_scratch(site)
    run(["systemctl", "restart", f"gw-redis@{site.name}.service"], check=False)
    run(["systemctl", "start", f"gw-purge@{site.name}.service"], check=False)
