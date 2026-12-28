"""Decisions that can be tested without a server."""

import json
import sys
from urllib.parse import unquote

import pytest

from gw import backup, cert, cli, common, php, wp
from gw.common import GwError, Site

SITE = Site(name="blog", domain="blog.example.com", php="8.4", aliases=("www.blog.example.com",))


@pytest.mark.parametrize(
    "name", ["../etc", "a", "Blog", "blog-1", "blog;id", "", "a" * 17, "blog\n"]
)
def test_unsafe_site_names_are_refused(root, name):
    with pytest.raises(GwError, match="invalid site name"):
        common.load_site(name)


def test_site_is_read_from_the_registry(root):
    data = {"domain": "a.example", "php": "8.5", "aliases": ["b.example"], "tls": "selfsigned"}
    (common.ETC / "sites" / "blog.json").write_text(json.dumps(data))
    site = common.load_site("blog")
    assert (site.user, site.database, site.domains) == (
        "gw-blog",
        "wp_blog",
        ("a.example", "b.example"),
    )


def test_atomic_write_keeps_the_old_file_on_failure(tmp_path, monkeypatch):
    target = tmp_path / "file"
    target.write_text("old")
    monkeypatch.setattr(common.os, "replace", lambda *_: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(OSError, match="disk"):
        common.write_atomic(target, "new")
    assert target.read_text() == "old"
    assert list(tmp_path.iterdir()) == [target]


def test_the_upstream_file_tells_the_live_slot(tmp_path, monkeypatch):
    monkeypatch.setattr(php, "UPSTREAMS", tmp_path)
    assert php.active_slot(SITE) is None
    for slot in php.SLOTS:
        php.upstream_file(SITE).write_text(php.render_upstream(SITE, slot))
        assert php.active_slot(SITE) == slot


@pytest.mark.parametrize(
    ("raw", "problem"),
    [
        ("Content-Type: text/html\r\n\r\n<html>", None),
        ("Status: 301 Moved Permanently\r\nLocation: /x\r\n\r\n", None),
        ("Status: 500 Internal Server Error\r\n\r\noops", "status 500"),
        ("status: 404 Not Found\n\nx", "status 404"),
        ("Content-Type: text/html\r\n\r\n  \n", "empty page"),
        ("", "no complete response"),
        ("PHP message: something", "no complete response"),
    ],
)
def test_judging_the_test_request(raw, problem):
    verdict = php.judge_response(raw)
    assert verdict is None if problem is None else problem in verdict


def test_rows_are_counted_per_table():
    dump = [
        b"CREATE TABLE `wp_posts` (\n",
        b"INSERT INTO `wp_posts` VALUES (1,'INSERT INTO `wp_users` VALUES (1)');\n",
        b"INSERT INTO `wp_posts` VALUES (2,'x');\n",
        b"CREATE TABLE `wp_empty` (\n",
    ]
    seen = list(backup.count_rows(iter(dump)))
    assert [line for line, _ in seen] == dump
    assert seen[-1][1] == {"wp_posts": 2, "wp_empty": 0}


def test_differences_between_copies_are_named():
    problems = backup.compare_tables({"a": 1, "b": 2, "c": 3}, {"a": 1, "b": 1, "d": 0})
    assert problems == [
        "table c is missing",
        "unexpected table d",
        "table b has 1 rows instead of 2",
    ]
    assert backup.compare_tables({"a": 1}, {"a": 1}) == []


def test_missing_media_are_counted(tmp_path):
    uploads = tmp_path / "wp-content" / "uploads"
    uploads.mkdir(parents=True)
    (uploads / "a.jpg").touch()
    assert backup.count_missing(["a.jpg", "2026/b.jpg"], tmp_path) == 1


def test_underscores_are_no_wildcards_in_grants():
    assert backup._grant_target("gw_restore_blog") == "`gw\\_restore\\_blog`.*"


def test_snapshot_id_comes_from_the_summary():
    output = (
        '{"message_type":"status"}\n{"message_type":"summary","snapshot_id":"0123456789abcdef"}\n'
    )
    assert backup._snapshot_id(output) == "01234567"
    with pytest.raises(GwError):
        backup._snapshot_id("nothing useful")


def test_names_are_read_from_a_certificate():
    text = "X509v3 Subject Alternative Name: \n    DNS:Blog.example.com, DNS:www.blog.example.com\n"
    assert cert.parse_names(text) == {"blog.example.com", "www.blog.example.com"}


@pytest.mark.parametrize(
    ("client", "networks", "allowed"),
    [
        ("198.51.100.7", [], True),
        ("198.51.100.7", ["198.51.100.0/24"], True),
        ("::ffff:198.51.100.7", ["198.51.100.0/24"], True),
        ("fe80::1%eth0", ["fe80::/10"], True),
        ("198.51.100.7", ["203.0.113.0/24", "2001:db8::/32"], False),
    ],
)
def test_the_operator_must_be_inside_the_allowed_networks(client, networks, allowed):
    if allowed:
        cli.check_access(client, networks)
    else:
        with pytest.raises(GwError, match="lock you out"):
            cli.check_access(client, networks)


RULES = "# a comment\n\nUser=gw-@SITE@\nBindPaths=/srv/sites/@SITE@\n"


def test_wp_cli_runs_inside_the_sandbox_of_the_site(root):
    (common.ETC / "sandbox.conf").write_text(RULES)
    command = wp.command(SITE, ["option", "get", "home"])
    assert "--property=User=gw-blog" in command
    assert "--property=BindPaths=/srv/sites/blog" in command
    assert not any("#" in part or "@SITE@" in part for part in command)
    assert command[-3:] == ["option", "get", "home"]


def test_a_restored_copy_takes_the_place_of_the_live_site(root):
    (common.ETC / "sandbox.conf").write_text(RULES)
    command = wp.command(SITE, ["eval", "1;"], root=common.LIB / "copy", database="gw_restore_blog")
    assert f"--property=BindReadOnlyPaths={common.LIB}/copy:/srv/sites/blog" in command
    assert "--property=BindPaths=/srv/sites/blog" not in command, "the live files stay hidden"
    assert "--setenv=GROUNDWORK_DRILL_DB=gw_restore_blog" in command


@pytest.mark.parametrize("name", ["a`b", "x'; DROP DATABASE d; --", "", "a" * 65])
def test_table_names_that_could_break_out_of_sql_are_refused(monkeypatch, name):
    monkeypatch.setattr(backup, "sql", lambda _: [["wp_posts"], [name]])
    with pytest.raises(GwError, match="unsupported name"):
        backup.table_names("wp_blog")


@pytest.mark.parametrize("password", ["s3cret", "s3cret/with@signs", "s3cret%2Fwith%40signs"])
@pytest.mark.parametrize("long", [False, True])
def test_the_address_of_the_backups_does_not_leak_its_password(root, monkeypatch, password, long):
    address = f"rest:https://vault:{password}@backup.example.com/groundwork"
    settings = {"repository": address, "environment": {"AWS_SECRET_ACCESS_KEY": "k3y/of+storage"}}
    text = f"{address} {unquote(password)} k3y/of+storage k3y%2Fof%2Bstorage "
    text += 'invalid port ":s3cret" after host'
    if long:  # only the last 2000 characters are shown, and they begin inside the password
        text = text.ljust(2000 + len("rest:https://vault:s3c"), ".")
    seen = {}

    def failing_restic(command, *, env, **options):
        seen.update(command=command, env=env)
        script = f"import sys; sys.exit({text!r})"
        return common.run([sys.executable, "-c", script], **options)

    monkeypatch.setattr(backup, "run", failing_restic)
    with pytest.raises(GwError) as caught:
        backup.restic(settings, ["check"])
    assert "s3cret" not in " ".join(seen["command"])
    assert seen["env"]["RESTIC_REPOSITORY"] == address
    shown = str(caught.value).split("exited with", 1)[1]
    assert not any(part in shown for part in ("ret", "signs", "k3y", "storage"))
    if not long:
        assert "https://***@backup.example.com" in shown


def test_an_empty_site_does_not_bury_older_backups(root, monkeypatch):
    monkeypatch.setattr(backup, "_snapshots", lambda _: [{"id": "1", "time": "2026"}])
    with pytest.raises(GwError, match="already has backups"):
        backup._refuse_to_bury_old_backups(SITE)
    common.write_state("known-blog", {"since": "2026"})
    backup._refuse_to_bury_old_backups(SITE)


def test_the_acme_server_of_a_certificate_is_known(tmp_path, monkeypatch):
    monkeypatch.setattr(cert, "LETSENCRYPT", tmp_path / "live")
    assert cert.issued_by(SITE) is None
    (tmp_path / "renewal").mkdir()
    (tmp_path / "renewal" / "blog.conf").write_text(
        "account = 1\nserver = https://acme.example/directory\n"
    )
    assert cert.issued_by(SITE) == "https://acme.example/directory"


def test_a_closed_site_is_neither_backed_up_nor_deployed(root, monkeypatch):
    monkeypatch.setattr(common, "load_site", lambda _: SITE)
    (common.LIB / "maintenance").mkdir()
    (common.LIB / "maintenance" / "blog").touch()
    for command in (backup.backup, php.deploy, php.rollback):
        with pytest.raises(GwError, match="closed by a restore"):
            command("blog")


@pytest.fixture
def pools(root, monkeypatch):
    """PHP slots without PHP: only the decisions and the files are real."""
    monkeypatch.setattr(php, "UPSTREAMS", root / "upstreams")
    monkeypatch.setattr(php, "runtime_hash", lambda version: pools_state["packages"] + version)
    monkeypatch.setattr(php, "desired_hash", lambda site: pools_state["packages"] + site.php)
    monkeypatch.setattr(php.apply, "apply", lambda _: False)
    monkeypatch.setattr(common, "is_active", lambda _: True)
    monkeypatch.setattr(php, "_started", lambda _: 1)
    monkeypatch.setattr(php, "_installed", lambda _: pools_state["installed"])
    pools_state = {"packages": "1-", "installed": 2, "site": SITE, "broken": ()}
    monkeypatch.setattr(common, "load_site", lambda _: pools_state["site"])
    monkeypatch.setattr(common, "all_sites", lambda: [pools_state["site"]])

    def switch(site, live):
        if site.php in pools_state["broken"]:
            raise GwError("status 500")
        slot = "b" if live == "a" else "a"
        common.write_atomic(php.slot_directory(site, slot) / "env", f"PHP_VERSION={site.php}\n")
        common.write_atomic(php.upstream_file(site), php.render_upstream(site, slot))
        return slot

    monkeypatch.setattr(php, "_switch", switch)
    return pools_state


def running() -> str | None:
    return php.slot_version(SITE, php.active_slot(SITE))


def test_a_rollback_survives_package_updates_and_can_be_undone(pools):
    assert php.deploy("blog") is True
    assert php.deploy("blog") is False
    with pytest.raises(GwError, match="no earlier PHP version"):
        php.rollback("blog")
    pools["site"] = Site(name="blog", domain="blog.example.com", php="8.5")
    php.deploy("blog")
    pools["packages"] = "2-"
    assert php.refresh() == ["blog"], "this update overwrites the slot with the old version"
    assert php.refresh() == []
    assert php.deploy("blog") is False
    assert php.rollback("blog") == "8.4"
    pools["packages"] = "3-"
    assert php.refresh() == ["blog"]
    assert running() == "8.4", "an update does not undo the rollback"
    assert php.deploy("blog") is True, "the inventory does"
    assert running() == "8.5"


def test_packages_that_change_during_a_switch_are_not_missed(pools, monkeypatch):
    switch = php._switch

    def slow_switch(site, live):
        slot = switch(site, live)
        pools["packages"] = "2-"  # dpkg runs while the old pool finishes its last requests
        return slot

    monkeypatch.setattr(php, "_switch", slow_switch)
    php.deploy("blog")
    assert php.is_outdated(SITE)
    assert php.refresh() == ["blog"]
    assert not php.is_outdated(SITE)


def test_packages_that_do_not_work_leave_the_site_alone(pools, capsys):
    php.deploy("blog")
    pools["packages"], pools["broken"] = "2-", ("8.4",)
    with pytest.raises(GwError, match="not in use"):
        php.refresh()
    assert "blog keeps running the old PHP" in capsys.readouterr().err
    assert php.is_outdated(SITE)
    pools["installed"] = 0
    assert not php.is_outdated(SITE), "the pool was started again since, with the new packages"
    pools["broken"] = ()
    assert php.refresh() == ["blog"], "the next update tries again"


@pytest.fixture
def closing(root, monkeypatch):
    flag = common.LIB / "maintenance" / "blog"
    monkeypatch.setattr(backup, "MAINTENANCE", flag.parent)
    monkeypatch.setattr(backup, "run", lambda *_, **__: None)
    monkeypatch.setattr(backup, "_end_sessions", lambda _: None)
    monkeypatch.setattr(backup, "_start", lambda _: None)
    moved = {"tables": False}
    monkeypatch.setattr(backup, "_has_tables", lambda _: moved["tables"])
    return flag, moved


def test_a_failed_restore_stays_closed_until_one_succeeds(closing):
    flag, moved = closing
    with pytest.raises(GwError), backup._closed(SITE) as closure:
        assert (closure.replaced, closure.saved) == (False, None)
        closure.saved = "1234abcd"
        closure.enter("swapping")
        moved["tables"] = True
        raise GwError("half done")
    with pytest.raises(GwError), backup._closed(SITE) as closure:
        # This attempt fails before it changes anything. The site is still broken by the first.
        assert (closure.replaced, closure.saved) == (True, "1234abcd")
        raise GwError("no storage")
    assert flag.exists()
    with backup._closed(SITE):
        pass
    assert not flag.exists()


def test_a_restore_that_changed_nothing_opens_the_site_again(closing):
    flag, _ = closing
    with pytest.raises(GwError), backup._closed(SITE):
        assert flag.exists()
        raise GwError("no safety backup")
    assert not flag.exists()


@pytest.mark.parametrize(
    ("phase", "tables", "replaced"),
    [
        ("closed", True, False),  # those tables are from a restore months ago
        ("replaced", False, True),  # the original database was empty
        ("swapping", False, False),  # killed before the tables were moved
        ("swapping", True, True),
        ("reloading", False, True),
        ("reloading", True, True),
    ],
)
def test_the_next_attempt_knows_whether_the_live_database_is_the_original(
    closing, phase, tables, replaced
):
    """If it is, it must be saved before anything else happens to it."""
    flag, moved = closing
    moved["tables"] = tables
    interrupted = backup.Closure(SITE, saved=None, phase=phase)
    interrupted.write()  # and here the process was killed
    closure = backup.Closure.load(SITE)
    assert closure.replaced is replaced
    # While an import may or may not have begun, both are true: it could still be the original.
    assert closure.may_hold_the_only_copy() is (not replaced or (phase == "reloading" and tables))
    assert flag.exists()


def test_names_of_prepared_transactions_cannot_smuggle_sql():
    hostile = b"';DROP\n\t\0"
    rows = b"1\t5\t0\tstuck\n" + b"7\t%d\t2\t%s\xffb\n" % (len(hostile), hostile)
    assert backup.parse_prepared(rows.hex(" ")) == [
        "X'737475636b',X'',1",
        f"X'{hostile.hex()}',X'ff62',7",
    ]
    assert backup.parse_prepared("") == []


def test_a_command_that_prints_without_end_is_stopped(monkeypatch):
    monkeypatch.setattr(common, "MAX_OUTPUT", 1 << 20)
    with pytest.raises(GwError, match="printed more than 1 MB"):
        common.run(["yes"])


def test_commands_get_their_input_and_a_time_limit():
    assert common.run(["cat"], input="a\u0457\n").stdout == "a\u0457\n"
    assert (
        common.run(["sh", "-c", "exec 0<&-; exit 3"], input="x" * 200000, check=False).returncode
        == 3
    )
    with pytest.raises(GwError, match="timed out"):
        common.run(["sleep", "30"], timeout=0.2)
    with pytest.raises(GwError, match="exited with 1: reason"):
        common.run(["sh", "-c", "echo reason >&2; exit 1"])
