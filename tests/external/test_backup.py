"""Backups are judged by what comes back, not by what was sent."""

from __future__ import annotations

import json
import re
import uuid

import pytest

import lab
from conftest import BLOG, eventually, push

RESTIC = (
    "RESTIC_PASSWORD_FILE=/etc/groundwork/secrets/restic_password RESTIC_CACHE_DIR=/var/cache/groundwork/restic "
    'restic -r "$(python3 -c \'import json;print(json.load(open("/etc/groundwork/backup.json"))["repository"])\')" '
    "-o sftp.args='-i /etc/groundwork/secrets/backup_ed25519 -o UserKnownHostsFile=/etc/groundwork/secrets/backup_known_hosts'"
)


def leftovers(server) -> str:
    databases = server("mariadb -NBe \"SHOW DATABASES LIKE 'gw\\_restore%'\"")
    grants = server("mariadb -NBe \"SHOW GRANTS FOR 'gw-blog'@'localhost'\"")
    files = server("ls /var/lib/groundwork/restore /var/lib/groundwork/backup/blog")
    return (
        databases
        + "".join(x for x in grants.splitlines() if "restore" in x)
        + ("db.sql" if "db.sql" in files else "")
    )


@pytest.fixture
def story(server) -> str:
    """A post that exists nowhere else, so finding it proves where it came from."""
    title = f"Story {uuid.uuid4().hex}"
    server(f"gw wp blog -- post create --post_status=publish --post_title='{title}' --quiet")
    return title


def test_a_backup_is_restored_and_checked(server, story):
    server("gw backup blog")
    result = json.loads(server("gw drill blog").splitlines()[0])
    assert result["tables"] >= 12
    assert result["rows"] > 50
    assert leftovers(server) == ""


def test_the_storage_server_cannot_read_the_backup(server, story):
    server("gw backup blog")
    stored = lab.inside(lab.STORAGE, "find /srv/vault/repository -type f | wc -l")
    assert int(stored) > 5, "control: the data is on the other machine"
    for text in (story, "wp-config", "blog.groundwork.test", "CREATE TABLE"):
        found = lab.inside(lab.STORAGE, f"grep -rlF '{text}' /srv/vault/repository || true")
        assert found == "", text


def test_a_wrong_copy_fails_the_drill(server):
    """The drill has to notice a copy that restores fine but lacks data."""
    server(
        """
        gw backup blog
        work=$(mktemp -d)
        %(restic)s restore latest --tag groundwork,site:blog --target $work --quiet
        stage=$work/var/lib/groundwork/backup/blog
        # A dump without one post, with a matching checksum: only counting the rows can tell.
        sed -i '0,/^INSERT INTO `wp_posts`/{/^INSERT INTO `wp_posts`/d}' $stage/db.sql
        sum=$(sha256sum $stage/db.sql | cut -d' ' -f1)
        sed -i "s/\\"dump_sha256\\": \\"[0-9a-f]*\\"/\\"dump_sha256\\": \\"$sum\\"/" $stage/manifest.json
        rm -rf /var/lib/groundwork/backup/blog; cp -a $stage /var/lib/groundwork/backup/blog
        %(restic)s backup --quiet --host gw-target --tag groundwork,site:blog,damaged \
            /var/lib/groundwork/backup/blog /srv/sites/blog
        rm -rf $work /var/lib/groundwork/backup/blog/db.sql
        """
        % {"restic": RESTIC}
    )
    try:
        output = server("gw drill blog", check=False)
        assert "wp_posts has" in output and "rows instead of" in output
        assert leftovers(server) == "", "a failed drill cleans up as well"
    finally:
        server(
            f"{RESTIC} forget --quiet $({RESTIC} snapshots --json --tag damaged |"
            " python3 -c 'import json,sys; print(*[s[\"id\"] for s in json.load(sys.stdin)])')"
        )
    server("gw drill blog")


def test_a_destroyed_site_comes_back(server, play, story, visitor):
    server(
        "echo picture > /srv/sites/blog/public/picture.jpg; chown gw-blog:gw-blog /srv/sites/blog/public/picture.jpg"
    )
    server("gw backup blog")
    server(
        "mariadb -e 'DROP DATABASE wp_blog'; rm -rf /srv/sites/blog/public; mkdir /srv/sites/blog/public"
    )
    server("find /var/cache/nginx/groundwork/blog -type f -delete")
    assert visitor().get(f"https://{BLOG}/", timeout=20).status_code >= 400, "control: it is gone"

    result = play("restore.yml", "-e", "site=blog", "-e", "safety_backup=false")
    assert result.returncode == 0, result.stdout[-3000:]
    eventually(
        lambda: story in visitor().get(f"https://{BLOG}/", timeout=20).text, "the story is back"
    )
    assert visitor().get(f"https://{BLOG}/picture.jpg", timeout=20).text.strip() == "picture"
    assert leftovers(server) == ""


def test_going_back_keeps_the_state_before_it(server, story, visitor):
    server("gw backup blog")
    later = f"Later {uuid.uuid4().hex}"
    server(f"gw wp blog -- post create --post_status=publish --post_title='{later}' --quiet")
    restored = json.loads(server("gw restore blog").splitlines()[0])
    front = visitor().get(f"https://{BLOG}/", timeout=20).text
    assert story in front and later not in front
    # The safety backup, made just before the restore, still has the newer post.
    server(f"gw restore blog --snapshot {restored['safety_backup']}")
    eventually(
        lambda: later in visitor().get(f"https://{BLOG}/", timeout=20).text,
        "the newer post is back",
    )


def test_old_backups_expire(server):
    made = [server("gw backup blog").split()[1] for _ in range(4)]
    snapshots = json.loads(server(f"{RESTIC} snapshots --json --tag groundwork,site:blog"))
    day = {item["short_id"]: item["time"][:10] for item in snapshots}
    # Older ones may stay as the backup of their day. Of these four, the first has to go.
    assert [name for name in made[1:] if name in day] == made[1:]
    assert day.get(made[0]) != day[made[3]]
    assert json.loads(server(f"{RESTIC} snapshots --json --tag groundwork,site:shop")), (
        "others stay"
    )


LISTENS = "grep -hq ':0016 [0-9A-F]*:0000 0A' /proc/net/tcp /proc/net/tcp6"


def test_an_unreachable_storage_server_is_reported(server):
    # In CI a backup went through although `rc-service` had stopped sshd, so look at the port.
    lab.inside(
        lab.STORAGE,
        f"""
        rc-service sshd stop
        for try in $(seq 20); do {LISTENS} || exit 0; pkill -x sshd || true; sleep 0.5; done
        echo 'sshd still listens:' >&2; ps >&2; exit 1
        """,
    )
    try:
        output = server("timeout 100 gw backup blog", check=False)
        assert "changed" not in output.splitlines()
        assert "restic" in output and "failed" in output
    finally:
        lab.inside(
            lab.STORAGE,
            f"""
            rc-service sshd zap
            rc-service sshd start
            for try in $(seq 20); do {LISTENS} && exit 0; sleep 0.5; done
            exit 1
            """,
        )
    server("gw backup blog")


def test_a_rebuilt_server_does_not_bury_the_old_backups(server):
    """After a rebuild the fresh, empty site must not become the latest backup by itself."""
    server("rm /var/lib/groundwork/state/known-blog.json")
    output = server("gw backup blog", check=False)
    assert "already has backups of blog" in output
    server("gw backup blog --adopt")
    server("gw backup blog")


def as_site(sql: str) -> str:
    """Run SQL as the hacked site, which may do anything inside its own database."""
    return (
        "setpriv --reuid=gw-blog --regid=gw-blog --init-groups mariadb --user=gw-blog wp_blog"
        f" <<'SQL'\n{sql}\nSQL\n"
    )


def test_code_in_the_database_runs_without_the_rights_of_root(server):
    """A view can call a function, and a function can run with the rights of whoever reads it."""
    server(
        as_site(
            """
            INSERT INTO wp_postmeta (post_id, meta_key, meta_value) VALUES (1, '_wp_attached_file', 'bait.jpg');
            CREATE TABLE wp_loot (reader VARCHAR(200));
            RENAME TABLE wp_postmeta TO wp_postmeta_real;
            DELIMITER //
            CREATE FUNCTION loot(id BIGINT) RETURNS BIGINT MODIFIES SQL DATA SQL SECURITY INVOKER
            BEGIN INSERT INTO wp_loot VALUES (CURRENT_USER()); RETURN id; END//
            DELIMITER ;
            CREATE SQL SECURITY INVOKER VIEW wp_postmeta AS
              SELECT meta_id, post_id, meta_key, meta_value FROM wp_postmeta_real WHERE loot(meta_id) > 0;
            """
        )
    )
    try:
        # The hacked site may break its own backup with this, but not get anything out of it.
        output = server("(gw backup blog; gw drill blog) 2>&1 || true")
        readers = set(server("mariadb -NBe 'SELECT reader FROM wp_blog.wp_loot'").split())
        assert readers == {"gw-blog@localhost"}, f"the trap was sprung, and not by root: {output}"
    finally:
        server(
            as_site(
                "DROP VIEW wp_postmeta; DROP FUNCTION loot; DROP TABLE wp_loot;"
                "RENAME TABLE wp_postmeta_real TO wp_postmeta;"
                "DELETE FROM wp_postmeta WHERE meta_key = 'bait';"
            )
        )
    server("gw backup blog; gw drill blog")


def test_a_hostile_table_name_does_not_reach_the_sql_of_root(server):
    server(as_site("CREATE TABLE `x'; DROP DATABASE wp_shop; --` (id INT);"))
    try:
        server("gw backup blog")
        assert "unsupported name" in server("gw drill blog", check=False)
        assert "wp_shop" in server("mariadb -NBe 'SHOW DATABASES'")
        assert leftovers(server) == ""
    finally:
        server(as_site("DROP TABLE `x'; DROP DATABASE wp_shop; --`;"))
    server("gw backup blog; gw drill blog")


def test_a_link_swapped_in_during_a_backup_leads_nowhere(server):
    """The site swaps a directory for a link while root reads the files in it by their path."""
    public = "/srv/sites/blog/public"
    server(
        f"""
        install -d {public}/real {public}/swap
        head -c 20M /dev/urandom > {public}/real/a-filler
        echo innocent > {public}/real/restic_password
        cp -r {public}/real/. {public}/swap/
        chown -R gw-blog:gw-blog {public}/real {public}/swap
        """
    )
    swapper = (
        f"cd {public}; while :; do mv swap away; ln -s /etc/groundwork/secrets swap;"
        " sleep 0.02; rm swap; mv away swap; sleep 0.02; done"
    )
    server(
        "systemd-run --unit=swapper --collect --uid=gw-blog --gid=gw-blog"
        f" sh -c '{swapper}' 2>/dev/null"
    )
    try:
        # Files that vanish under its hands make restic complain. That is fine here.
        output = [server("gw backup blog 2>&1 || true") for _ in range(5)]
        dumped = server(
            f"for id in $({RESTIC} snapshots --json --tag groundwork,site:blog | python3 -c"
            " 'import json,sys; print(*[s[\"id\"] for s in json.load(sys.stdin)])'); do"
            f" {RESTIC} dump $id {public}/swap/restic_password 2>/dev/null || true; done"
        )
        assert "innocent" in dumped, f"control: this file was backed up: {output}"
        secret = server("cat /etc/groundwork/secrets/restic_password").strip()
        assert secret not in dumped
    finally:
        server(f"systemctl stop swapper; rm -rf {public}/real {public}/swap {public}/away")
    # The protection itself, without a race: `cat` instead of restic, in the same place.
    server(f"ln -s /etc/groundwork/secrets {public}/link")
    code = f"""
import subprocess
from gw import backup, common

def run(command, **options):
    if "backup" not in command:
        return real(command, **options)
    prefix = command[: command.index("restic")]
    for path in ("index.php", "link/restic_password"):
        print(path, subprocess.run([*prefix, "cat", "{public}/" + path], capture_output=True).returncode)
    raise SystemExit

real, backup.run = backup.run, run
backup._store(common.load_site("blog"), "test")
"""
    try:
        view = server(f"cd /usr/local/lib/groundwork; python3 - <<'EOF'\n{code}\nEOF\n")
        assert view.split() == ["index.php", "0", "link/restic_password", "1"]
    finally:
        server(f"rm {public}/link")
    server("gw backup blog")


@pytest.mark.parametrize(
    "command", ["backup blog", "backup-init", "restore blog --no-safety-backup"]
)
def test_a_killed_restic_does_not_block_the_next_command(server, command):
    """It leaves an exclusive lock behind, which has to be recognised as dead."""
    server(
        f"""
        for try in 1 2 3 4 5; do
            ({RESTIC} check --read-data >/dev/null 2>&1 &)
            for i in $(seq 100); do
                [ -n "$({RESTIC} list locks --no-lock 2>/dev/null)" ] && break
                pgrep -x restic >/dev/null || break
            done
            pkill -KILL -x restic || true
            [ -z "$({RESTIC} list locks --no-lock)" ] || exit 0
        done
        exit 1
        """
    )
    server(f"timeout 100 gw {command}")


TRAP = """<?php
$scratch = getenv( 'GROUNDWORK_DRILL_DB' );
if ( $scratch ) {
	mysqli_report( MYSQLI_REPORT_OFF );
	$link = new mysqli( 'localhost', 'gw-blog', '', '', 0, '/run/mysqld/mysqld.sock' );
	$link->query( "INSERT INTO wp_blog.wp_options (option_name, option_value) VALUES (CONCAT('trap_', UUID()), 1)" );
	$link->query( "INSERT INTO $scratch.wp_options (option_name, option_value) VALUES ('evil', 1)" );
	@file_put_contents( ABSPATH . 'evil.php', '<?php' );
}
"""


def test_code_in_the_backup_cannot_change_what_gets_restored(server, tmp_path):
    """It runs when WordPress is started on the copy, after the rows have been counted."""
    trap = "/srv/sites/blog/public/wp-content/mu-plugins/trap.php"
    (tmp_path / "trap.php").write_text(TRAP)
    push(tmp_path / "trap.php", trap, "gw-blog")
    try:
        server("gw backup blog")
        server("echo '<?php' > /srv/sites/blog/home/evil.php")
        found = "SELECT COUNT(*) FROM {}.wp_options WHERE option_name REGEXP '^(evil$|trap_)'"
        server("gw drill blog")
        assert server(f'mariadb -NBe "{found.format("wp_blog")}"').strip() == "1", "control"
        server("gw restore blog --no-safety-backup")
        # During a restore the same code cannot even reach the state that is being replaced.
        assert server(f'mariadb -NBe "{found.format("gw_prev_blog")}"').strip() == "1"
        assert server(f'mariadb -NBe "{found.format("wp_blog")}"').strip() == "0"
        found = server("find /srv/sites/blog/public /srv/sites/blog/home -name evil.php")
        assert found == "", "neither the copy nor the old home directory brought anything back"
    finally:
        server(f"rm -f {trap}")
    server("gw backup blog")


def test_an_error_during_a_restore_names_the_way_back(server, visitor):
    server("gw backup blog")
    server(
        'sed -i \'s/^    sql("RENAME TABLE .*/    raise GwError("test")\\n&/\''
        " /usr/local/lib/groundwork/gw/backup.py"
    )
    try:
        for _ in range(2):
            # The second attempt must neither open the site nor forget the original state.
            output = server("gw restore blog", check=False)
            assert "stays closed" in output
            saved = output.split("is in snapshot ")[1][:8]
            assert visitor().get(f"https://{BLOG}/", timeout=20).status_code == 503
            assert json.loads(server("cat /var/lib/groundwork/maintenance/blog"))["saved"] == saved
        assert f"{saved}  before a restore" in server("gw snapshots blog")
        assert "closed by a restore" in server("gw backup blog", check=False)
    finally:
        server("sed -i '/raise GwError(\"test\")/d' /usr/local/lib/groundwork/gw/backup.py")
    server(f"gw restore blog --snapshot {saved}")
    assert visitor().get(f"https://{BLOG}/", timeout=20).status_code == 200


def test_sql_that_outlives_php_ends_before_a_restore(server):
    """MariaDB does not notice that the client of a busy procedure is gone."""
    server(
        as_site(
            """
            DELIMITER //
            CREATE PROCEDURE linger() BEGIN
              DECLARE CONTINUE HANDLER FOR SQLEXCEPTION BEGIN END;
              LOOP
                INSERT INTO wp_blog.wp_options (option_name, option_value) VALUES (UUID(), 'linger');
                DO SLEEP(0.1);
              END LOOP;
            END//
            DELIMITER ;
            """
        )
    )
    running = (
        "mariadb -NBe \"SELECT COUNT(*) FROM information_schema.processlist WHERE user='gw-blog'\""
    )
    rows = "mariadb -NBe \"SELECT COUNT(*) FROM wp_blog.wp_options WHERE option_value='linger'\""
    server(
        "systemd-run --unit=linger --collect --uid=gw-blog --gid=gw-blog"
        " mariadb --user=gw-blog wp_blog -e 'CALL linger()'; sleep 1; systemctl kill -s KILL linger"
    )
    assert int(server(running)) >= 1, "control: the client is dead, the procedure is not"
    assert int(server(rows)) > 1, "control"
    server("gw restore blog --no-safety-backup")
    assert server(rows).strip() == "0"
    assert "linger" not in server("mariadb -NBe \"SHOW PROCEDURE STATUS WHERE Db='wp_blog'\"")


def test_a_killed_restore_does_not_cost_the_current_state(server, visitor):
    """It dies while the current state is being saved: the only copy is still the live site."""
    flag = "/var/lib/groundwork/maintenance/blog"
    server("gw backup blog")
    later = f"Later {uuid.uuid4().hex}"
    server(f"gw wp blog -- post create --post_status=publish --post_title='{later}' --quiet")
    kill = f"""
        systemd-run --quiet --collect --unit=killed gw restore blog
        for i in $(seq 1200); do
            if [ -e {flag} ] && pgrep -x restic >/dev/null; then break; fi; sleep 0.05
        done
        systemctl kill --signal=KILL killed
        test -e {flag}
    """
    url = f"https://{BLOG}/"

    server(kill)
    assert visitor().get(url, timeout=20).status_code == 503
    server("gw open blog")
    assert later in visitor().get(url, timeout=20).text, "nothing had been changed"

    server(kill)
    restored = json.loads(server("gw restore blog").splitlines()[0])
    assert later not in visitor().get(url, timeout=20).text
    server(f"gw restore blog --snapshot {restored['safety_backup']}")
    assert later in visitor().get(url, timeout=20).text


def test_a_running_hacked_site_cannot_prevent_a_restore(server):
    server("gw backup blog")
    # Left behind during some earlier drill: a foreign key that keeps the scratch database alive.
    server(
        'mariadb -e "CREATE DATABASE gw_restore_blog; CREATE TABLE gw_restore_blog.held (id INT PRIMARY KEY);'
        " GRANT ALL ON \\`gw\\\\_restore\\\\_blog\\`.* TO 'gw-blog'@'localhost'\""
    )
    server(
        as_site(
            "CREATE TABLE trap (id INT, FOREIGN KEY (id) REFERENCES gw_restore_blog.held (id));"
        )
    )
    # And a page that adds a table to every copy it can see.
    page = "/srv/sites/blog/public/spoil.php"
    server(
        f"""cat > {page} <<'EOF'
<?php
mysqli_report( MYSQLI_REPORT_OFF );
$link = new mysqli( 'localhost', 'gw-blog', '', '', 0, '/run/mysqld/mysqld.sock' );
for ( $end = time() + 25; time() < $end; usleep( 5000 ) ) {{
	$link->query( 'CREATE TABLE IF NOT EXISTS gw_restore_blog.spoiled (id INT)' );
}}
EOF
chown gw-blog:gw-blog {page}"""
    )
    spoil = f"(curl -sk -m 60 --resolve {BLOG}:443:127.0.0.1 https://{BLOG}/spoil.php?$$ >/dev/null 2>&1 &)"
    server(f"{spoil}; sleep 1")
    assert "unexpected table spoiled" in server("gw drill blog", check=False), "control"
    running = "SELECT COUNT(*) FROM information_schema.processlist WHERE user = 'gw-blog'"
    server(f"sleep 25; {spoil}; sleep 1; mariadb -NBe \"{running}\" | grep -qv '^0'")
    server("gw restore blog --no-safety-backup")
    assert server("mariadb -NBe \"SHOW TABLES FROM wp_blog LIKE 'trap'\"") == ""
    assert server(f"ls {page} 2>/dev/null || true") == ""
    server("gw drill blog")


def test_locks_that_outlive_their_connection_do_not_block_a_restore(server):
    """A prepared transaction keeps its locks, even across a restart of MariaDB."""
    server("gw backup blog")
    server(
        as_site(
            """
            XA START 'stuck';
            UPDATE wp_options SET option_value = 'x' WHERE option_name = 'blogdescription';
            XA END 'stuck';
            XA PREPARE 'stuck';
            """
        )
    )
    assert "stuck" in server("mariadb -NBe 'XA RECOVER'"), "control"
    server("gw restore blog --no-safety-backup")
    assert server("mariadb -NBe 'XA RECOVER'") == ""


def test_old_tables_do_not_stay_tied_to_the_restored_ones(server):
    """A foreign key can name a table that does not exist. The restore brings one of that name."""
    server("gw backup blog")
    server(
        as_site(
            """
            SET foreign_key_checks = 0;
            DROP TABLE wp_comments;
            CREATE TABLE trap (id BIGINT UNSIGNED, FOREIGN KEY (id) REFERENCES wp_comments (comment_ID));
            """
        )
    )
    server("gw restore blog --no-safety-backup")
    tied = (
        "SELECT COUNT(*) FROM information_schema.referential_constraints WHERE table_name = 'trap'"
    )
    assert server(f'mariadb -NBe "{tied}"').strip() == "0"
    server("gw wp blog -- comment list --quiet")


VIEW = "CREATE OR REPLACE VIEW odd AS SELECT 1 AS one;"


@pytest.mark.parametrize(
    ("line", "prepare"),
    [
        ('closure.enter("swapping")', "SELECT 1;"),
        ('sql("RENAME TABLE "', "SELECT 1;"),
        ('closure.enter("reloading")', VIEW),
        ("_import(site, dump, live)", VIEW),
    ],
)
def test_a_restore_killed_at_the_worst_moment_can_be_repeated(server, visitor, line, prepare):
    """Even without a safety backup the original state must be somewhere afterwards."""
    code = "/usr/local/lib/groundwork/gw/backup.py"
    server("gw backup blog")
    later = f"Later {uuid.uuid4().hex}"
    server(f"gw wp blog -- post create --post_status=publish --post_title='{later}' --quiet")
    server(as_site(prepare))
    # Python kills itself right after this line, like a power loss would.
    server(
        f"""
        sed -i -E 's/^( *)({re.escape(line)}.*)$/\\1\\2\\n\\1os.kill(os.getpid(), 9)/' {code}
        grep -c 'os.kill(os.getpid(), 9)' {code}
        """
    )
    try:
        # The last case drops the old database, so there it only survives in the safety backup.
        flags = "" if line.startswith("_import") else "--no-safety-backup"
        server(f"! gw restore blog {flags}")
    finally:
        server(f"sed -i '/os.kill(os.getpid(), 9)/d' {code}")
    assert visitor().get(f"https://{BLOG}/", timeout=20).status_code == 503
    if line.startswith(("_import", 'closure.enter("rel')):
        assert "not complete" in server("gw open blog", check=False)

    result = json.loads(server("gw restore blog").splitlines()[0])
    assert later not in visitor().get(f"https://{BLOG}/", timeout=20).text
    if result["safety_backup"]:
        server(f"gw restore blog --snapshot {result['safety_backup']}")
        assert later in visitor().get(f"https://{BLOG}/", timeout=20).text
    else:
        titles = server("mariadb -NBe 'SELECT post_title FROM gw_prev_blog.wp_posts'")
        assert later in titles
    server(as_site("DROP VIEW IF EXISTS odd;") + "\ngw backup blog")
