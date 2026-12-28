"""Changing PHP, scheduled events, broken configurations and interrupted runs."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import threading
import time

import pytest
import requests

import lab
from conftest import BLOG, FIXTURES, SHOP, eventually, push, refresh_ended

PROBE = "/srv/sites/blog/public/wp-content/mu-plugins/gw-probe.php"
BREAKER = "/srv/sites/blog/public/wp-content/mu-plugins/gw-breaker.php"


@pytest.fixture(scope="module", autouse=True)
def probe(server):
    push(FIXTURES / "probe.php", PROBE, "gw-blog")
    yield
    server(f"rm -f {PROBE} {BREAKER}")


class Traffic:
    """Visitors who keep asking PHP for fresh pages while something changes.

    Like a browser, they repeat a request once if the server closed an idle connection at the moment
    it was sent. Nginx before 1.27.4 does that during a reload. Nothing else is forgiven.
    """

    def __init__(self, workers: int = 4) -> None:
        self.stop = threading.Event()
        self.answers: list[str] = []
        self.failures: list[str] = []
        self.repeated: list[str] = []
        self.threads = [threading.Thread(target=self._visit) for _ in range(workers)]

    def _visit(self) -> None:
        url = f"https://{BLOG}/gw-probe/php?fresh=1"
        with requests.Session() as session:
            session.verify = str(lab.RUN / "root.pem")
            while not self.stop.is_set():
                try:
                    try:
                        answer = session.get(url, timeout=30)
                    except requests.ConnectionError as error:
                        # Not one byte came back, so this was no interrupted answer.
                        if "RemoteDisconnected" not in repr(error):
                            raise
                        self.repeated.append(repr(error))
                        answer = session.get(url, timeout=30)
                    if answer.status_code == 200:
                        self.answers.append(answer.text)
                    else:
                        self.failures.append(str(answer.status_code))
                except requests.RequestException as error:
                    self.failures.append(repr(error))

    def __enter__(self) -> Traffic:
        for thread in self.threads:
            thread.start()
        time.sleep(1)
        return self

    def __exit__(self, *_: object) -> None:
        time.sleep(1)
        self.stop.set()
        for thread in self.threads:
            thread.join()


def set_php(server, version: str) -> None:
    """What the playbook does when the version of a site changes in the inventory."""
    server(
        # Masked first, like in the role. Otherwise the package starts its own pool.
        f"ln -sf /dev/null /etc/systemd/system/php{version}-fpm.service; systemctl daemon-reload;"
        f"apt-get install -y -qq --no-install-recommends $(echo cli curl fpm gd intl mbstring mysql redis xml zip"
        f" | sed 's/[^ ]*/php{version}-&/g') >/dev/null;"
        f"""sed -i 's/"php": "[0-9.]*"/"php": "{version}"/' /etc/groundwork/sites/blog.json"""
    )


def test_changing_php_drops_no_request(server):
    set_php(server, "8.5")
    try:
        with Traffic() as traffic:
            assert server("gw php-deploy blog").strip().endswith("changed")
        assert traffic.failures == []
        assert len(traffic.repeated) <= len(traffic.threads), "one idle connection per visitor"
        versions = {answer[:3] for answer in traffic.answers}
        assert versions == {"8.4", "8.5"}, "control: the traffic saw the change"

        # A package update in between uses the other slot. The way back must survive that.
        upstream = "cat /etc/nginx/groundwork/upstreams/blog.conf"
        before = server(upstream)
        server("apt-get install -y -qq php8.5-bcmath >/dev/null")
        eventually(lambda: server(upstream) != before, "the pool was refreshed", 60)
        refresh_ended(server)

        with Traffic() as traffic:
            assert "back on PHP 8.4" in server("gw php-rollback blog")
        assert traffic.failures == []
        assert traffic.answers[-1].startswith("8.4")
    finally:
        set_php(server, "8.4")
        server("gw php-deploy blog; apt-get purge -y -qq php8.5-bcmath >/dev/null")
        refresh_ended(server)


def test_a_long_request_survives_the_change(server):
    """An import or a payment may take a minute. The old PHP has to wait for it."""
    answers = []

    def visit() -> None:
        url = f"https://{BLOG}/gw-probe/long?fresh=1"
        answers.append(requests.get(url, verify=str(lab.RUN / "root.pem"), timeout=115))

    before = server("cat /etc/nginx/groundwork/upstreams/blog.conf")
    visitor = threading.Thread(target=visit)
    started = time.monotonic()
    visitor.start()
    time.sleep(1)
    server("echo '; changed' >> /etc/groundwork/php/blog/pool.conf; gw php-deploy blog")
    assert server("cat /etc/nginx/groundwork/upstreams/blog.conf") != before, "control: switched"
    visitor.join()
    assert (answers[0].status_code, "finished" in answers[0].text) == (200, True)
    assert time.monotonic() - started >= 69, "control: the request really took that long"


def test_a_new_extension_reaches_the_running_pool(server):
    """The inventory of the site is the same, only the packages of the server changed."""
    show = "<?php echo extension_loaded('bcmath') ? 'yes' : 'no';"
    script = "/srv/sites/blog/public/ext.php"
    server(f'echo "{show}" > {script}; chown gw-blog:gw-blog {script}')
    ask = f"curl -sk --resolve {BLOG}:443:127.0.0.1 https://{BLOG}/ext.php?fresh=1"
    try:
        assert server(ask) == "no", "control"
        # dpkg calls `gw php-refresh`, nobody runs the playbook.
        server("apt-get install -y -qq php8.4-bcmath >/dev/null")
        eventually(lambda: server(ask) == "yes", "the extension is loaded", 60)
    finally:
        server(f"rm {script}; apt-get purge -y -qq php8.4-bcmath >/dev/null")
        refresh_ended(server)


def test_a_site_that_fails_on_the_new_version_stays_on_the_old_one(server, status, visitor):
    server(
        f"echo '<?php if ( PHP_VERSION_ID >= 80500 ) {{ missing_function(); }}' > {BREAKER};"
        f"chown gw-blog:gw-blog {BREAKER}"
    )
    set_php(server, "8.5")
    try:
        with Traffic() as traffic:
            output = server("gw php-deploy blog", check=False)
        assert "failed the test request" in output
        assert traffic.failures == []
        assert {answer[:3] for answer in traffic.answers} == {"8.4"}
        assert "changed" not in output.splitlines()
    finally:
        server(f"rm {BREAKER}")
        set_php(server, "8.4")
        server("gw php-deploy blog")
    assert visitor().get(f"https://{BLOG}/", timeout=20).ok


def test_a_site_that_prints_without_end_cannot_fill_the_memory_of_the_server(server, visitor):
    """The test request runs as root and reads what the site answers."""
    flood = "while ( true ) { echo str_repeat( 'x', 65536 ); }"
    server(
        f"echo \"<?php if ( 'groundwork' === \\$_SERVER['SERVER_SOFTWARE'] ) {{ {flood} }}\" > {BREAKER};"
        f"chown gw-blog:gw-blog {BREAKER}; echo '; again' >> /etc/groundwork/php/blog/pool.conf"
    )
    try:
        output = server("gw php-deploy blog", check=False)
        assert "printed more than 64 MB" in output
        assert visitor().get(f"https://{BLOG}/", timeout=20).ok
    finally:
        server(f"rm {BREAKER}; gw php-deploy blog")


def test_a_broken_configuration_never_reaches_the_service(server, visitor):
    server("echo 'nonsense on;' >> /etc/nginx/groundwork/sites/shop.conf")
    output = server("gw apply nginx", check=False)
    assert "is invalid and was not loaded" in output
    # Neither in memory nor on disk, where it would wait for the next reboot.
    server("nginx -t -q")
    assert "nonsense" in server(
        "cat /var/lib/groundwork/rejected/nginx/etc/nginx/groundwork/sites/shop.conf"
    )
    assert visitor().get(f"https://{SHOP}/", timeout=20).ok


def test_a_killed_run_is_finished_by_the_next_one(play, server):
    """Files are written, the reload never happens: the classic way to lose an Ansible handler."""
    before = server("systemctl show -p ActiveEnterTimestamp,ExecMainPID nginx.service")
    marker = "client_header_timeout 14s;"
    server(f"sed -i 's/client_header_timeout 15s;/{marker}/' /etc/nginx/nginx.conf")
    health = server("gw health", check=False)
    assert "files on disk differ" in health
    assert server("gw apply nginx").strip() == "changed"
    assert server("gw apply nginx").strip() == "unchanged"
    assert before == server("systemctl show -p ActiveEnterTimestamp,ExecMainPID nginx.service"), (
        "a reload, not a restart"
    )

    # And the real thing: the control machine dies in the middle of a run that changes something.
    change = json.dumps({"groundwork_hsts_seconds": 86400})
    process = subprocess.Popen(
        lab.play_command("site.yml", "-e", change), cwd=lab.PROJECT, env=lab.play_environment(),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True,
    )  # fmt: skip
    assert process.stdout is not None
    for line in process.stdout:
        if line.startswith("TASK") and "Write the virtual host (blog)" in line:
            time.sleep(1)
            break
    os.killpg(process.pid, signal.SIGKILL)
    process.wait()

    finished = play("site.yml", "-e", change)
    assert finished.returncode == 0, finished.stdout[-3000:]
    for name in (BLOG, SHOP):
        answer = requests.get(f"https://{name}/", verify=str(lab.RUN / "root.pem"), timeout=20)
        assert "max-age=86400" in answer.headers["Strict-Transport-Security"]
    back = play("site.yml")
    assert back.returncode == 0, back.stdout[-3000:]


def test_scheduled_events_run_without_visitors(server):
    server("gw wp blog -- option delete gw_event 2>/dev/null || true")
    code = "wp_schedule_single_event( time() - 1, 'gw_event' );"
    plugin = "<?php add_action( 'gw_event', static fn() => update_option( 'gw_event', PHP_SAPI ) );"
    server(
        f'echo "{plugin}" > /srv/sites/blog/public/wp-content/mu-plugins/gw-event.php;'
        "chown gw-blog:gw-blog /srv/sites/blog/public/wp-content/mu-plugins/gw-event.php;"
        f'gw wp blog -- eval "{code}"'
    )
    try:
        eventually(
            lambda: "cli" in server("gw wp blog -- option get gw_event 2>/dev/null || true"),
            "the event ran",
            100,
        )
    finally:
        server("rm /srv/sites/blog/public/wp-content/mu-plugins/gw-event.php")


def test_logs_rotate_and_nginx_follows(server, visitor):
    visitor().get(f"https://{BLOG}/before-rotation", timeout=20)
    server("logrotate --force /etc/logrotate.d/groundwork; sleep 1")
    visitor().get(f"https://{BLOG}/after-rotation", timeout=20)
    log = "/var/log/groundwork/nginx/blog.access.log"
    eventually(lambda: "after-rotation" in server(f"cat {log}"), "Nginx writes to the new file")
    assert "before-rotation" not in server(f"cat {log}")
    assert "before-rotation" in server(f"cat {log}.1")


def test_health_notices_a_problem(server, status):
    assert status("gw health") == 0, server("gw health", check=False)
    server("systemctl stop gw-redis@shop.service")
    try:
        assert status("gw health") == 1
        assert "FAIL  gw-redis@shop.service" in server("gw health", check=False)
    finally:
        server("systemctl start gw-redis@shop.service")
