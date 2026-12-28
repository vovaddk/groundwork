"""One hacked site must not reach another.

The attacker owns "blog" and wants the files, the database and the cache of "shop". Every attempt
is also made against the attacker's own site. Those must succeed, otherwise a typo in a path would
look like good protection.
"""

from __future__ import annotations

import json
import subprocess

import pytest

import lab
from conftest import BLOG, FIXTURES, SHOP, push

SCRIPT = "/srv/sites/blog/public/attack.php"


def attempts(site: str) -> dict:
    root = f"/srv/sites/{site}"
    return {
        "read configuration": ["read", f"{root}/wp-config.php"],
        "read code": ["read", f"{root}/public/wp-includes/version.php"],
        "list files": ["list", f"{root}/public"],
        "write a file": ["write", f"{root}/public/wp-content/attacked.txt"],
        "ask for a purge": ["write", f"{root}/signal/purge"],
        "use the database": ["database", [f"gw-{site}", f"wp_{site}"]],
        "use the database as itself": ["database", ["gw-blog", f"wp_{site}"]],
        "use Redis": ["redis", f"/run/gw-redis/{site}/redis.sock"],
        "use the PHP pool": ["socket", f"/run/gw-php/{site}/{live_slot(site)}.sock"],
    }


def live_slot(site: str) -> str:
    text = lab.inside(lab.TARGET, f"cat /etc/nginx/groundwork/upstreams/{site}.conf")
    return text.split(f"/run/gw-php/{site}/")[1][0]


SECRETS = {
    "backup password": ["read", "/etc/groundwork/secrets/restic_password"],
    "backup key": ["read", "/etc/groundwork/secrets/backup_ed25519"],
    "TLS key": ["read", "/etc/groundwork/tls/shop/privkey.pem"],
    "site registry": ["list", "/etc/groundwork/sites"],
    "pool of the other site": ["list", "/etc/groundwork/php/shop"],
    "page cache of the other site": ["list", "/var/cache/nginx/groundwork/shop"],
    "access log of the other site": ["read", "/var/log/groundwork/nginx/shop.access.log"],
    "good configurations": ["list", "/var/lib/groundwork/good"],
    "password hashes": ["read", "/etc/shadow"],
    "environment of other processes": ["environ", ""],
    "system tables": ["database", ["root", "mysql"]],
    "cron directory": ["write", "/etc/cron.d/attacked"],
}


@pytest.fixture(scope="module", autouse=True)
def hacked_site():
    push(FIXTURES / "attack.php", SCRIPT, "gw-blog")
    yield
    lab.inside(
        lab.TARGET,
        f"rm -f {SCRIPT} /srv/sites/blog/public/wp-content/attacked.txt /srv/sites/blog/public/*.txt",
    )


@pytest.fixture(params=["through the website", "as the Linux user, without the sandbox"])
def attack(request, visitor):
    """The second way proves that plain permissions hold when the systemd sandbox is gone."""

    def through_http(plan: dict) -> dict:
        answer = visitor().post(f"https://{BLOG}/attack.php", json=plan, timeout=60)
        assert answer.status_code == 200, answer.text
        return answer.json()

    def through_user(plan: dict) -> dict:
        result = subprocess.run(
            [
                "incus", "exec", lab.TARGET, "--", "setpriv", "--reuid=gw-blog", "--regid=gw-blog",
                "--init-groups", "/usr/bin/php8.4", SCRIPT,
            ],
            input=json.dumps(plan), text=True, capture_output=True, check=True, timeout=60,
        )  # fmt: skip
        return json.loads(result.stdout)

    return through_http if request.param == "through the website" else through_user


def test_attacks_on_the_own_site_work(attack):
    """Control for the next test."""
    results = attack(attempts("blog"))
    assert [name for name, outcome in results.items() if not outcome] == []


def test_attacks_on_the_other_site_fail(attack):
    results = attack(attempts("shop"))
    assert {name: outcome for name, outcome in results.items() if outcome} == {}


def test_secrets_of_the_server_stay_secret(attack):
    results = attack(SECRETS)
    assert {name: outcome for name, outcome in results.items() if outcome} == {}


def test_nginx_does_not_follow_links_to_other_sites(attack, visitor, server):
    """Nginx can read every site, so a link is the classic way around the permissions."""
    public = "/srv/sites/blog/public"
    server(
        "echo shop-secret > /srv/sites/shop/public/secret.txt; chown gw-shop:gw-shop /srv/sites/shop/public/secret.txt"
    )
    server(
        "echo blog-text > /srv/sites/blog/public/own.txt; chown gw-blog:gw-blog /srv/sites/blog/public/own.txt"
    )
    try:
        made = attack(
            {
                "own": ["symlink", [f"{public}/own.txt", f"{public}/link-own.txt"]],
                "file": [
                    "symlink",
                    ["/srv/sites/shop/public/secret.txt", f"{public}/link-file.txt"],
                ],
                "directory": ["symlink", ["/srv/sites/shop/public", f"{public}/link-directory"]],
                "system": ["symlink", ["/etc/passwd", f"{public}/link-system.txt"]],
            }
        )
        assert all(made.values()), made
        browser = visitor()
        assert "shop-secret" in browser.get(f"https://{SHOP}/secret.txt", timeout=10).text, (
            "control"
        )
        assert "blog-text" in browser.get(f"https://{BLOG}/link-own.txt", timeout=10).text, (
            "control"
        )
        for path in ("link-file.txt", "link-directory/secret.txt", "link-system.txt"):
            answer = browser.get(f"https://{BLOG}/{path}", timeout=10)
            assert answer.status_code in (403, 404), path
            assert "shop-secret" not in answer.text and "root:" not in answer.text
    finally:
        server("rm -f /srv/sites/shop/public/secret.txt /srv/sites/blog/public/link-*")


def test_a_site_cannot_replace_the_directories_that_root_works_in(attack, server):
    """Root creates files, restores backups and empties caches there. A link would redirect it."""
    root = "/srv/sites/blog"
    server(f"install -o gw-blog -g gw-blog -m 0640 /dev/null {root}/public/own.txt")
    results = attack(
        {
            "own file": ["rename", [f"{root}/public/own.txt", f"{root}/public/moved.txt"]],
            "public": ["rename", [f"{root}/public", f"{root}/public-old"]],
            "signal": ["rename", [f"{root}/signal", f"{root}/signal-old"]],
            "configuration": ["rename", [f"{root}/wp-config.php", f"{root}/wp-config-old.php"]],
            "rights of the configuration": ["chmod", f"{root}/wp-config.php"],
            "SSH keys": ["mkdir", f"{root}/.ssh"],
            "restore directory": ["symlink", ["/etc", f"{root}/incoming"]],
        }
    )
    server(f"rm {root}/public/own.txt")
    assert results.pop("own file"), "control"
    assert {name: outcome for name, outcome in results.items() if outcome} == {}


def test_compiled_code_is_not_shared(visitor):
    """With one PHP master for all sites, OPcache memory would be common to all of them."""
    visitor().get(f"https://{SHOP}/?warm=1", timeout=20)
    plan = {"own": ["opcache", "/srv/sites/blog/"], "other": ["opcache", "/srv/sites/shop/"]}
    visitor().get(f"https://{BLOG}/?warm=1", timeout=20)
    results = visitor().post(f"https://{BLOG}/attack.php", json=plan, timeout=20).json()
    assert results["own"], "control: OPcache is on and holds the own code"
    assert results["other"] == []


def test_nothing_but_nginx_runs_with_access_to_all_sites(server):
    names = set(server("ps -u www-data -o comm= | sort -u").split())
    # The rest are the steps of the purge script.
    assert names <= {"nginx", "purge", "sh", "rm", "mv", "find", "sleep"}, names


def test_php_does_not_run_from_uploads(server, visitor):
    server(
        "install -d -o gw-blog -g gw-blog /srv/sites/blog/public/wp-content/uploads;"
        "echo '<?php echo 6*7;' > /srv/sites/blog/public/wp-content/uploads/shell.php;"
        "chown gw-blog:gw-blog /srv/sites/blog/public/wp-content/uploads/shell.php"
    )
    answer = visitor().get(f"https://{BLOG}/wp-content/uploads/shell.php", timeout=10)
    server("rm /srv/sites/blog/public/wp-content/uploads/shell.php")
    assert answer.status_code == 403
