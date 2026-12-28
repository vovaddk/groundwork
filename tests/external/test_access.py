"""The network edge: TLS, SSH, the firewall and the protection against locking yourself out."""

from __future__ import annotations

import json
import socket
import ssl
import subprocess

import pytest
import requests

import lab
from conftest import BLOG, SHOP, WWW, eventually, ssh


def connects(port: int) -> bool:
    try:
        socket.create_connection((lab.address(lab.TARGET), port), timeout=1.5).close()
        return True
    except OSError:
        return False


def served_certificate(name: str) -> dict:
    context = ssl.create_default_context(cafile=str(lab.RUN / "root.pem"))
    with (
        socket.create_connection((name, 443), timeout=5) as raw,
        context.wrap_socket(raw, server_hostname=name) as stream,
    ):
        return stream.getpeercert()


@pytest.mark.parametrize("name", [BLOG, WWW, SHOP])
def test_certificate_is_issued_by_the_ca(name):
    names = {value for kind, value in served_certificate(name)["subjectAltName"] if kind == "DNS"}
    assert name in names


def test_http_and_alias_lead_to_the_main_address(visitor):
    first = visitor().get(f"http://{BLOG}/some/page?x=1", allow_redirects=False, timeout=10)
    assert (first.status_code, first.headers["Location"]) == (301, f"https://{BLOG}/some/page?x=1")
    alias = visitor().get(f"https://{WWW}/a", allow_redirects=False, timeout=10)
    assert (alias.status_code, alias.headers["Location"]) == (301, f"https://{BLOG}/a")


def test_unknown_names_get_no_answer():
    address = lab.address(lab.TARGET)
    with pytest.raises(requests.ConnectionError):
        requests.get(f"http://{address}/", headers={"Host": "other.example"}, timeout=5)
    with pytest.raises(ssl.SSLError):
        context = ssl._create_unverified_context()
        with socket.create_connection((address, 443), timeout=5) as raw:
            context.wrap_socket(raw, server_hostname="other.example")


def test_password_guessing_gets_an_address_banned(server, visitor):
    """Runs before the test that reboots the server: a fresh deployment must already watch."""
    log = "/var/log/groundwork/nginx/login.log"
    form = {"log": "admin-shop", "pwd": "wrong"}
    assert visitor().post(f"https://{SHOP}/wp-login.php", data=form, timeout=20).status_code == 200
    line = server(f"tail -n 1 {log}").strip()
    assert line.endswith("POST /wp-login.php 200"), line
    # The lab address is trusted. The same line from somebody else has to lead to a ban.
    guess = line.split()
    guess[1] = "198.51.100.7"
    server(
        "for i in $(seq 12); do"
        f' echo "$(date --iso-8601=seconds) {" ".join(guess[1:])}" >> {log}; done'
    )
    eventually(
        lambda: "198.51.100.7" in server("fail2ban-client status groundwork-login"),
        "the address is banned",
        30,
    )
    assert "198.51.100.7" in server("nft list ruleset")
    server("fail2ban-client unban 198.51.100.7")


def test_renewal_reaches_the_visitor(server):
    before = served_certificate(SHOP)["serialNumber"]
    # The same command and environment that certbot.timer uses, only forced.
    server(
        "REQUESTS_CA_BUNDLE=/etc/ssl/lab-acme.crt certbot renew --cert-name shop --force-renewal -q"
        " --no-random-sleep-on-renew"
    )
    eventually(lambda: served_certificate(SHOP)["serialNumber"] != before, "new certificate served")


def test_only_ssh_and_web_are_reachable(server):
    # Control: a program that listens on all addresses, as a forgotten service would.
    server("systemd-run --unit=forgotten --collect python3 -m http.server 8000 --bind 0.0.0.0")
    try:
        eventually(
            lambda: (
                "200" in server("curl -s -o /dev/null -w '%{http_code}' localhost:8000 || true")
            ),
            "the control service runs",
        )
        assert [p for p in (22, 80, 443) if not connects(p)] == []
        assert [p for p in (25, 3306, 6379, 8000, 8080, 9000, 11211) if connects(p)] == []
    finally:
        server("systemctl stop forgotten.service")


def test_password_login_is_refused():
    assert ssh().returncode == 0, "control: the key works"
    answer = ssh(
        "-o",
        "PreferredAuthentications=password,keyboard-interactive",
        "-o",
        "BatchMode=yes",
        key=False,
    )
    assert answer.returncode == 255
    assert "Permission denied (publickey)" in answer.stdout


def test_root_login_is_refused(server):
    key = (lab.RUN / "id_ed25519.pub").read_text().strip()
    server(f"mkdir -p -m 700 /root/.ssh; echo '{key}' > /root/.ssh/authorized_keys")
    try:
        assert ssh(user="root").returncode == 255
    finally:
        server("rm /root/.ssh/authorized_keys")


def test_users_of_sites_cannot_log_in(server):
    """Even with a key in place. A login without a shell would still allow port forwarding."""
    key = (lab.RUN / "id_ed25519.pub").read_text().strip()
    home = "/srv/sites/blog/.ssh"
    server(
        f"install -d -o gw-blog -g gw-blog -m 700 {home}; echo '{key}' > {home}/authorized_keys;"
        f"chown gw-blog:gw-blog {home}/authorized_keys; chmod 600 {home}/authorized_keys"
    )
    try:
        answer = ssh(user="gw-blog")
        # An accepted key would end with the exit code of nologin, which is 1.
        assert (answer.returncode, "Permission denied" in answer.stdout) == (255, True)
    finally:
        server(f"rm -r {home}")


def test_a_firewall_that_excludes_the_operator_undoes_itself(play, server):
    """The playbook is told a wrong SSH port. Without protection this ends at a provider's console."""
    before = server("cat /etc/nftables.conf")
    result = play(
        "site.yml",
        "-e",
        json.dumps({"groundwork_ssh_ports": [2222], "groundwork_confirm_seconds": 20}),
    )
    assert result.returncode != 0
    assert "would have locked you out" in result.stdout
    assert ssh().returncode == 0
    assert server("cat /etc/nftables.conf") == before
    assert "changed=0" in result.stdout or "failed=1" in result.stdout


def test_networks_without_the_operator_are_refused_before_any_change(play, server):
    before = server("cat /etc/nftables.conf")
    result = play("site.yml", "-e", json.dumps({"groundwork_ssh_networks": ["203.0.113.0/24"]}))
    assert result.returncode != 0
    assert "would lock you out" in result.stdout
    assert server("cat /etc/nftables.conf") == before


def test_a_reboot_undoes_an_unconfirmed_change(server):
    """The timer dies with a reboot, the bad file on the disk does not."""
    staged = "/etc/groundwork/staged/nftables.conf"
    server(
        f"cat /etc/nftables.conf > {staged};"
        f"sed -i 's/tcp dport {{ 22 }} accept/tcp dport {{ 2222 }} accept/' {staged};"
        "gw apply firewall --confirm 600"
    )
    assert ssh().returncode == 255, "control: the bad rules are active"
    subprocess.run(["incus", "restart", lab.TARGET], check=True, timeout=120)
    lab.wait_for_boot(lab.TARGET)
    lab.address(lab.TARGET)
    eventually(lambda: ssh().returncode == 0, "SSH works again after the reboot", 60)
    server(f"cat /etc/nftables.conf > {staged}")
    assert server("gw apply firewall").strip() == "unchanged", "the old rules count as applied"
    eventually(
        lambda: requests.get(f"https://{BLOG}/", verify=str(lab.RUN / "root.pem"), timeout=10).ok,
        "the sites are back after the reboot",
        60,
    )
