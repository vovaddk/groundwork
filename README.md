# groundwork

[![CI](https://github.com/vovaddk/groundwork/actions/workflows/ci.yml/badge.svg)](https://github.com/vovaddk/groundwork/actions/workflows/ci.yml)

Turns a clean Ubuntu or Debian server into hosting for several WordPress sites with one Ansible
command. Running it again changes nothing.

```sh
ansible-playbook -i inventory/production/hosts.yml site.yml --ask-vault-pass
```

It is built around four questions that a typical "WordPress server" playbook leaves open:

| Question | Answer here |
| --- | --- |
| One site gets hacked. What about the others? | They stay closed: separate user, PHP process, database login, Redis process and cache for every site. A test takes over one site and attacks its neighbour. |
| The backup runs every night. Does it work? | Once a week the server restores its own backup into a scratch database, counts every row and starts WordPress on it. |
| What if I lock myself out with a firewall rule? | The server undoes SSH and firewall changes by itself unless a brand-new connection gets through within 90 seconds. |
| The run died halfway. Now what? | Run it again. Configuration that was written but never loaded is found and loaded. |

## What you get

- **Access:** SSH with keys only, an nftables firewall, fail2ban, automatic security updates.
- **Web:** Nginx with HTTP/2, a page cache and certificates from Let's Encrypt or another ACME
  authority (without external account binding).
- **PHP:** 8.3, 8.4 and 8.5 next to each other, one PHP-FPM service with its own sandbox per site.
- **Data:** MariaDB without a network port, one Redis process per site.
- **WordPress:** installed with WP-CLI, events run by a systemd timer instead of visitors.
- **Backups:** restic, encrypted, on another server, with retention and restore drills.
- **`gw`:** a small command on the server for daily work, written in Python without dependencies.

Supported: Ubuntu 26.04 LTS, Ubuntu 24.04 LTS, Debian 13.

## Quick start

You need a server you can reach over SSH with a key, a second machine or a storage service for the
backups, and Python 3.13 or newer on your own computer (Linux, macOS or WSL).

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

cp -r inventory/example inventory/production
cd inventory/production/group_vars/all
mv vault.example.yml vault.yml
# Edit ../../hosts.yml, main.yml and vault.yml, then:
ansible-vault encrypt vault.yml
cd -

ansible-playbook -i inventory/production/hosts.yml site.yml --ask-vault-pass
```

`inventory/production` is ignored by Git. Every setting, with its default and an explanation, is in
[roles/config/defaults/main.yml](roles/config/defaults/main.yml). Mistakes in the inventory are
reported before anything on the server is touched.

## Daily work

| Task | Command |
| --- | --- |
| Check everything, inside and outside | `ansible-playbook -i ... verify.yml` |
| Change the PHP version of a site | edit `php:` in the inventory, run `site.yml` |
| Go back to the previous PHP at once | `gw php-rollback blog` on the server |
| Back up now | `gw backup blog` |
| Prove that the backup works | `gw drill blog` |
| Restore a site | `ansible-playbook -i ... restore.yml -e site=blog -e snapshot=latest` |
| Run WP-CLI as the site, never as root | `gw wp blog -- plugin list` |
| Take a site offline | set `state: absent` in the inventory, run `site.yml` |

`verify.yml` answers with one line per check:

![The state report of verify.yml after a deployment](docs/verify.png)

### Restoring

`gw restore` downloads the backup, closes the site with a maintenance page, saves the current state,
checks the backup in a scratch database and then swaps it in. The result names that safety backup,
so you can go forward again with `gw restore blog --snapshot ID`. `gw snapshots blog` lists all of
them. The database is checked while the site is closed, because a hacked site that still runs could
disturb the check. Expect that much downtime: one backup and one import, or two imports if the
database has views, triggers or routines.

If something fails before the site was changed, it opens again. After that point it stays closed,
because it may be half restored. Run `gw restore blog` again. Also after a crash it knows whether
the live database can still be the original one, and saves it first. If you want visitors back
without a restore, look at the site with `gw wp blog -- ...` and use `gw open blog`. It refuses
while the database is incomplete.

### Moving to a new server

Run `site.yml` with the same inventory on the new machine, then `gw restore blog
--no-safety-backup` for each site. Until you do, the new and still empty site is not backed up: it
would become the latest backup of the real one. `site.yml` reports that as an error at its end,
which is expected here. If you want to start over on purpose, run `gw backup blog --adopt`.

### Deleting a site for good

`state: absent` keeps the files, the database and the backups, because deleting data is a decision
for a person. These commands on the server are that decision:

```sh
rm -r /srv/sites/blog /etc/groundwork/tls/blog /etc/groundwork/php/blog /var/cache/nginx/groundwork/blog
rm -f /var/lib/groundwork/maintenance/blog /var/lib/groundwork/state/*-blog /var/lib/groundwork/state/*-blog.json
mariadb -e "DROP DATABASE wp_blog; DROP DATABASE IF EXISTS gw_prev_blog; DROP USER 'gw-blog'@'localhost'"
certbot delete --cert-name blog
gpasswd --delete www-data gw-blog; userdel gw-blog
```

The backups stay in the repository until you remove them with `restic forget`. A new site with the
same name needs `gw backup blog --adopt` once.

## How it works

### Sites are separated twice

Every site has its own Linux user. Its PHP-FPM is a separate service with a separate master
process, because pools of one master share the memory of OPcache. The systemd sandbox of that
service hides the directories of all other sites.

There is no database password to steal: MariaDB asks the kernel which Linux user is connected.
Redis is a process per site behind a socket in a private directory.

Nginx has to read every site, which makes it the way around all of this: a hacked site could create
a link to a file of its neighbour and ask Nginx for it. Links are therefore only followed when the
link and the file have the same owner.

Root has to work with files and data that a site controls, for example during a backup. A hacked
site could leave traps there, so the directory of a site belongs to root, and WP-CLI, database dumps
and all queries on the data of a site run with the rights of that site.

### Three layers keep private pages out of the cache

1. The request: visitors with a session or cart cookie, private paths and query strings skip it.
2. The answer: a page that sets a cookie or says `private` or `no-store` is not stored.
3. The site: publishing something empties the cache of that site.

A site cannot delete files of the cache. It creates a file named `purge`, a systemd path unit sees
it and does the work with the rights of Nginx.

### Changing PHP is a switch, not a restart

A site has two slots. The new version starts in the idle one and has to render the front page. Then
Nginx is pointed at it, running requests finish on the old one, and the old one stops. If the new
version fails, visitors never see it. Nginx before 1.27.4 (Ubuntu 24.04 and Debian 13) may close an
idle connection just when a browser reuses it. Browsers repeat such a request by themselves.

`gw php-rollback` starts the previous version the same way.

### Applying configuration

`gw apply` replaces Ansible handlers, which are forgotten when a run dies between "file written" and
"service reloaded". It compares the files with the state that was last really loaded, validates them,
reloads the service and checks that it came up. If any step fails, the last good files come back and
the refused ones are kept in `/var/lib/groundwork/rejected` for you to look at.

SSH and firewall changes go through the same command with a time limit. A reboot in that window
undoes them too.

## Tests

![Attacks from one site on its neighbour, all refused](docs/isolation.png)

`tests/unit` covers the decisions of `gw`: what counts as changed, when a failed step is undone, when
a backup or a restore is refused. It needs Linux and nothing else:

```sh
pip install -r requirements-dev.txt
pytest
```

`tests/external` looks at a real server from the outside, over SSH, HTTPS and DNS names. The lab for
it consists of two systemd containers (Incus), one as the server and one as the backup storage, and
of [Pebble](https://github.com/letsencrypt/pebble), the ACME test server of Let's Encrypt. Use a
machine that you can throw away, because the setup installs Incus and changes `/etc/hosts`:

```sh
sudo tests/lab/setup.sh
export LAB="/opt/groundwork-venv/bin/python tests/lab/lab.py"
sudo $LAB up debian-13          # or ubuntu-24.04, ubuntu-26.04
sudo $LAB play site.yml
sudo /opt/groundwork-venv/bin/pytest tests/external
sudo $LAB down
```

CI does the same for all three systems on every push to `main` and every pull request, with a
second run that must change nothing.

### What has been verified

As of December 2026, on two local containers per system, with Pebble as the certificate authority:

| | Ubuntu 26.04 | Debian 13 | Ubuntu 24.04 |
| --- | --- | --- | --- |
| Clean installation | earlier version | earlier version | not yet |
| Second run changes nothing | earlier version | not yet | not yet |
| State check, isolation, access, PHP change, interrupted run | earlier version | yes | not yet |
| Page cache | earlier version | 9 of 11 tests, the other two were corrected since | not yet |
| Backup, drill, restore | earlier version | 13 of 17 tests, the others have not run | not yet |
| Restore killed while it saves the current state | not yet | yes | not yet |
| Restore killed later, or blocked by a hacked site | not yet | not yet | not yet |

The workflow in `.github/workflows` has not run on GitHub yet, and no certificate was requested from
the real Let's Encrypt.

## Limits

- If the very first installation of a site is interrupted, the next run empties its database and
  starts over. Import your own content only after `site.yml` has finished once.
- One server. No load balancing, no database replica.
- The server can delete its own backups, because it also cleans up old ones. Against an attacker
  with root rights, use append-only storage and set `groundwork_backup_prune: false`.
- A hacked site can make its own backups and drills fail. That is logged, and sent to
  `groundwork_alert_webhook` if you set one. Older backups are not affected.
- Backups run at night, so up to a day of changes can be lost. Change `groundwork_backup_schedule`
  if that is too much.
- Sites on one server still share the kernel, the processor and the disk.
- No mail server. WordPress needs an SMTP plugin to send mail.
- `--check` does not show a full preview: commands of `gw` are skipped in that mode.
- Port 80 has to be reachable from the internet, certificates use the HTTP-01 challenge.

## License

[MIT](LICENSE). WordPress, WooCommerce, Ansible, Let's Encrypt and other names belong to their
owners. This project is not affiliated with them.
