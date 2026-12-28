"""Obtain certificates and point Nginx at them.

A site starts with a self-signed placeholder, so Nginx can load the final virtual host before a
certificate exists. The virtual host never changes, only the symlinks it reads do.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from . import apply, common
from .common import GwError, Site, run

LETSENCRYPT = Path("/etc/letsencrypt/live")


def directory(site: Site) -> Path:
    return common.ETC / "tls" / site.name


def parse_names(text: str) -> set[str]:
    """Read the DNS names from `openssl x509 -ext subjectAltName`."""
    return {name.lower() for name in re.findall(r"DNS:([^\s,]+)", text)}


def certificate_names(path: Path) -> set[str]:
    if not path.exists():
        return set()
    result = run(
        ["openssl", "x509", "-in", str(path), "-noout", "-ext", "subjectAltName"], check=False
    )
    return parse_names(result.stdout) if result.returncode == 0 else set()


def expires_within(path: Path, seconds: int) -> bool:
    args = ["openssl", "x509", "-in", str(path), "-noout", "-checkend", str(seconds)]
    return run(args, check=False).returncode != 0


def issued_by(site: Site) -> str | None:
    """The ACME server that certbot used for this certificate."""
    try:
        text = (LETSENCRYPT.parent / "renewal" / f"{site.name}.conf").read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    match = re.search(r"^server\s*=\s*(\S+)", text, re.MULTILINE)
    return match.group(1) if match else None


def _link(site: Site, certificate: Path, key: Path) -> bool:
    changed = False
    for name, target in (("fullchain.pem", certificate), ("privkey.pem", key)):
        link = directory(site) / name
        if link.is_symlink() and os.readlink(link) == str(target):
            continue
        temporary = link.with_suffix(".new")
        temporary.unlink(missing_ok=True)
        temporary.symlink_to(target)
        os.replace(temporary, link)
        changed = True
    return changed


def placeholder(name: str) -> bool:
    """Create the self-signed certificate used until, or instead of, a real one."""
    site = common.load_site(name)
    base = directory(site)
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    certificate, key = base / "placeholder.crt", base / "placeholder.key"
    changed = False
    if certificate_names(certificate) != set(site.domains) or expires_within(certificate, 86400):
        names = ",".join(f"DNS:{domain}" for domain in site.domains)
        run(
            [
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:prime256v1", "-nodes", "-days", "825",
                "-subj", "/CN=groundwork placeholder", "-addext", f"subjectAltName={names}",
                "-keyout", str(key), "-out", str(certificate),
            ],
            umask=0o077,
        )  # fmt: skip
        changed = True
    if not (base / "fullchain.pem").exists():
        changed |= _link(site, certificate, key)
    return changed


def issue(name: str) -> bool:
    site = common.load_site(name)
    base = directory(site)
    with common.lock("certbot"):
        if site.tls == "selfsigned":
            changed = _link(site, base / "placeholder.crt", base / "placeholder.key")
            return apply.apply("nginx") or changed

        settings = common.read_json(common.ETC / "acme.json")
        live = LETSENCRYPT / site.name
        # Renewal is the job of certbot.timer. Here only a missing certificate or a changed
        # list of domains matters.
        requested = False
        moved = issued_by(site) not in (None, settings["directory"])
        if moved or certificate_names(live / "cert.pem") != set(site.domains):
            if not settings.get("agree_tos"):
                raise GwError("set groundwork_acme_agree_tos to true to accept the CA's terms")
            args = [
                "certbot", "certonly", "--non-interactive", "--agree-tos",
                "--email", settings["email"], "--server", settings["directory"],
                "--webroot", "--webroot-path", "/var/lib/groundwork/acme",
                "--cert-name", site.name, "--renew-with-new-domains",
            ]  # fmt: skip
            if moved:
                # From the staging to the real authority, for example.
                args.append("--force-renewal")
            for domain in site.domains:
                args += ["--domain", domain]
            environment = dict(os.environ)
            if settings.get("ca_bundle"):
                environment["REQUESTS_CA_BUNDLE"] = settings["ca_bundle"]
            run(args, env=environment)
            requested = True
        linked = _link(site, live / "fullchain.pem", live / "privkey.pem")
        changed = apply.apply("nginx")
        # The link can stay the same while the certificate behind it is new.
        current = hashlib.sha256((base / "fullchain.pem").read_bytes()).hexdigest()
        if common.read_state(f"cert-{name}").get("loaded") != current:
            run(["systemctl", "reload", "nginx"])
            common.write_state(f"cert-{name}", {"loaded": current})
        return changed or requested or linked
