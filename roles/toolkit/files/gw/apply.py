"""Apply configuration the way a careful operator would.

Ansible handlers are lost when a run dies halfway: the file is already on disk, the next run
sees nothing to change, and the service keeps its old configuration. `gw apply` compares the
files with the last state that was really applied, so an interrupted run heals itself.

A bad configuration is never left on disk either. The running service would survive it, but the
next reboot would not.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import stat
import tarfile
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from . import common
from .common import GwError, run, write_atomic


@dataclass(frozen=True)
class Service:
    name: str
    paths: tuple[Path, ...]
    validate: tuple[str, ...]
    reload: tuple[str, ...]
    check: tuple[str, ...]
    # Loads the old files after an unconfirmed change. The same as reload unless set.
    undo: tuple[str, ...]
    # Files that matter for the service but are not rolled back with it.
    watch: tuple[Path, ...]
    # New files waiting outside the live configuration: {staged file: live file}.
    staged: tuple[tuple[Path, Path], ...]

    @property
    def good(self) -> Path:
        return common.LIB / "good" / f"{self.name}.tar"

    @property
    def stamp(self) -> Path:
        return common.LIB / "applied" / self.name

    @property
    def pending(self) -> Path:
        return common.LIB / "pending" / f"{self.name}.json"

    @property
    def timer(self) -> str:
        return f"gw-revert-{self.name}"


def load(name: str) -> Service:
    data = common.read_json(common.ETC / "services" / f"{name}.json")
    return Service(
        name=name,
        paths=tuple(Path(path) for path in data["paths"]),
        validate=tuple(data.get("validate", ())),
        reload=tuple(data["reload"]),
        check=tuple(data.get("check", ())),
        undo=tuple(data.get("undo", data["reload"])),
        watch=tuple(Path(path) for path in data.get("watch", ())),
        staged=tuple((Path(new), Path(live)) for new, live in data.get("staged", {}).items()),
    )


def _walk(paths: tuple[Path, ...]) -> list[Path]:
    found: list[Path] = []
    for path in paths:
        if path.is_symlink() or path.is_file():
            found.append(path)
        elif path.is_dir():
            found.append(path)
            for directory, subdirectories, files in os.walk(path):
                found.extend(Path(directory) / name for name in (*subdirectories, *files))
    return sorted(set(found))


def fingerprint(service: Service) -> str:
    """Hash names, modes and contents. Symlinks count by their target, not by what it holds."""
    digest = hashlib.sha256()
    for path in _walk((*service.paths, *service.watch)):
        info = path.lstat()
        digest.update(f"{path}\0{info.st_mode:o}\0{info.st_uid}:{info.st_gid}\0".encode())
        if stat.S_ISLNK(info.st_mode):
            digest.update(os.readlink(path).encode())
        elif stat.S_ISREG(info.st_mode):
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    # A changed reload or validation command is a change of the service as well.
    digest.update(json.dumps([service.validate, service.reload]).encode())
    return digest.hexdigest()


def save_good(service: Service) -> None:
    service.good.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for path in _walk(service.paths):
            archive.add(path, arcname=str(path).lstrip("/"), recursive=False)
    temporary = service.good.with_suffix(".tmp")
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as stream:
        stream.write(buffer.getvalue())
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, service.good)


def restore_good(service: Service) -> None:
    """Put the last good files back. They are unpacked first, then swapped in by rename."""
    if not service.good.exists():
        raise GwError(f"no known good configuration stored for {service.name}")
    with tarfile.open(service.good) as archive:
        for path in service.paths:
            name = str(path).lstrip("/")
            members = [
                member
                for member in archive.getmembers()
                if member.name == name or member.name.startswith(name + "/")
            ]
            workspace = Path(tempfile.mkdtemp(dir=path.parent, prefix=".gw-restore-"))
            try:
                # The archive was written by this program into a root-only directory.
                archive.extractall(workspace, members=members, filter="fully_trusted")
                with common.uninterrupted():
                    if path.exists() or path.is_symlink():
                        path.rename(workspace / "old")
                    if members:
                        (workspace / name).rename(path)
            finally:
                shutil.rmtree(workspace, ignore_errors=True)


def _keep_rejected(service: Service) -> Path:
    """Keep the refused files, so the operator can see what was wrong with them."""
    target = common.LIB / "rejected" / service.name
    shutil.rmtree(target, ignore_errors=True)
    target.mkdir(parents=True, mode=0o700)
    for path in service.paths:
        destination = target / str(path).lstrip("/")
        destination.parent.mkdir(parents=True, exist_ok=True)
        if path.is_dir() and not path.is_symlink():
            shutil.copytree(path, destination, symlinks=True)
        elif path.exists() or path.is_symlink():
            shutil.copy2(path, destination, follow_symlinks=False)
    return target


def _healthy(service: Service, attempts: int = 20) -> bool:
    if not service.check:
        return True
    for attempt in range(attempts):
        if run(service.check, check=False).returncode == 0:
            return True
        if attempt < attempts - 1:
            time.sleep(0.5)
    return False


def baseline(name: str) -> bool:
    """Remember the configuration as it was before groundwork touched it."""
    service = load(name)
    with common.lock(f"apply-{name}"):
        if service.good.exists():
            return False
        save_good(service)
        return True


def apply(name: str, confirm_seconds: int = 0) -> bool:
    """Validate and load the configuration. Returns False when there was nothing to do.

    With confirm_seconds the change is provisional: unless `gw confirm` arrives in time, the
    server goes back to the last good configuration by itself.
    """
    service = load(name)
    with common.lock(f"apply-{name}"):
        staged = [(new, live) for new, live in service.staged if _differs(new, live)]
        applied = service.stamp.read_text().strip() if service.stamp.exists() else ""
        if (
            not staged
            and fingerprint(service) == applied
            and not service.pending.exists()
            and _healthy(service, attempts=1)
        ):
            return False

        if confirm_seconds:
            if not service.good.exists():
                save_good(service)
            # From here on the server finds its way back alone: by the timer, or after a reboot
            # by the marker. That is why the new files are not on their final place before.
            _arm(service, confirm_seconds)
        for new, live in staged:
            write_atomic(live, new.read_text(encoding="utf-8"), stat.S_IMODE(new.stat().st_mode))

        if service.validate:
            verdict = run(service.validate, check=False)
            if verdict.returncode != 0:
                rejected = _keep_rejected(service)
                restored = "there was no earlier configuration to go back to"
                if service.good.exists():
                    restore_good(service)
                    restored = "the last good configuration is back in place"
                _disarm(service)
                raise GwError(
                    f"{name}: the new configuration is invalid and was not loaded; {restored}. "
                    f"The refused files are in {rejected}.\n"
                    f"{(verdict.stderr or verdict.stdout).strip()}"
                )

        loaded = run(service.reload, check=False)
        if loaded.returncode != 0 or not _healthy(service):
            rejected = _keep_rejected(service)
            detail = (loaded.stderr or loaded.stdout or "the service did not come up").strip()
            if service.good.exists():
                restore_good(service)
                run(service.undo, check=False)
            _disarm(service)
            raise GwError(
                f"{name}: the service refused the new configuration, the old one was restored. "
                f"The refused files are in {rejected}.\n{detail}"
            )

        if not confirm_seconds:
            _disarm(service)
            _accept(service, fingerprint(service))
        return True


def _differs(new: Path, live: Path) -> bool:
    if not live.exists() or live.read_bytes() != new.read_bytes():
        return True
    return stat.S_IMODE(live.stat().st_mode) != stat.S_IMODE(new.stat().st_mode)


def _accept(service: Service, current: str) -> None:
    save_good(service)
    # The stamp is written last: dying before this line only means the work is repeated.
    write_atomic(service.stamp, current + "\n", 0o600)


def _arm(service: Service, seconds: int) -> None:
    run(["systemctl", "stop", f"{service.timer}.timer"], check=False)
    write_atomic(service.pending, json.dumps({"seconds": seconds}), 0o600)
    run(
        [
            "systemd-run",
            f"--unit={service.timer}",
            f"--on-active={seconds}",
            "--timer-property=AccuracySec=1s",
            "--collect",
            "/usr/local/sbin/gw",
            "revert",
            service.name,
        ]
    )


def _disarm(service: Service) -> None:
    run(["systemctl", "stop", f"{service.timer}.timer"], check=False)
    service.pending.unlink(missing_ok=True)


def confirm(name: str) -> bool:
    service = load(name)
    with common.lock(f"apply-{name}"):
        if not service.pending.exists():
            raise GwError(f"{name}: nothing to confirm, the change has already been reverted")
        _disarm(service)
        _accept(service, fingerprint(service))
        return True


def revert(name: str) -> bool:
    """Go back to the last good configuration if a provisional change was not confirmed."""
    service = load(name)
    with common.lock(f"apply-{name}"):
        if not service.pending.exists():
            return False
        restore_good(service)
        for attempt in range(5):
            result = run(service.undo, check=False)
            if result.returncode == 0:
                break
            if attempt == 4:
                # The marker stays, so the next boot tries again.
                raise GwError(f"{name}: the old configuration does not load: {result.stderr}")
            time.sleep(1)
        _after_revert(service)
        return True


def revert_all_pending() -> bool:
    """Run at boot. Transient timers do not survive a reboot, unconfirmed files on disk do."""
    changed = False
    for marker in sorted((common.LIB / "pending").glob("*.json")):
        service = load(marker.stem)
        restore_good(service)
        _after_revert(service)
        changed = True
    return changed


def _after_revert(service: Service) -> None:
    if service.stamp.exists():
        # The old files are the ones that run now.
        write_atomic(service.stamp, fingerprint(service) + "\n", 0o600)
    service.pending.unlink(missing_ok=True)
