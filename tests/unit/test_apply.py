"""`gw apply` against real files, with small shell commands in place of real services."""

import json
import subprocess

import pytest

from gw import apply, common
from gw.common import GwError


@pytest.fixture
def service(root, monkeypatch):
    """A "service" that remembers what it last loaded and refuses files containing "bad"."""
    config = root / "conf"
    config.mkdir()
    (config / "main.conf").write_text("one")
    loaded = root / "loaded"

    def define(**changes):
        definition = {
            "paths": [str(config)],
            "validate": ["sh", "-c", f"! grep -rq bad {config}"],
            "reload": ["sh", "-c", f"cat {config}/* > {loaded}"],
            **changes,
        }
        (common.ETC / "services" / "demo.json").write_text(json.dumps(definition))

    define()
    real_popen = subprocess.Popen
    calls = []

    def fake_popen(args, **options):
        if args[0] in ("systemctl", "systemd-run"):
            calls.append(args)
            args = ["true"]
        return real_popen(args, **options)

    monkeypatch.setattr(common.subprocess, "Popen", fake_popen)
    # Archives are unpacked to /, and the scratch paths are absolute, so nothing else is touched.
    service = type("Demo", (), {})()
    service.config, service.loaded, service.define, service.calls = config, loaded, define, calls
    return service


def test_second_apply_does_nothing(service):
    assert apply.apply("demo") is True
    service.loaded.unlink()
    assert apply.apply("demo") is False
    assert not service.loaded.exists()


def test_a_change_that_was_written_but_never_loaded_is_found(service):
    apply.apply("demo")
    (service.config / "main.conf").write_text("two")  # and here the run died
    assert apply.apply("demo") is True
    assert service.loaded.read_text() == "two"


def test_invalid_files_are_replaced_by_the_last_good_ones(service):
    apply.apply("demo")
    (service.config / "main.conf").write_text("bad")
    (service.config / "extra.conf").write_text("x")
    with pytest.raises(GwError, match="invalid and was not loaded"):
        apply.apply("demo")
    assert [path.name for path in service.config.iterdir()] == ["main.conf"]
    assert (service.config / "main.conf").read_text() == "one"
    assert service.loaded.read_text() == "one"
    rejected = common.LIB / "rejected" / "demo" / str(service.config).lstrip("/")
    assert (rejected / "main.conf").read_text() == "bad"
    assert apply.apply("demo") is False


def test_first_change_can_be_undone_thanks_to_the_baseline(service):
    assert apply.baseline("demo") is True
    (service.config / "main.conf").write_text("bad")
    assert apply.baseline("demo") is False, "a second baseline must not store the new files"
    with pytest.raises(GwError):
        apply.apply("demo")
    assert (service.config / "main.conf").read_text() == "one"


def test_a_service_that_dies_gets_its_old_files_back(service, monkeypatch):
    apply.apply("demo")
    monkeypatch.setattr(apply.time, "sleep", lambda _: None)
    service.define(check=["grep", "-q", "one", str(service.loaded)])
    (service.config / "main.conf").write_text("two")
    with pytest.raises(GwError, match="the old one was restored"):
        apply.apply("demo")
    assert service.loaded.read_text() == "one"


def test_unconfirmed_change_is_reverted(service):
    apply.apply("demo")
    (service.config / "main.conf").write_text("two")
    assert apply.apply("demo", confirm_seconds=30) is True
    assert any(call[0] == "systemd-run" for call in service.calls)
    assert service.loaded.read_text() == "two"
    assert apply.revert("demo") is True
    assert service.loaded.read_text() == "one"
    with pytest.raises(GwError, match="already been reverted"):
        apply.confirm("demo")


def test_confirmed_change_stays(service):
    apply.apply("demo")
    (service.config / "main.conf").write_text("two")
    apply.apply("demo", confirm_seconds=30)
    apply.confirm("demo")
    assert apply.revert("demo") is False
    assert apply.apply("demo") is False
    assert service.loaded.read_text() == "two"


def test_unconfirmed_change_is_not_mistaken_for_an_applied_one(service):
    (service.config / "main.conf").write_text("two")
    apply.apply("demo", confirm_seconds=30)
    assert apply.apply("demo", confirm_seconds=30) is True


def test_boot_restores_unconfirmed_files(service):
    apply.apply("demo")
    (service.config / "main.conf").write_text("two")
    apply.apply("demo", confirm_seconds=30)
    assert apply.revert_all_pending() is True
    assert (service.config / "main.conf").read_text() == "one"
    assert apply.revert_all_pending() is False


def test_staged_files_arrive_after_the_way_back_is_prepared(service, root, monkeypatch):
    staged, live = root / "staged.conf", service.config / "main.conf"
    staged.write_text("two")
    service.define(staged={str(staged): str(live)})
    seen = []
    arm = apply._arm
    monkeypatch.setattr(apply, "_arm", lambda *args: (seen.append(live.read_text()), arm(*args))[1])
    assert apply.apply("demo", confirm_seconds=30) is True
    assert seen == ["one"], "the live file is still the old one when the timer starts"
    assert live.read_text() == "two"
    assert apply.revert("demo") is True
    assert (live.read_text(), service.loaded.read_text()) == ("one", "one")


def test_a_failing_undo_keeps_the_marker_for_the_next_boot(service, monkeypatch):
    apply.apply("demo")
    monkeypatch.setattr(apply.time, "sleep", lambda _: None)
    service.define(undo=["false"])
    (service.config / "main.conf").write_text("two")
    apply.apply("demo", confirm_seconds=30)
    with pytest.raises(GwError, match="does not load"):
        apply.revert("demo")
    assert (common.LIB / "pending" / "demo.json").exists()
    assert (service.config / "main.conf").read_text() == "one"
    assert apply.revert_all_pending() is True
    assert not (common.LIB / "pending" / "demo.json").exists()


def test_watched_files_trigger_a_reload_but_are_not_rolled_back(service, root):
    unit = root / "unit"
    unit.write_text("1")
    service.define(watch=[str(unit)])
    apply.apply("demo")
    assert apply.apply("demo") is False
    unit.write_text("2")
    (service.config / "main.conf").write_text("bad")
    with pytest.raises(GwError):
        apply.apply("demo")
    assert unit.read_text() == "2"
    assert apply.apply("demo") is True


@pytest.mark.parametrize("change", ["mode", "link", "new file"])
def test_fingerprint_sees_more_than_contents(service, change):
    link = service.config / "link"
    link.symlink_to("a")
    before = apply.fingerprint(apply.load("demo"))
    if change == "mode":
        (service.config / "main.conf").chmod(0o600)
    elif change == "link":
        link.unlink()
        link.symlink_to("b")
    else:
        (service.config / "empty").touch()
    assert apply.fingerprint(apply.load("demo")) != before
