import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "roles" / "toolkit" / "files"))


@pytest.fixture
def root(tmp_path, monkeypatch):
    """Point the tools at a scratch directory instead of the real system."""
    from gw import common

    monkeypatch.setattr(common, "ETC", tmp_path / "etc" / "groundwork")
    monkeypatch.setattr(common, "LIB", tmp_path / "var" / "lib" / "groundwork")
    for name in ("services", "sites"):
        (common.ETC / name).mkdir(parents=True)
    common.LIB.mkdir(parents=True)
    return tmp_path
