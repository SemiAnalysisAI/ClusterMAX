import importlib
import importlib.metadata

import pytest

import cmax
from cmax._version import __version__ as SOURCE


@pytest.mark.parametrize(
    ("installed", "expected"),
    [(f"{SOURCE}+build.1", f"{SOURCE}+build.1"), ("9.9.9", SOURCE), (None, SOURCE)],
)
def test_version_uses_matching_installed_metadata(monkeypatch, installed, expected):
    def fake(name):
        if installed is None:
            raise importlib.metadata.PackageNotFoundError(name)
        return installed

    monkeypatch.setattr(importlib.metadata, "version", fake)
    try:
        assert importlib.reload(cmax).__version__ == expected
    finally:
        monkeypatch.undo()
        importlib.reload(cmax)
