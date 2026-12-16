"""Settings shared by every test."""

import pytest


@pytest.fixture(autouse=True)
def private_folders(tmp_path_factory, monkeypatch):
    """Vigie's settings and data go to folders of the test run, never to the user's own.

    The app reads its settings (language, guided tour seen) and a brand pack from these
    folders: a developer's own settings must not change what a test sees.
    """
    root = tmp_path_factory.mktemp("vigie-folders")
    monkeypatch.setenv("VIGIE_CONFIG_DIR", str(root / "config"))
    monkeypatch.setenv("VIGIE_DATA_DIR", str(root / "data"))
    monkeypatch.delenv("VIGIE_PACK", raising=False)
