"""Cases from before the rename to Kaiken live in .gotiq/. They stay private and are never hidden."""

import pytest

from kaiken.errors import HarnessError
from kaiken.filesafety import walk_project_files
from kaiken.service import Harness


def test_cases_from_before_the_rename_are_neither_hidden_nor_readable(tmp_path):
    old = tmp_path / ".gotiq"
    old.mkdir()
    (old / "config.json").write_text("{}", encoding="utf-8")
    with pytest.raises(HarnessError, match=r"Rename that folder to \.kaiken"):
        Harness(tmp_path).init()
    assert not (tmp_path / ".kaiken").exists()
    assert walk_project_files(tmp_path, tmp_path) == []
