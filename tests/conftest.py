import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shoten_check import scan  # noqa: E402


@pytest.fixture
def check(tmp_path):
    """check({path: text or bytes}) -> findings, with every file treated as committed."""
    def run(files, tracked=True, **options):
        for name, body in files.items():
            target = tmp_path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(body if isinstance(body, bytes) else body.encode("utf-8"))
        return scan(tmp_path, tracked=tracked, **options)
    return run
