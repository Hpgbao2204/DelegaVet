"""Every module compiles (cluster jobs fail late on a syntax error, so catch it here)."""

from __future__ import annotations

import py_compile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FILES = sorted(p for d in ("delegavet", "collect", "pipeline", "baselines", "experiments") for p in (ROOT / d).glob("*.py"))


@pytest.mark.parametrize("path", FILES, ids=lambda p: str(p.relative_to(ROOT)))
def test_compiles(path):
    py_compile.compile(str(path), doraise=True)
