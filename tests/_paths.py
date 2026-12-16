# SPDX-License-Identifier: MIT
"""Make python/ importable from tests and expose repository paths."""

from pathlib import Path
import sys

_PYTHON = str(Path(__file__).resolve().parent.parent / "python")
if _PYTHON not in sys.path:
    sys.path.insert(0, _PYTHON)

from paths import (  # noqa: E402, F401
    DOCS_DIR,
    FIXTURES_DIR,
    GUESTS_DIR,
    PROFILES_DIR,
    PYTHON_DIR,
    QEMU_DIR,
    REPO_ROOT,
    TESTS_DIR,
)
