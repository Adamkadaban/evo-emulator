# SPDX-License-Identifier: MIT
"""Repository layout paths shared across Python tools and tests."""

from pathlib import Path

PYTHON_DIR = Path(__file__).resolve().parent
REPO_ROOT = PYTHON_DIR.parent
QEMU_DIR = REPO_ROOT / "qemu"
PROFILES_DIR = REPO_ROOT / "profiles"
DOCS_DIR = REPO_ROOT / "docs"
TESTS_DIR = REPO_ROOT / "tests"
GUESTS_DIR = TESTS_DIR / "guests"
FIXTURES_DIR = TESTS_DIR / "fixtures"
