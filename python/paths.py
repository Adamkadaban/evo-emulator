# SPDX-License-Identifier: MIT
"""Repository layout paths shared across Python tools and tests."""

import os
from pathlib import Path

PYTHON_DIR = Path(__file__).resolve().parent
REPO_ROOT = PYTHON_DIR.parent
QEMU_DIR = REPO_ROOT / "qemu"
PROFILES_DIR = REPO_ROOT / "profiles"
DOCS_DIR = REPO_ROOT / "docs"
TESTS_DIR = REPO_ROOT / "tests"
GUESTS_DIR = TESTS_DIR / "guests"
FIXTURES_DIR = TESTS_DIR / "fixtures"
QEMU_BINARY = "qemu-system-arm.exe" if os.name == "nt" else "qemu-system-arm"


def create_private_file(path: Path) -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    # Windows inherits ACLs from the user's private data directory.
    flags |= os.O_BINARY if os.name == "nt" else os.O_NOFOLLOW
    return os.open(path, flags, 0o600)


def sync_directory(path: Path) -> None:
    if os.name == "nt":
        # The Windows CRT cannot open directory descriptors for fsync.
        return
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
