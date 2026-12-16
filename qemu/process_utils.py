# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded lifetime for QEMU children on the dedicated POSIX worker."""

import os
import shutil
import signal
import subprocess
import sys


def bounded_command(command: list[str], seconds: int) -> list[str]:
    if os.name != "posix" or not 1 <= seconds <= 3600:
        raise ValueError("QEMU process bounds require POSIX and 1..3600 seconds")
    timeout = shutil.which("timeout")
    if timeout is None:
        raise FileNotFoundError("GNU timeout is required on the validation worker")
    return [timeout, "--kill-after=5", str(seconds), *command]


def process_group_options() -> dict[str, object]:
    """Start a killable process group on Python 3.10 and newer."""
    if sys.version_info >= (3, 11):
        return {"process_group": 0}
    return {"start_new_session": True}


def stop_process(process: subprocess.Popen) -> None:
    """Stop only a child started with process_group=0 and its descendants."""
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        process.wait(timeout=5)
        return
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)
