# SPDX-License-Identifier: GPL-2.0-or-later
"""Windows process containment and local sockets for desktop sessions."""

import ctypes
from pathlib import Path
import socket
import struct
import subprocess
import sys
import uuid


def lock_state(path: Path):
    # QEMU's Windows file driver allows simultaneous writers and does not
    # implement locking=on. Hold an exclusive sidecar until QEMU has exited.
    import win32con
    import win32file
    import winerror

    try:
        return win32file.CreateFile(
            str(path) + ".lock", win32con.GENERIC_WRITE, 0, None,
            win32con.CREATE_NEW, win32con.FILE_FLAG_DELETE_ON_CLOSE, None)
    except win32file.error as error:
        if error.winerror in (winerror.ERROR_FILE_EXISTS, winerror.ERROR_SHARING_VIOLATION):
            raise ValueError(f"NOR state already in use: {path}") from error
        raise


def connect(path: Path) -> socket.socket:
    # Winsock supports AF_UNIX on Windows 10 1803+, but CPython on Windows
    # doesn't marshal sockaddr_un. Keep the same private sockets as Linux.
    af_unix = 1
    address = struct.pack("=H108s", af_unix, bytes(path))
    winsock = ctypes.WinDLL("ws2_32")
    winsock.connect.argtypes = (ctypes.c_size_t, ctypes.c_char_p, ctypes.c_int)
    connection = socket.socket(af_unix, socket.SOCK_STREAM)
    if winsock.connect(connection.fileno(), address, len(address)):
        error = winsock.WSAGetLastError()
        connection.close()
        if error in (2, 3, 10061):  # File/path not found or WSAECONNREFUSED.
            raise ConnectionRefusedError(f"Waiting for {path.name}")
        raise ctypes.WinError(error)
    return connection


def launch(command: list[str], **kwargs):
    import win32api
    import win32con
    import win32job

    job = win32job.CreateJobObject(None, f"Evo-{uuid.uuid4()}")
    info = win32job.JobObjectExtendedLimitInformation
    limits = win32job.QueryInformationJobObject(job, info)
    limits["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    win32job.SetInformationJobObject(job, info, limits)
    process = subprocess.Popen(command, stdin=subprocess.PIPE,
                               creationflags=subprocess.CREATE_NO_WINDOW, **kwargs)
    try:
        # Do not start QEMU until the watchdog and its descendants belong
        # to the GUI's job. An early GUI exit closes the pipe without a byte.
        with process.stdin:
            handle = win32api.OpenProcess(
                win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE, False, process.pid)
            try:
                win32job.AssignProcessToJobObject(job, handle)
            finally:
                handle.Close()
            process.stdin.write(b"1")
    except BaseException:
        job.Close()
        process.kill()
        process.wait(timeout=5)
        raise
    return process, job


def supervise(seconds: int, command: list[str]) -> int:
    if not 1 <= seconds <= 3600 or sys.stdin.buffer.read(1) != b"1":
        return 125
    try:
        return subprocess.run(command, stdin=subprocess.DEVNULL, timeout=seconds).returncode
    except subprocess.TimeoutExpired:
        return 124


if __name__ == "__main__":
    raise SystemExit(supervise(int(sys.argv[1]), sys.argv[2:]))
