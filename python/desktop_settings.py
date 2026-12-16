# SPDX-License-Identifier: GPL-2.0-or-later
"""Private desktop preferences, separate from firmware and mutable NOR."""
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import tempfile

from paths import QEMU_BINARY, sync_directory


@dataclass
class Settings:
    qemu: str = ""
    flash: str = ""
    security: str = ""
    sfdp: str = ""
    scale: int = 1
    persist_flash: bool = True
    shortcuts: dict[str, str] = field(default_factory=dict)


def config_path() -> Path:
    if os.name == "nt":
        return data_path() / "settings.json"
    return Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))) / "evo/settings.json"


def data_path() -> Path:
    if os.name == "nt":
        return Path(os.environ["LOCALAPPDATA"]) / "evo"
    return Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share"))) / "evo"


def load(path: Path) -> Settings:
    if path.is_symlink():
        raise ValueError("Settings must not be a symlink")
    if not path.exists():
        binary = Path.home() / "evo-qemu/build" / QEMU_BINARY
        return Settings(qemu=str(binary) if binary.is_file() else "")
    if not path.is_file() or path.stat().st_size > 32768:
        raise ValueError("Settings must be a regular, non-symlink file no larger than 32 KiB")
    return decode(json.loads(path.read_text()))


def decode(document: object) -> Settings:
    fields = set(Settings.__dataclass_fields__)
    if (not isinstance(document, dict) or type(document.get("version")) is not int
            or document["version"] != 1
            or set(document) != fields | {"version"}):
        raise ValueError("Unsupported desktop settings format; existing file was not changed")
    for name in ("qemu", "flash", "security", "sfdp"):
        if not isinstance(document[name], str) or "\0" in document[name]:
            raise ValueError(f"Invalid {name} path in desktop settings")
    if type(document["scale"]) is not int or document["scale"] not in (1, 2, 3):
        raise ValueError("Display scale must be 1, 2 or 3")
    if type(document["persist_flash"]) is not bool:
        raise ValueError("Keep-flash preference must be Boolean")
    shortcuts = document["shortcuts"]
    if (not isinstance(shortcuts, dict) or len(shortcuts) > 128
            or any(not isinstance(key, str) or not key or len(key) > 64
                   or not isinstance(value, str) or not value or len(value) > 32
                   for key, value in shortcuts.items())):
        raise ValueError("Invalid keyboard shortcuts in desktop settings")
    return Settings(**{name: document[name] for name in fields})


def save(path: Path, settings: Settings) -> None:
    document = {"version": 1, **asdict(settings)}
    decode(document)
    payload = json.dumps(document, indent=2) + "\n"
    if len(payload.encode()) > 32768:
        raise ValueError("Desktop settings exceed the 32 KiB limit")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError("Refusing to replace a settings symlink")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".settings-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
        sync_directory(path.parent)
    finally:
        if temporary is not None:
            temporary.unlink()


def private_state_path(root: Path, seed_hashes: dict[str, str]) -> Path:
    import hashlib

    binding = "\n".join(f"{name}:{seed_hashes[name]}" for name in ("flash", "security", "sfdp"))
    return root / "states" / (hashlib.sha256(binding.encode()).hexdigest() + ".img")


def install_launcher(source: Path, directory: Path) -> Path:
    source = source.resolve(strict=True)
    directory.mkdir(mode=0o755, parents=True, exist_ok=True)
    destination = directory / "evo"
    if destination.is_symlink() and destination.resolve() == source:
        return destination
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(f"{destination} already exists; it was not replaced")
    destination.symlink_to(source)
    return destination
