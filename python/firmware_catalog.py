# SPDX-License-Identifier: GPL-2.0-or-later
"""Exact offline firmware identities, independent of input filenames."""

from dataclasses import dataclass
import hashlib
from pathlib import Path


OS_PACKAGE_START = 0x100000
OS_START = 0x380000


@dataclass(frozen=True)
class Model:
    target: str
    stem: str
    extension: str
    product: int


@dataclass(frozen=True)
class Release:
    model: Model
    version: str
    bsp_version: str
    bundle_size: int
    package_size: int
    bundle_sha256: str
    package_sha256: str
    os_apps_sha256: str

    @property
    def board(self):
        return f"{self.model.target}-{self.version}"

    @property
    def filename(self):
        return f"{self.model.stem}_Bundle_{self.version}.{self.model.extension}b2"

    @property
    def member(self):
        return f"{self.model.stem}_Package.{self.model.extension}pk2"

    @property
    def legacy_french_keys(self):
        return self.model == FR and self.version == "7.0.0.3996"

    @property
    def french_top_row(self):
        return self.model == FR and self.version == "7.1.0.4421"

    @property
    def app_ids(self):
        if self.version == "7.0.0.3996":
            if self.model == FR:
                return (0xB5, 0xB6, 0xB2, 0xB8, 0xB3, 0xB7, 0xB4, 0xB1)
            return (0xB3, 0xB4, 0xB6, 0xB2, 0xB5, 0xB1)
        return (0xB4, 0xB5, 0xB2, 0xB7, 0xB3, 0xB6, 0xB1, 0xB8)


US = Model("84US", "TI84Evo", "84", 1)
FR = Model("83FR", "TI83Evo", "83", 2)
EU = Model("84EU", "TI84EvoT", "84t", 4)
SG = Model("84SG", "TI84EvoS", "84s", 8)

RELEASES = (
    Release(US, "7.0.0.3996", "7.0.0.3992", 3802005, 3801476,
            "7078a8aa068148d7420bea63deb60ec5a1581e9e7976a6d09eb48af88096be9e",
            "543ee83cdfe30401291c349ab6e8de5a77472fce0faefd8a51f2cd3718909490",
            "1cc67111927c4a047cd55fe93960772c413376d4aa8dc5bc91325b298241d6fd"),
    Release(US, "7.1.0.4421", "7.1.0.4413", 4148077, 4147548,
            "86fe1b026bbea4538511f6b3241b19c77361dfb95259d0105c941a2459953a96",
            "c706d8555e41325fbd6f9c03a9fc87a04c6e1d0875031020d1bbc9b6a08584df",
            "382a533d9a85d8df0b39de20184e3c2ca055dcda8de30f620b910d253f45d2e2"),
    Release(EU, "7.0.0.3996", "7.0.0.3992", 3802009, 3801476,
            "c91af89db7c498052b0718ed6f830bb0ee725595f3f354ac476556930632a132",
            "a07f3db7cdfd7b33d43005354849006917c2910b1979486c2c9b175e6407f156",
            "46507a946b32ff4a6629d56e57233ee59d1cf6c68b37ff9f07f92050b8c44301"),
    Release(EU, "7.1.0.4421", "7.1.0.4413", 4148081, 4147548,
            "520c4ae5525128ca0614d97c3ce89717b48aaed3df4c496a23c488cfd8c03bc4",
            "d4bffb2389014ec35f527f52c38ae5f722e25ff5fc3028b331aabc4a456c76a8",
            "13e1e46a955006317c76b9f71896a16d16d4b61bf89185a4d517ae1679acc0a7"),
    Release(FR, "7.0.0.3996", "7.0.0.3992", 3895869, 3895340,
            "64d364bebd9a636c01686adbdd3c2c29885439bbb2e40d64bbaaae1a917e2d60",
            "234cfe478eecde15e0b48dcdc87b0abbae6c8d5b696e6dc694e43b1a3ddd175b",
            "ebda1e9d159156bb3e92d33d0b58df1cc74521c3c3885c749b12eec14a50268c"),
    Release(FR, "7.1.0.4421", "7.1.0.4413", 4154737, 4154208,
            "512778eb76c2c1b7fe692c3bf98169162c9dcaa611a2cd9004fef1f400a22bf8",
            "e3d1d3c9991eb1bdacd84de8f5d0dfdc2dd95f8852e0ccc444a26c1d88bedd28",
            "70240e540a2bf463de22738c10803c88fdbb71ef60c23ae4e7ff0efe98d2bf54"),
    Release(SG, "7.1.0.4404", "7.1.0.4402", 4148017, 4147484,
            "f91667a7f4358d31635b05b4df98174cea1fd7ec5d1f340e2bb73e373164d496",
            "995c26651266743472c26cccf971fddca12c7a6b70ece663cacce1e9cecda75a",
            "c938060ef56b0f5a1243969b31a29c86c36a9d3b5705e9a81db06437529e1e26"),
)


def installed_release(flash: Path) -> Release | None:
    """Identify a known OS/app extent without trusting a filename or mutable sidecar."""
    sizes = sorted({r.package_size - OS_PACKAGE_START for r in RELEASES})
    digest = hashlib.sha256()
    previous = 0
    with flash.open("rb") as stream:
        stream.seek(OS_START)
        for size in sizes:
            data = stream.read(size - previous)
            if len(data) != size - previous:
                raise ValueError("Truncated main array while identifying installed OS")
            digest.update(data)
            for release in RELEASES:
                if (release.package_size - OS_PACKAGE_START == size
                        and release.os_apps_sha256 == digest.hexdigest()):
                    return release
            previous = size
    return None
