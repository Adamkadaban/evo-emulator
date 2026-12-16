# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic composer tests and optional private real-input hash acceptance."""

import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import warnings
import zipfile

import _paths
import compose_firmware as composer
import firmware_catalog as catalog


US71 = next(r for r in catalog.RELEASES
            if r.model == catalog.US and r.version == "7.1.0.4421")


def tlv_block(magic, entries):
    content = b"".join(struct.pack("<HH", kind, len(value)) + value
                       for kind, value in entries)
    return struct.pack("<HH", magic, len(content) + 4) + content


def fixture_image(payload=b"synthetic-data!!", header_size=0x40,
                  version=(7, 1, 0, 4421), protected=((0x50, b"\0" * 4),)):
    protected_block = tlv_block(0x6908, protected)
    header = composer.HEADER.pack(0x96F3B83D, 0, header_size, len(protected_block),
                                  len(payload), 0, *version, 0)
    signed = header.ljust(header_size, b"\0") + payload + protected_block
    return signed + tlv_block(0x6907, (
        (0x10, hashlib.sha256(signed).digest()), (0x01, b"k" * 32), (0x23, b"s" * 384),
    ))


def fixture_package(release=US71):
    version = tuple(map(int, release.version.split(".")))
    bsp_version = tuple(map(int, release.bsp_version.split(".")))
    payload = bytearray(0x28100)
    for offset, encoding in composer.BOUND_ENCODINGS:
        if version[1] == 0:
            offset -= 0x3C
        payload[offset - 0x400:offset - 0x400 + 4] = encoding
    bsp = fixture_image(bytes(payload), 0x400, bsp_version,
                        ((0x50, b"\0" * 4), (0x60, b"c" * 91)))
    apps = [fixture_image(struct.pack("<I", app_id) + b"app!", version=version)
            for app_id in release.app_ids]
    os_values = [(0x50, b"\0" * 4), (0xA0, bytes([release.model.product]))]
    dummy_values = os_values + [(app_id, b"\0" * 4) for app_id in release.app_ids]
    os_size = len(fixture_image(b"os!!", 0x200, protected=dummy_values))
    first_app = (composer.OS_PACKAGE_START + os_size + 31) & ~3
    offset = first_app
    for app_id, app in zip(release.app_ids, apps):
        os_values.append((app_id, (offset + composer.APP_DELTA + 0x40).to_bytes(4, "big")))
        offset += len(app)
    os_image = fixture_image(b"os!!", 0x200, version, os_values)
    package = bytearray(bsp.ljust(composer.OS_PACKAGE_START, b"\xA5"))
    package.extend(os_image)
    package.extend(b"\x5A" * (first_app - len(package)))
    for app in apps:
        package.extend(app)
    return bytes(package)


def fixture_seed():
    payload = bytearray(composer.BL2_PAYLOAD_END - 0x100)
    struct.pack_into("<4I", payload, 0xF1B8 - 0x100, 0x6401, 0xEB8C, 0xB0000, 0x100000)
    bl2 = fixture_image(bytes(payload), 0x100, (6, 0, 0, 3386),
                        ((0x50, b"\0" * 4), (0x60, b"c" * 91), (0xA1, b"a" * 4)))
    seed = bytearray(bytes(range(256)) * (composer.FLASH_SIZE // 256))
    seed[:len(bl2)] = bl2
    return bytes(seed)


def fixture_bundle(package, name=US71.member):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr(name, package)
    return output.getvalue()


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.data = fixture_image()
        self.image = composer.parse_image(self.data, 0)
        self.protected_end = self.image.payload_end + 12

    def test_complete_image_extent_includes_signature(self):
        self.assertEqual(self.image.end, len(self.data))
        self.assertEqual(self.image.version, "7.1.0.4421")
        self.assertEqual(self.image.protected, {0x50: b"\0" * 4})
        self.assertEqual(self.data[-384:], b"s" * 384)

    def test_every_truncated_prefix_rejected(self):
        for end in range(len(self.data)):
            with self.subTest(end=end), self.assertRaises(composer.CompositionError):
                composer.parse_image(self.data[:end], 0)

    def test_invalid_offsets_rejected(self):
        for offset in (-4, 1, len(self.data), 1 << 32):
            with self.subTest(offset=offset), self.assertRaises(composer.CompositionError):
                composer.parse_image(self.data, offset)

    def test_header_fields_are_checked(self):
        for offset, fmt, value in (
            (0, "<I", 0), (4, "<I", 1), (8, "<H", 0), (8, "<H", 31),
            (8, "<H", 65), (8, "<H", 4100), (10, "<H", 0), (10, "<H", 13),
            (12, "<I", 0), (12, "<I", 0xFFFFFFFF), (16, "<I", 1), (28, "<I", 1),
        ):
            data = bytearray(self.data)
            struct.pack_into(fmt, data, offset, value)
            with self.subTest(offset=offset, value=value):
                with self.assertRaises(composer.CompositionError):
                    composer.parse_image(data, 0)

    def test_payload_and_protected_digest_corruption_rejected(self):
        for offset in (self.image.payload_offset, self.image.payload_end + 8):
            data = bytearray(self.data)
            data[offset] ^= 1
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(composer.CompositionError, "digest mismatch"):
                    composer.parse_image(data, 0)

    def test_reordered_or_missing_tlv_blocks_rejected(self):
        for offset, magic in ((self.image.payload_end, 0x6907),
                              (self.protected_end, 0x6908)):
            data = bytearray(self.data)
            struct.pack_into("<H", data, offset, magic)
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(composer.CompositionError, "reordered"):
                    composer.parse_image(data, 0)

    def test_tlv_length_and_partial_entry_rejected(self):
        for size in (0, 3, 5, 6, 7, 11, 13, 0xFFFF):
            data = bytearray(self.data)
            struct.pack_into("<H", data, self.image.payload_end + 2, size)
            with self.subTest(size=size), self.assertRaises(composer.CompositionError):
                composer.parse_image(data, 0)

    def test_tlv_value_bounds_reserved_and_duplicate_types_rejected(self):
        for relative, value in ((4, 0x150), (6, 0), (6, 5), (6, 0xFFFF)):
            data = bytearray(self.data)
            struct.pack_into("<H", data, self.image.payload_end + relative, value)
            with self.subTest(relative=relative, value=value):
                with self.assertRaises(composer.CompositionError):
                    composer.parse_image(data, 0)
        duplicate = fixture_image(protected=((0x50, b"a" * 4), (0x50, b"b" * 4)))
        with self.assertRaisesRegex(composer.CompositionError, "Duplicate"):
            composer.parse_image(duplicate, 0)

    def test_malformed_unprotected_tail_not_tolerated(self):
        data = bytearray(self.data + b"\0")
        struct.pack_into("<H", data, self.protected_end + 2, 465)
        with self.assertRaisesRegex(composer.CompositionError, "partial TLV"):
            composer.parse_image(data, 0)

    def test_hash_key_and_signature_schema_required(self):
        for relative, value in ((4, 0x11), (6, 31), (40, 0x10), (78, 383)):
            data = bytearray(self.data)
            struct.pack_into("<H", data, self.protected_end + relative, value)
            with self.subTest(relative=relative):
                with self.assertRaises(composer.CompositionError):
                    composer.parse_image(data, 0)


class PolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.package = fixture_package()
        cls.seed = fixture_seed()

    def setUp(self):
        self.patches = ExitStack()
        self.addCleanup(self.patches.close)
        self.release = replace(US71, package_size=len(self.package),
                               package_sha256=composer.sha256(self.package),
                               os_apps_sha256=composer.sha256(self.package[0x100000:]))
        self.patches.enter_context(mock.patch.multiple(
            composer, RELEASES=(self.release,),
            BL2_HEADER_PAYLOAD_SHA256=composer.sha256(self.seed[:composer.BL2_PAYLOAD_END])))

    def test_regional_packages_retain_model_specific_os_and_bindings(self):
        for release in catalog.RELEASES:
            with self.subTest(release=release.filename):
                package = fixture_package(release)
                images, _ = composer.plan_package(package, release)
                self.assertEqual(images[-1][1].end, len(package))
                wrong_model = catalog.EU if release.model == catalog.US else catalog.US
                with self.assertRaises(composer.CompositionError):
                    composer.plan_package(package, replace(release, model=wrong_model))

    def test_flash_identity_matches_exact_os_and_apps_not_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "renamed.bin"
            image, _ = composer.compose_bytes(self.seed, self.package)
            path.write_bytes(image)
            with mock.patch.object(catalog, "RELEASES", (self.release,)):
                self.assertEqual(catalog.installed_release(path), self.release)
                image[composer.APP_DELTA + len(self.package) - 1] ^= 1
                path.write_bytes(image)
                self.assertIsNone(catalog.installed_release(path))

    def test_ten_complete_images_and_all_preserved_ranges(self):
        output, report = composer.compose_bytes(self.seed, self.package)
        self.assertEqual(len(output), composer.FLASH_SIZE)
        self.assertEqual(report["complete_images_copied_verbatim"], 10)
        self.assertFalse(report["whole_seed_hash_pinned"])
        self.assertFalse(report["rsa_authentication_executed"])
        self.assertFalse(report["native_updater_protocol_verified"])
        ranges = report["replacement_ranges"]
        self.assertEqual(ranges[1]["bytes"], len(self.package) - 0x100000)
        coverage = 0
        for row in ranges:
            start, dest, size = row["package_start"], row["physical_start"], row["bytes"]
            self.assertEqual(output[dest:dest + size], self.package[start:start + size])
            coverage += size
        for row in report["preserved_ranges"]:
            start, end = row["start"], row["end"]
            self.assertEqual(output[start:end], self.seed[start:end])
            coverage += end - start
        self.assertEqual(coverage, composer.FLASH_SIZE)
        self.assertEqual(output[0x1AF000:0x1B0000], self.seed[0x1AF000:0x1B0000])
        for row in report["components"]:
            start, dest, size = (row["package_header"], row["physical_header"],
                                 row["complete_image_bytes"])
            self.assertEqual(output[dest:dest + size], self.package[start:start + size])

    def test_unrelated_synthetic_unit_data_does_not_restrict_seed(self):
        seed = bytearray(self.seed)
        for offset in (0x20000, 0x1AF000, 0x300000, 0xFFFFFF):
            seed[offset] ^= 0xFF
        output, report = composer.compose_bytes(seed, self.package)
        for offset in (0x20000, 0x1AF000, 0x300000, 0xFFFFFF):
            self.assertEqual(output[offset], seed[offset])
        self.assertEqual(report["seed_sha256"], composer.sha256(seed))

    def test_raw_seed_size_rejects_trailer_truncation_and_erased_fallback(self):
        for seed in (self.seed[:-1], self.seed + bytes(4096), b"\xff" * len(self.seed)):
            with self.subTest(size=len(seed)), self.assertRaises(composer.CompositionError):
                composer.validate_seed(seed)

    def test_bl2_code_hash_pinned_independently_of_valid_digest(self):
        seed = bytearray(self.seed)
        seed[0x8000] ^= 1
        signed_end = composer.BL2_PAYLOAD_END + 115
        seed[signed_end + 8:signed_end + 40] = hashlib.sha256(seed[:signed_end]).digest()
        with self.assertRaisesRegex(composer.CompositionError, "header/code hash"):
            composer.validate_seed(seed)

    def test_bl2_layout_record_explicitly_checked(self):
        seed = bytearray(self.seed)
        seed[0xF1B8] ^= 1
        signed_end = composer.BL2_PAYLOAD_END + 115
        seed[signed_end + 8:signed_end + 40] = hashlib.sha256(seed[:signed_end]).digest()
        with mock.patch.object(composer, "BL2_HEADER_PAYLOAD_SHA256",
                               composer.sha256(seed[:composer.BL2_PAYLOAD_END])):
            with self.assertRaisesRegex(composer.CompositionError, "primary-area record"):
                composer.validate_seed(seed)

    def test_only_known_public_package_allowed(self):
        with self.assertRaisesRegex(composer.CompositionError, "Unsupported public package"):
            composer.compose_bytes(self.seed, self.package + b"\0")

    def test_app_bindings_big_endian_and_match_ids(self):
        images, _ = composer.plan_package(self.package, US71)
        os_image = images[1][1]
        for mode in ("little-endian", "payload-not-header", "wrong-id", "duplicate-address"):
            values = list(os_image.protected.items())
            first = int.from_bytes(os_image.protected[0xB4], "big")
            for index, (kind, value) in enumerate(values):
                if kind == 0xB4 and mode == "little-endian":
                    values[index] = kind, first.to_bytes(4, "little")
                if kind == 0xB4 and mode == "payload-not-header":
                    values[index] = kind, (first - 0x40).to_bytes(4, "big")
                if kind == 0xB4 and mode == "wrong-id":
                    values[index] = kind, os_image.protected[0xB5]
                if kind == 0xB5 and mode == "duplicate-address":
                    values[index] = kind, os_image.protected[0xB4]
            replacement = fixture_image(b"os!!", 0x200, protected=values)
            data = bytearray(self.package)
            data[os_image.offset:os_image.end] = replacement
            with self.subTest(mode=mode), self.assertRaises(composer.CompositionError):
                composer.plan_package(data, US71)

    def test_os_product_and_all_eight_references_required(self):
        os_image = composer.parse_image(self.package, 0x100000)
        for missing in (0xA0, *US71.app_ids):
            values = [(kind, value) for kind, value in os_image.protected.items()
                      if kind != missing]
            data = bytearray(self.package)
            replacement = fixture_image(b"os!!", 0x200, protected=values)
            data[0x100000:0x100000 + len(replacement)] = replacement
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(composer.CompositionError, "OS protected"):
                    composer.plan_package(data, US71)
        values = [(kind, b"\x17" if kind == 0xA0 else value)
                  for kind, value in os_image.protected.items()]
        data = bytearray(self.package)
        data[os_image.offset:os_image.end] = fixture_image(b"os!!", 0x200, protected=values)
        with self.assertRaisesRegex(composer.CompositionError, "OS product"):
            composer.plan_package(data, US71)

    def test_bounds_encodings_checked_after_valid_image_digest(self):
        bsp = composer.parse_image(self.package, 0)
        signed_end = bsp.payload_end + 107
        for offset, _ in composer.BOUND_ENCODINGS:
            data = bytearray(self.package)
            data[offset] ^= 1
            data[signed_end + 8:signed_end + 40] = hashlib.sha256(data[:signed_end]).digest()
            with self.subTest(offset=offset):
                with self.assertRaisesRegex(composer.CompositionError, "bound encoding"):
                    composer.plan_package(data, US71)

    def test_role_headers_versions_and_protected_schemas_rejected(self):
        images, _ = composer.plan_package(self.package, US71)
        for role, image, _ in images[:3]:
            for mutation in ("header", "version", "schema"):
                payload = self.package[image.payload_offset:image.payload_end]
                header = image.header_size + 4 if mutation == "header" else image.header_size
                version = (7, 0, 0, 3996) if mutation == "version" else (
                    tuple(map(int, image.version.split("."))))
                values = [(kind + 1 if mutation == "schema" and kind == 0x50 else kind, value)
                          for kind, value in image.protected.items()]
                replacement = fixture_image(payload, header, version, values)
                data = bytearray(self.package)
                data[image.offset:image.offset + len(replacement)] = replacement
                with self.subTest(role=role, mutation=mutation):
                    with self.assertRaises(composer.CompositionError):
                        composer.plan_package(data, US71)

    def test_overlapping_complete_extents_rejected(self):
        images, _ = composer.plan_package(self.package, US71)
        first_app, second_app = images[2][1], images[3][1]
        real_parse = composer.parse_image

        def overlapping_image(data, offset):
            image = real_parse(data, offset)
            if offset == first_app.offset:
                return replace(image, end=second_app.offset + 1)
            return image

        with mock.patch.object(composer, "parse_image", side_effect=overlapping_image):
            with self.assertRaisesRegex(composer.CompositionError, "extents overlap"):
                composer.plan_package(self.package, US71)

    def test_app_id_cannot_be_read_beyond_payload(self):
        images, _ = composer.plan_package(self.package, US71)
        app = images[2][1]
        small = fixture_image(b"\xb4")
        data = bytearray(self.package)
        data[app.offset:app.offset + len(small)] = small
        with self.assertRaisesRegex(composer.CompositionError, "Truncated app ID"):
            composer.plan_package(data, US71)

    def test_package_tail_and_app_truncation_rejected(self):
        for data in (self.package + b"\0", self.package[:-1]):
            with self.subTest(size=len(data)), self.assertRaises(composer.CompositionError):
                composer.plan_package(data, US71)

    def test_capacity_edges_and_slot_trailer(self):
        max_bsp = composer.BSP_TRAILER - composer.BSP_START
        max_package = composer.OS_PACKAGE_START + composer.OS_LIMIT - composer.OS_START
        self.assertEqual(composer.replacement_ranges(max_bsp, max_package)[1][2], 0x970000)
        for bsp, package in ((0, max_package), (max_bsp + 1, max_package),
                             (max_bsp, max_package + 1), (max_bsp, 0x100000),
                             (0x100001, max_package)):
            with self.subTest(bsp=bsp, package=package):
                with self.assertRaises(composer.CompositionError):
                    composer.replacement_ranges(bsp, package)

    def pinned_bundle(self, data, **changes):
        release = replace(self.release, bundle_size=len(data),
                          bundle_sha256=composer.sha256(data), **changes)
        return mock.patch.object(composer, "RELEASES", (release,))

    def test_bundle_and_package_pins(self):
        bundle = fixture_bundle(self.package)
        with self.pinned_bundle(bundle):
            self.assertEqual(composer.load_package(bundle), self.package)
            with self.assertRaisesRegex(composer.CompositionError, "public bundle"):
                composer.load_package(bundle[:-1] + b"x")
            with self.pinned_bundle(bundle, package_sha256="0" * 64):
                with self.assertRaisesRegex(composer.CompositionError, "package SHA"):
                    composer.load_package(bundle)

    def test_zip_member_missing_duplicate_and_wrong_size(self):
        bundle = fixture_bundle(self.package, name="wrong")
        small = fixture_bundle(b"too small")
        duplicate_stream = io.BytesIO(fixture_bundle(self.package))
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
            with zipfile.ZipFile(duplicate_stream, "a") as archive:
                archive.writestr(US71.member, self.package)
        duplicate = duplicate_stream.getvalue()
        for data, message in ((bundle, "package member"), (small, "member length")):
            with self.pinned_bundle(data):
                with self.assertRaisesRegex(composer.CompositionError, message):
                    composer.load_package(data)
        with self.pinned_bundle(duplicate):
            with self.assertRaisesRegex(composer.CompositionError, "ambiguous"):
                composer.load_package(duplicate)


class FilesystemTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="composer-test-", dir=Path.cwd())
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.inputs = self.root / "inputs"
        self.inputs.mkdir(mode=0o700)
        self.results = self.root / "results"
        self.results.mkdir(mode=0o700)
        self.source = self.inputs / "source.bin"
        self.source.write_bytes(b"seed")

    def test_source_open_is_readonly_and_stable(self):
        self.source.chmod(0o400)
        source = composer.read_source(self.source, 4)
        composer._unchanged(source)
        self.assertEqual(source.data, b"seed")
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o400)

    def test_wrong_length_and_nonregular_input_rejected(self):
        with self.assertRaisesRegex(composer.CompositionError, "exactly"):
            composer.read_source(self.source, 5)
        fifo = self.inputs / "fifo"
        os.mkfifo(fifo)
        with self.assertRaisesRegex(composer.CompositionError, "regular file"):
            composer.read_source(fifo, 0)

    def test_input_symlink_and_symlink_ancestor_rejected(self):
        link = self.root / "alias"
        link.symlink_to(self.inputs, target_is_directory=True)
        leaf = self.inputs / "leaf"
        leaf.symlink_to(self.source)
        for path in (link / "source.bin", leaf):
            with self.subTest(path=path), self.assertRaises(OSError):
                composer.read_source(path, 4)

    def test_changed_or_replaced_input_rejected(self):
        source = composer.read_source(self.source, 4)
        self.source.write_bytes(b"edit")
        with self.assertRaisesRegex(composer.CompositionError, "Immutable input changed"):
            composer._unchanged(source)
        self.source.write_bytes(b"seed")
        source = composer.read_source(self.source, 4)
        replacement = self.inputs / "replacement"
        replacement.write_bytes(b"seed")
        replacement.replace(self.source)
        with self.assertRaisesRegex(composer.CompositionError, "Immutable input changed"):
            composer._unchanged(source)

    def test_private_exclusive_writer_and_symlink_leaf(self):
        with composer._directory(self.results) as fd:
            composer._write_private(fd, "new", b"output")
            self.assertEqual((self.results / "new").read_bytes(), b"output")
            self.assertEqual(stat.S_IMODE((self.results / "new").stat().st_mode), 0o400)
            with self.assertRaises(FileExistsError):
                composer._write_private(fd, "new", b"overwrite")
            (self.results / "alias").symlink_to(self.source)
            with self.assertRaises(FileExistsError):
                composer._write_private(fd, "alias", b"overwrite")
        self.assertEqual(self.source.read_bytes(), b"seed")

    def test_source_directory_and_descendants_are_forbidden(self):
        source = composer.read_source(self.source, 4)
        nested = self.inputs / "nested"
        nested.mkdir()
        for path in (self.inputs, nested):
            with self.subTest(path=path):
                with self.assertRaisesRegex(composer.CompositionError, "acquisition"):
                    with composer._directory(path, (source.parent_identity,)):
                        self.fail("acquisition directory accepted")

    def test_output_symlink_ancestor_is_forbidden(self):
        link = self.results / "alias"
        link.symlink_to(self.inputs, target_is_directory=True)
        with self.assertRaises(OSError):
            with composer._directory(link):
                self.fail("symlink ancestor accepted")

    def test_fsync_errors_propagate(self):
        with composer._directory(self.results) as fd:
            with mock.patch.object(os, "fsync", side_effect=OSError("fsync failed")):
                with self.assertRaisesRegex(OSError, "fsync failed"):
                    composer._write_private(fd, "partial", b"output")

    def _small_compose(self, output, seed=None, bundle=None):
        with mock.patch.multiple(composer, FLASH_SIZE=4, RELEASES=(replace(US71, bundle_size=4),)):
            with mock.patch.object(composer, "load_package", return_value=b"package"):
                with mock.patch.object(composer, "compose_bytes", return_value=(b"out", {})):
                    return composer.compose(self.source if seed is None else seed,
                                            self.source if bundle is None else bundle, output)

    def test_parent_components_rejected_before_normalization(self):
        for path in ("..", "../seed.bin", "capture/..", "/x/link/../seed.bin",
                     "capture/../seed.bin", "a/../../output", "./a/../bundle"):
            with self.subTest(path=path), mock.patch.object(os.path, "abspath") as normalize:
                with self.assertRaisesRegex(composer.CompositionError, "Parent .*forbidden"):
                    composer._absolute(path)
                normalize.assert_not_called()

    def _check_parent_paths(self, linked):
        other = self.root / "other"
        other.mkdir()
        target = other / "nested"
        target.mkdir()
        (other / "source.bin").write_bytes(b"unit")
        for parent in (self.inputs, self.results):
            child = parent / "capture-link" if linked else parent / "child"
            if linked:
                child.symlink_to(target, target_is_directory=True)
            else:
                child.mkdir()
        child_name = "capture-link" if linked else "child"
        for argument in ("seed", "bundle", "output"):
            for relative in (False, True):
                output_name = f"{argument}-{relative}"
                output = self.results / output_name
                path = (self.results if argument == "output" else self.inputs) / child_name
                path = path / ".." / (output_name if argument == "output" else "source.bin")
                if relative:
                    path = path.relative_to(Path.cwd())
                options = {argument: path}
                if argument != "output":
                    options["output"] = output
                with self.subTest(argument=argument, relative=relative):
                    with self.assertRaisesRegex(composer.CompositionError, "Parent .*forbidden"):
                        self._small_compose(**options)
                    self.assertFalse(output.exists())
                    self.assertFalse((other / output_name).exists())
        self.assertEqual(self.source.read_bytes(), b"seed")
        self.assertEqual((other / "source.bin").read_bytes(), b"unit")

    def test_seed_bundle_output_link_parent_paths_rejected(self):
        self._check_parent_paths(linked=True)

    def test_seed_bundle_output_plain_parent_paths_rejected(self):
        self._check_parent_paths(linked=False)

    def test_ordinary_relative_input_and_output_paths_work(self):
        source = "./" + str(self.source.relative_to(Path.cwd()))
        output = self.results / "relative"
        relative_output = "./" + str(output.relative_to(Path.cwd()))
        report = self._small_compose(relative_output, seed=source, bundle=source)
        self.assertTrue(report["immutable_inputs_rechecked"])
        self.assertEqual((output / "flash.bin").read_bytes(), b"out")

    def test_mocked_write_and_readback_failures_never_produce_report(self):
        real_fdopen = os.fdopen
        for failure, message in (("short", "Short output write"),
                                 ("write", "simulated write error"),
                                 ("readback", "Output readback mismatch")):
            @contextmanager
            def failing_stream(fd, mode):
                with real_fdopen(fd, mode) as stream:
                    if mode != "w+b":
                        yield stream
                        return
                    proxy = mock.Mock(wraps=stream)
                    if failure == "short":
                        proxy.write.return_value = 0
                    elif failure == "write":
                        proxy.write.side_effect = OSError("simulated write error")
                    else:
                        proxy.read.return_value = b"mismatch"
                    yield proxy

            output = self.results / failure
            with self.subTest(failure=failure):
                with mock.patch.object(os, "fdopen", side_effect=failing_stream):
                    with self.assertRaisesRegex((OSError, composer.CompositionError), message):
                        self._small_compose(output)
                self.assertFalse((output / "composition.json").exists())
                self.assertEqual(self.source.read_bytes(), b"seed")

    def test_real_acceptance_checks_survive_python_optimization(self):
        result = subprocess.run(
            [sys.executable, "-O", str(Path(__file__)), "--seed", str(self.source),
             "--bundle", str(self.source), "--output-parent", str(self.results)],
            capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Baseline seed SHA-256 mismatch", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(list(self.results.iterdir()), [])

    def test_new_directory_contains_private_readonly_report_and_image(self):
        output = self.results / "new"
        report = self._small_compose(output)
        self.assertTrue(report["immutable_inputs_rechecked"])
        self.assertEqual(json.loads((output / "composition.json").read_text()), report)
        self.assertEqual((output / "flash.bin").read_bytes(), b"out")
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        for name in ("flash.bin", "composition.json"):
            self.assertEqual(stat.S_IMODE((output / name).stat().st_mode), 0o400)

    def test_output_never_overwrites_existing_directory_file_symlink_or_input(self):
        existing = self.results / "existing"
        existing.mkdir()
        (existing / "composition.json").write_bytes(b"keep")
        for output in (existing, self.source):
            with self.subTest(output=output), self.assertRaises((OSError, ValueError)):
                self._small_compose(output)
        for name, symlink in (("file", False), ("symlink", True), ("dangling", True)):
            output = self.results / name
            if symlink:
                target = self.inputs if name == "symlink" else self.inputs / "missing"
                output.symlink_to(target, target_is_directory=True)
            else:
                output.write_bytes(b"keep")
            with self.assertRaises(FileExistsError):
                self._small_compose(output)
        self.assertEqual((existing / "composition.json").read_bytes(), b"keep")
        self.assertEqual(self.source.read_bytes(), b"seed")

    def test_hardlink_input_alias_never_overwritten(self):
        alias = self.results / "alias"
        os.link(self.source, alias)
        with self.assertRaises(FileExistsError):
            self._small_compose(alias)
        self.assertEqual(alias.read_bytes(), b"seed")
        self.assertEqual(self.source.read_bytes(), b"seed")

    def test_new_output_in_acquisition_directory_rejected(self):
        with self.assertRaisesRegex(composer.CompositionError, "acquisition"):
            self._small_compose(self.inputs / "new")
        self.assertFalse((self.inputs / "new").exists())

    def test_shared_output_parent_rejected(self):
        self.results.chmod(0o777)
        with self.assertRaisesRegex(composer.CompositionError, "group/world writable"):
            self._small_compose(self.results / "new")

    def test_bundle_directory_protected_independently_of_seed(self):
        bundle = self.root / "bundle"
        bundle.mkdir()
        source = bundle / "public.84b2"
        source.write_bytes(b"zip!")
        with mock.patch.multiple(composer, FLASH_SIZE=4, RELEASES=(replace(US71, bundle_size=4),)):
            with mock.patch.object(composer, "load_package", return_value=b"package"):
                with mock.patch.object(composer, "compose_bytes", return_value=(b"out", {})):
                    with self.assertRaisesRegex(composer.CompositionError, "acquisition"):
                        composer.compose(self.source, source, bundle / "new")
        self.assertEqual(source.read_bytes(), b"zip!")

    def test_invalid_bundle_creates_no_output(self):
        output = self.results / "invalid"
        with mock.patch.multiple(composer, FLASH_SIZE=4, RELEASES=(replace(US71, bundle_size=4),)):
            with self.assertRaisesRegex(composer.CompositionError, "public bundle"):
                composer.compose(self.source, self.source, output)
        self.assertFalse(output.exists())

    def test_error_after_image_write_never_produces_report(self):
        output = self.results / "partial"
        real_write = composer._write_private

        def write_then_change(fd, name, data):
            real_write(fd, name, data)
            self.source.write_bytes(b"edit")

        with mock.patch.object(composer, "_write_private", side_effect=write_then_change):
            with self.assertRaisesRegex(composer.CompositionError, "Immutable input changed"):
                self._small_compose(output)
        self.assertFalse((output / "composition.json").exists())
        with self.assertRaises(FileExistsError):
            self._small_compose(output)

    def test_cli_error_is_explicit_and_nonzero(self):
        result = subprocess.run(
            [sys.executable, str(Path(composer.__file__)), "--seed", str(self.source),
             "--bundle", str(self.source), "--output-dir", str(self.results / "bad")],
            capture_output=True, text=True, timeout=10, check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("Composition failed:", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertFalse((self.results / "bad").exists())


def _check_acceptance(condition, message):
    if not condition:
        raise AssertionError(message)


def real_acceptance(seed_path, bundle_path, output_parent):
    """Verify the pinned private baseline via the public CLI, without emulation."""
    expected = "5cbc2515105a7784ffe947b1499c9ffd613e20fac447836d6fb8146c26df298b"
    seed_hash = "b2ab7faf4cdd02987d1808b9f34e6ceddd6796d7c2c23488735139663ebd7c1c"
    seed = seed_path.read_bytes()
    bundle = bundle_path.read_bytes()
    _check_acceptance(composer.sha256(seed) == seed_hash, "Baseline seed SHA-256 mismatch")
    _check_acceptance(composer.sha256(bundle) == US71.bundle_sha256,
                      "Public bundle SHA-256 mismatch")
    with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
        package = archive.read(US71.member)
    reports = []
    for name in ("first", "repeat"):
        output = output_parent / name
        process = subprocess.run(
            [sys.executable, str(Path(composer.__file__)), "--seed", str(seed_path),
             "--bundle", str(bundle_path), "--output-dir", str(output)],
            capture_output=True, text=True, timeout=30, check=True,
        )
        report = json.loads(process.stdout)
        _check_acceptance(report == json.loads((output / "composition.json").read_text()),
                          "CLI and on-disk reports differ")
        image = (output / "flash.bin").read_bytes()
        _check_acceptance(len(image) == 0x1000000, "Output length mismatch")
        _check_acceptance(composer.sha256(image) == report["output_sha256"] == expected,
                          "Composed output SHA-256 mismatch")
        _check_acceptance(image[0xB0000:0x18B4F3] == package[:898291], "BSP copy mismatch")
        _check_acceptance(image[0x380000:0x67495C] == package[0x100000:], "OS/app copy mismatch")
        for start, end in ((0, 0xB0000), (0x18B4F3, 0x380000), (0x67495C, 0x1000000)):
            _check_acceptance(image[start:end] == seed[start:end],
                              f"Preserved range {start:#x}..{end:#x} changed")
        _check_acceptance(image[0x1AF000:0x1B0000] == seed[0x1AF000:0x1B0000],
                          "BSP slot trailer changed")
        _check_acceptance(len(report["components"]) == 10, "Component count mismatch")
        _check_acceptance(report["complete_images_copied_verbatim"] == 10,
                          "Complete image copy count mismatch")
        _check_acceptance(report["replacement_ranges"] == [
            {"package_start": 0, "physical_start": 0xB0000, "bytes": 898291},
            {"package_start": 0x100000, "physical_start": 0x380000, "bytes": 3098972},
        ], "Replacement range metadata mismatch")
        for component in report["components"]:
            start = component["package_header"]
            destination = component["physical_header"]
            size = component["complete_image_bytes"]
            _check_acceptance(image[destination:destination + size] == package[start:start + size],
                              f"Complete image at {destination:#x} differs from package")
        for filename in ("flash.bin", "composition.json"):
            _check_acceptance(stat.S_IMODE((output / filename).stat().st_mode) == 0o400,
                              f"{filename} permissions mismatch")
        _check_acceptance(stat.S_IMODE(output.stat().st_mode) == 0o700,
                          "Output directory permissions mismatch")
        reports.append(report)
    _check_acceptance(reports[0] == reports[1], "Repeated composition reports differ")
    _check_acceptance(seed_path.read_bytes() == seed, "Seed input changed")
    _check_acceptance(bundle_path.read_bytes() == bundle, "Bundle input changed")
    return {
        "real_compositions": 2, "identical_reports": True, "output_sha256": expected,
        "output_bytes": 0x1000000, "complete_images": 10, "application_bindings": 8,
        "preserved_ranges_checked": 3, "bsp_slot_trailer_preserved": True,
        "seed_sha256": seed_hash, "bundle_sha256": composer.sha256(bundle),
        "immutable_inputs_unchanged": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--output-parent", type=Path,
                        help="existing private directory for two NEW real-input outputs")
    args = parser.parse_args()
    if any((args.seed, args.bundle, args.output_parent)):
        if not all((args.seed, args.bundle, args.output_parent)):
            parser.error("--seed, --bundle and --output-parent are required together")
        print(json.dumps(real_acceptance(args.seed, args.bundle, args.output_parent), indent=2))
    else:
        unittest.main(argv=[sys.argv[0]], verbosity=2)
