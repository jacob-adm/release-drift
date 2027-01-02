# SPDX-License-Identifier: Apache-2.0
import json
import os
import tarfile
import zipfile
from unittest import mock

from fixtures import TempCase, run_cli, wheel_files, write_tar, write_zip
from release_drift.archive import NPM, SDIST, WHEEL, ArtifactError, read_artifact


class ReadArtifact(TempCase):
    def test_wheel_is_read_in_memory_with_its_paths(self):
        art = read_artifact(write_zip(self.path("demo-1.0-py3-none-any.whl"), wheel_files("1.0")))
        self.assertEqual(art.kind, WHEEL)
        self.assertEqual(art.files["demo/core.py"], b"def add(a, b):\n    return a + b\n")

    def test_sdist_top_directory_is_removed(self):
        art = read_artifact(write_tar(self.path("demo-1.0.tar.gz"),
                                      {"demo-1.0/PKG-INFO": b"x", "demo-1.0/demo/a.py": b"y"}))
        self.assertEqual(art.kind, SDIST)
        self.assertEqual(sorted(art.files), ["PKG-INFO", "demo/a.py"])

    def test_npm_tarball_package_directory_is_removed(self):
        art = read_artifact(write_tar(self.path("demo-1.0.0.tgz"),
                                      {"package/package.json": b"{}", "package/index.js": b""}))
        self.assertEqual(art.kind, NPM)
        self.assertEqual(sorted(art.files), ["index.js", "package.json"])

    def test_unsafe_names_are_refused(self):
        for name in ("/etc/passwd", "a/../../x", "..", "C:/x", "a\\b"):
            with self.subTest(name=name):
                path = write_zip(self.path("bad.whl"), {name: b"x"})
                with self.assertRaises(ArtifactError):
                    read_artifact(path)

    def test_backslash_name_is_refused_where_backslash_is_a_separator(self):
        # zipfile turns "\\" into "/" in ZipInfo.filename when os.sep is "\\"
        # (Windows); the reader must check the name as stored in the archive.
        path = write_zip(self.path("bad.whl"), {"a\\b": b"x"})
        with mock.patch.object(os, "sep", "\\"):
            with self.assertRaises(ArtifactError):
                read_artifact(path)

    def test_link_inside_the_artifact_is_kept(self):
        art = read_artifact(write_tar(self.path("d.tar.gz"), {"d/PKG-INFO": b""},
                                      links={"d/a/link": "../PKG-INFO"}))
        self.assertEqual(art.links, {"a/link": "../PKG-INFO"})

    def test_links_escaping_the_artifact_are_refused(self):
        for target in ("/etc/passwd", "../../outside", "../../../x"):
            with self.subTest(target=target):
                path = write_tar(self.path("d.tar.gz"), {"d/PKG-INFO": b""},
                                 links={"d/link": target})
                with self.assertRaises(ArtifactError):
                    read_artifact(path)

    def test_zip_symlink_escaping_is_refused(self):
        path = write_zip(self.path("d.whl"), {"a.py": b""}, links={"evil": "../../etc/passwd"})
        with self.assertRaises(ArtifactError):
            read_artifact(path)

    def test_hard_link_to_member_is_relative_link(self):
        art = read_artifact(write_tar(self.path("d.tar.gz"), {"d/PKG-INFO": b"x"},
                                      hardlinks={"d/sub/copy": "d/PKG-INFO"}))
        self.assertEqual(art.links, {"sub/copy": "../PKG-INFO"})

    def test_device_and_fifo_members_are_refused(self):
        for kind in (tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE):
            with self.subTest(kind=kind):
                path = write_tar(self.path("d.tar.gz"), {"d/PKG-INFO": b""},
                                 special={"d/dev": kind})
                with self.assertRaises(ArtifactError):
                    read_artifact(path)

    def test_duplicate_members_are_refused(self):
        path = self.path("dup.whl")
        write_zip(path, {"a.py": b"1"})
        import zipfile
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(path, "a") as zf:
                zf.writestr("a.py", b"2")
        with self.assertRaisesRegex(ArtifactError, "duplicate member 'a.py' with different content"):
            read_artifact(path)

    def test_identical_duplicate_members_are_accepted(self):
        # pyarrow 26's sdist holds LICENSE.txt and NOTICE.txt twice, byte for byte.
        import io
        import tarfile
        path = self.path("demo-1.0.tar.gz")
        with tarfile.open(path, "w:gz") as tf:
            for name, data in (("demo-1.0/PKG-INFO", b"x"), ("demo-1.0/LICENSE.txt", b"L"),
                               ("demo-1.0/LICENSE.txt", b"L")):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        self.assertEqual(read_artifact(path).files, {"PKG-INFO": b"x", "LICENSE.txt": b"L"})

    def test_size_caps_are_enforced_while_reading(self):
        path = write_zip(self.path("big.whl"), {"a": b"x" * 1000, "b": b"y" * 1000})
        with self.assertRaisesRegex(ArtifactError, "larger than 999 bytes"):
            read_artifact(path, limits=(10, 999, 10 ** 6))
        with self.assertRaisesRegex(ArtifactError, "uncompressed"):
            read_artifact(path, limits=(10, 1000, 1500))
        with self.assertRaisesRegex(ArtifactError, "more than 1 members"):
            read_artifact(path, limits=(1, 1000, 10 ** 6))

    def test_only_a_compiled_file_may_be_over_the_size_cap(self):
        elf = b"\x7fELF" + b"\0" * 100
        path = write_zip(self.path("demo-1.0-py3-none-any.whl"), {"a.so": elf})
        self.assertEqual(read_artifact(path, limits=(10, 99, 200)).files, {"a.so": elf})
        with self.assertRaisesRegex(ArtifactError, "uncompressed"):
            read_artifact(path, limits=(10, 99, 103))
        for name, data in (("a.txt", b"[" * 104), ("setup.cfg", elf), ("x.PTH", elf), ("a/package.json", elf),
                           ("d.dist-info/METADATA", elf), ("a.js", elf)):
            with self.subTest(name), self.assertRaisesRegex(ArtifactError, "larger than 99 bytes"):
                read_artifact(write_zip(self.path("demo-1.1-py3-none-any.whl"), {name: data}), limits=(10, 99, 200))

    def test_repeated_members_count_toward_the_total(self):
        import io
        path = self.path("again.tar.gz")
        with tarfile.open(path, "w:gz") as tf:
            for _ in range(3):
                info = tarfile.TarInfo("demo-1.0/a")
                info.size = 100
                tf.addfile(info, io.BytesIO(b"x" * 100))
        self.assertEqual(read_artifact(path, limits=(10, 100, 300)).files, {"a": b"x" * 100})
        with self.assertRaisesRegex(ArtifactError, "uncompressed"):
            read_artifact(path, limits=(10, 100, 299))

    def test_two_top_directories_are_refused(self):
        path = write_tar(self.path("d.tar.gz"), {"a/x": b"", "b/y": b""})
        with self.assertRaisesRegex(ArtifactError, "top-level"):
            read_artifact(path)

    def test_corrupt_compressed_member_is_an_error(self):
        path = self.path("demo-1.0-py3-none-any.whl")
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("demo/core.py", b"x = 1\n" * 2000, compress_type=zipfile.ZIP_DEFLATED)
        with open(path, "rb") as fh:
            raw = bytearray(fh.read())
        start = 30 + len("demo/core.py")
        for i in range(start, start + 8):
            raw[i] ^= 0xFF
        with open(path, "wb") as fh:
            fh.write(raw)
        with self.assertRaises(ArtifactError):
            read_artifact(path)
        code, out, err = run_cli("diff", path, path)
        self.assertEqual((code, out), (2, b""))
        self.assertNotIn(b"Traceback", err)

    def assert_refused(self, reason, *args):
        """Exit 2 with one line on standard error, and one audit result with --audit-json."""
        code, out, err = run_cli("diff", *args)
        self.assertEqual((code, out), (2, b""))
        self.assertRegex(err, rb"\Arelease-drift: error: [^\n]*" + reason + rb"[^\n]*\n\Z")
        code, out, err = run_cli("diff", "--audit-json", *args)
        doc = json.loads(out)
        self.assertEqual((code, doc["exit"], doc["findings"], len(doc["errors"])), (2, 2, [], 1))
        self.assertNotIn(b"Traceback", err)

    def test_zip_name_marked_utf8_that_is_not_is_refused(self):
        good = write_zip(self.path("demo-1.0-py3-none-any.whl"), wheel_files("1.0"))
        bad = write_zip(self.path("demo-1.1-py3-none-any.whl"), {"demo/a\u00e9.py": b""})
        with open(bad, "rb") as fh:
            data = fh.read()
        with open(bad, "wb") as fh:
            fh.write(data.replace("a\u00e9".encode("utf-8"), b"a\xff\xfe"))
        self.assert_refused(b"utf-8", good, bad)

    def test_deeply_nested_package_json_is_refused(self):
        good = write_tar(self.path("demo-1.0.tgz"), {"package/package.json": b"{}"})
        bad = write_tar(self.path("demo-1.1.tgz"), {"package/package.json": b"[" * 200000})
        self.assert_refused(b"package.json is nested too deeply", good, bad)

    def test_garbage_is_an_error(self):
        path = self.path("x.tar.gz")
        with open(path, "wb") as fh:
            fh.write(b"not an archive")
        with self.assertRaises(ArtifactError):
            read_artifact(path)


class Directories(TempCase):
    def tree(self, name, files):
        root = self.path(name)
        for rel, data in files.items():
            full = os.path.join(root, *rel.split("/"))
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as fh:
                fh.write(data)
        return root

    def test_unpacked_sdist_reads_like_the_archive(self):
        files = {"PKG-INFO": b"x", "demo/a.py": b"y"}
        packed = read_artifact(write_tar(self.path("demo-1.0.tar.gz"),
                                         {"demo-1.0/" + n: d for n, d in files.items()}))
        unpacked = read_artifact(self.tree("demo-1.0", files))
        self.assertEqual((unpacked.kind, unpacked.files), (SDIST, packed.files))

    def test_unpacked_wheel_and_npm_package(self):
        self.assertEqual(read_artifact(self.tree("w", wheel_files("1.0"))).kind, WHEEL)
        art = read_artifact(self.tree("n", {"package.json": b"{}", "index.js": b""}))
        self.assertEqual((art.kind, sorted(art.files)), (NPM, ["index.js", "package.json"]))

    def test_directory_holding_only_the_top_directory_reads_from_inside(self):
        # Where `tar xzf` leaves an npm tarball or an sdist: one directory and nothing else.
        npm = read_artifact(self.tree("x", {"package/package.json": b"{}", "package/i.js": b""}))
        self.assertEqual((npm.kind, sorted(npm.files)), (NPM, ["i.js", "package.json"]))
        sdist = read_artifact(self.tree("y", {"demo-1.0/PKG-INFO": b"x", "demo-1.0/demo/a.py": b"y"}))
        self.assertEqual((sdist.kind, sorted(sdist.files)), (SDIST, ["PKG-INFO", "demo/a.py"]))

    def test_install_script_found_in_an_unpacked_tarball_directory(self):
        old = write_tar(self.path("p-1.0.tgz"), {"package/package.json": b'{"name": "p"}'})
        new = self.tree("p-1.1", {"package/package.json":
                                  b'{"name": "p", "scripts": {"postinstall": "node setup.js"}}'})
        code, out, err = run_cli("diff", old, new)
        self.assertEqual((code, err), (1, b""))
        self.assertIn(b"npm-script\tadded\tpackage.json\tpostinstall=node setup.js", out)

    def test_links_are_recorded_and_not_followed(self):
        root = self.tree("d", {"PKG-INFO": b"x", "sub/real.py": b"y"})
        outside = self.tree("outside", {"secret": b"s"})
        try:
            os.symlink("sub/real.py", os.path.join(root, "link.py"))
            os.symlink("sub", os.path.join(root, "linkdir"))
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not available")
        art = read_artifact(root)
        self.assertEqual(art.links, {"link.py": "sub/real.py", "linkdir": "sub"})
        self.assertEqual(sorted(art.files), ["PKG-INFO", "sub/real.py"])
        os.symlink(outside, os.path.join(root, "escape"))
        with self.assertRaisesRegex(ArtifactError, "points outside the artifact"):
            read_artifact(root)

    def test_limits_apply_to_a_directory(self):
        root = self.tree("d", {"a": b"x" * 600, "b": b"x" * 600})
        with self.assertRaisesRegex(ArtifactError, "larger than 500 bytes"):
            read_artifact(root, limits=(10, 500, 10 ** 6))
        with self.assertRaisesRegex(ArtifactError, "more than 1 members"):
            read_artifact(root, limits=(1, 1000, 10 ** 6))

    def test_diff_accepts_a_directory(self):
        old = write_tar(self.path("demo-1.0.tar.gz"), {"demo-1.0/PKG-INFO": b"x"})
        new = self.tree("demo-1.1", {"PKG-INFO": b"x", "extra.py": b"y"})
        code, out, err = run_cli("diff", old, new)
        self.assertEqual((code, err), (0, b""))  # a plain added file is not a finding
        self.assertIn(b"file\tadded\textra.py", out)


class DownloadDirectories(TempCase):
    """A directory as `fetch` fills it: package archives, not an unpacked artifact."""

    def folder(self, name):
        os.mkdir(self.path(name))
        return self.path(name)

    def sdist(self, folder, version, setup):
        return write_tar(os.path.join(folder, "demo-%s.tar.gz" % version), {
            "demo-%s/PKG-INFO" % version: b"Name: demo\n", "demo-%s/setup.py" % version: setup})

    def test_diff_of_two_download_directories_matches_diff_of_their_archives(self):
        old_file = self.sdist(self.folder("old"), "1.0", b"setup()\n")
        new_file = self.sdist(self.folder("new"), "1.1", b"import os\nsetup()\n")
        files = run_cli("diff", old_file, new_file)
        folders = run_cli("diff", self.path("old"), self.path("new"))
        self.assertEqual(folders, files)
        self.assertEqual(folders[0], 1)
        self.assertIn(b"build\tchanged\tsetup.py\tsetup.py\n", folders[1])

    def test_directory_holding_one_wheel_or_npm_tarball_reads_as_that_archive(self):
        whl = write_zip(os.path.join(self.folder("w"), "demo-1.0-py3-none-any.whl"),
                        wheel_files("1.0"))
        art = read_artifact(self.path("w"))
        self.assertEqual((art.kind, art.files), (WHEEL, read_artifact(whl).files))
        write_tar(os.path.join(self.folder("n"), "demo-1.0.0.tgz"),
                  {"package/package.json": b"{}", "package/index.js": b""})
        art = read_artifact(self.path("n"))
        self.assertEqual((art.kind, sorted(art.files)), (NPM, ["index.js", "package.json"]))

    def test_directory_holding_several_archives_is_refused(self):
        old = self.folder("old")
        for tag in ("cp39-cp39-manylinux_2_17_x86_64", "py3-none-any"):
            write_zip(os.path.join(old, "demo-1.0-%s.whl" % tag), wheel_files("1.0"))
        new = self.sdist(self.folder("new"), "1.1", b"setup()\n")
        with self.assertRaisesRegex(ArtifactError, "holds 2 package archives"):
            read_artifact(old)
        code, out, err = run_cli("diff", old, new)
        self.assertEqual((code, out), (2, b""))
        self.assertIn(b"demo-1.0-cp39-cp39-manylinux_2_17_x86_64.whl, demo-1.0-py3-none-any.whl",
                      err)
        self.assertIn(b"give the one to compare as a file", err)

    def test_archive_beside_other_files_is_refused(self):
        folder = self.folder("d")
        self.sdist(folder, "1.0", b"setup()\n")
        with open(os.path.join(folder, ".DS_Store"), "wb") as fh:
            fh.write(b"x")
        with self.assertRaisesRegex(ArtifactError, "demo-1.0.tar.gz and other files"):
            read_artifact(folder)

    def test_unpacked_artifact_holding_an_archive_reads_as_before(self):
        folder = self.folder("demo-1.0")
        with open(os.path.join(folder, "PKG-INFO"), "wb") as fh:
            fh.write(b"x")
        write_zip(os.path.join(folder, "data.zip"), {"a": b""})
        art = read_artifact(folder)
        self.assertEqual((art.kind, sorted(art.files)), (SDIST, ["PKG-INFO", "data.zip"]))


class MacMetadata(TempCase):
    def test_metadata_file_beside_the_top_directory_is_kept_as_a_file(self):
        art = read_artifact(write_tar(self.path("demo-1.0.tar.gz"), {
            "._demo-1.0": b"meta", "demo-1.0/PKG-INFO": b"x", "demo-1.0/._a.py": b"m"}))
        self.assertEqual(art.kind, SDIST)
        self.assertEqual(art.files, {"._demo-1.0": b"meta", "PKG-INFO": b"x", "._a.py": b"m"})

    def test_other_top_level_files_are_still_refused(self):
        path = write_tar(self.path("d.tar.gz"), {"notes.txt": b"", "demo-1.0/PKG-INFO": b"x"})
        with self.assertRaisesRegex(ArtifactError, "top-level"):
            read_artifact(path)

    def test_metadata_name_already_inside_is_refused(self):
        path = write_tar(self.path("d.tar.gz"), {"._x": b"1", "demo-1.0/._x": b"2"})
        with self.assertRaisesRegex(ArtifactError, "duplicate member"):
            read_artifact(path)


class EdgeCases(TempCase):
    def test_empty_wheel_reads_with_no_files(self):
        art = read_artifact(write_zip(self.path("demo-1.0-py3-none-any.whl"), {}))
        self.assertEqual((art.kind, art.files, art.links), (WHEEL, {}, {}))

    def test_empty_sdist_is_an_error(self):
        with self.assertRaises(ArtifactError):
            read_artifact(write_tar(self.path("demo-1.0.tar.gz"), {}))

    def test_member_exactly_at_the_size_cap_is_read(self):
        path = write_zip(self.path("demo-1.0-py3-none-any.whl"), {"a": b"x" * 100, "b": b"y" * 100})
        art = read_artifact(path, limits=(2, 100, 200))
        self.assertEqual(sorted(art.files), ["a", "b"])
        for limits in ((1, 100, 200), (2, 99, 200), (2, 100, 199)):
            with self.assertRaises(ArtifactError):
                read_artifact(path, limits=limits)

    def test_unicode_member_names_are_kept(self):
        name = "demo-1.0/café/日本.py"
        art = read_artifact(write_tar(self.path("demo-1.0.tar.gz"), {name: b"x = 1\n",
                                                                       "demo-1.0/PKG-INFO": b""}))
        self.assertIn("café/日本.py", art.files)

    def test_sdist_without_setup_py_is_an_sdist(self):
        art = read_artifact(write_tar(self.path("demo-1.0.tar.gz"),
                                      {"demo-1.0/pyproject.toml": b"[project]\nname = 'demo'\n"}))
        self.assertEqual(art.kind, SDIST)

    def test_npm_package_without_scripts(self):
        art = read_artifact(write_tar(self.path("demo-1.0.0.tgz"),
                                      {"package/package.json": b'{"name": "demo"}'}))
        self.assertEqual(art.kind, NPM)
