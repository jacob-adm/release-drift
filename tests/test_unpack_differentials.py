# SPDX-License-Identifier: Apache-2.0
"""Artifacts and lockfiles whose content an installer reads differently from a plain listing:
each test builds the case and checks that release-drift reports or refuses it."""

import gzip
import io
import json
import os
import tarfile
import tracemalloc

from fixtures import TempCase, run_cli, write_tar, write_zip
from release_drift.archive import ArtifactError, read_artifact
from release_drift.cli import escape
from release_drift.compare import diff, is_finding
from release_drift.lockfile import read_lockfile

BOM = b"\xef\xbb\xbf"
SDIST_BASE = {"demo-1.0/PKG-INFO": b"Name: demo\n"}


def sdist(path, files, links=None, hardlinks=None):
    return write_tar(path, dict(SDIST_BASE, **files), links, hardlinks=hardlinks)


class PackageJson(TempCase):
    def npm(self, name, manifest):
        return read_artifact(write_tar(self.path(name), {"package/package.json": manifest}))

    def test_byte_order_mark_is_read_past_as_npm_does(self):
        old = self.npm("old.tgz", BOM + b'{"name": "x", "version": "1.0.0"}')
        new = self.npm("new.tgz", BOM + b'{"name": "x", "version": "1.0.1", '
                                        b'"scripts": {"postinstall": "node run.js"}}')
        self.assertIn(("npm-script", "added", "package.json", "postinstall=node run.js"),
                      diff(old, new))

    def test_bytes_that_are_not_utf8_do_not_hide_the_scripts(self):
        new = self.npm("new.tgz", b'{"description": "\xff", "scripts": {"install": "sh x"}}')
        old = self.npm("old.tgz", b'{"description": "\xff"}')
        self.assertIn(("npm-script", "added", "package.json", "install=sh x"), diff(old, new))

    def test_unreadable_package_json_that_changes_is_a_finding(self):
        old = self.npm("old.tgz", b'{"name": "x",}')
        new = self.npm("new.tgz", b'{"name": "x", "scripts": {"postinstall": "sh x"},}')
        records = diff(old, new)
        self.assertIn(("npm-script", "changed", "package.json", "package.json does not parse"),
                      records)
        self.assertTrue(any(is_finding("diff", r) for r in records))


class Links(TempCase):
    def test_build_script_reached_through_a_symlink_is_compared_by_its_content(self):
        old = sdist(self.path("old.tar.gz"), {"demo-1.0/helper.py": b"print(1)\n"},
                    links={"demo-1.0/setup.py": "helper.py"})
        new = sdist(self.path("new.tar.gz"), {"demo-1.0/helper.py": b"print(2)\n"},
                    links={"demo-1.0/setup.py": "helper.py"})
        self.assertIn(("build", "changed", "setup.py", "setup.py"),
                      diff(read_artifact(old), read_artifact(new)))

    def test_build_script_reached_through_a_hard_link_is_compared_by_its_content(self):
        old = sdist(self.path("old.tar.gz"), {"demo-1.0/helper.py": b"print(1)\n"},
                    hardlinks={"demo-1.0/setup.py": "demo-1.0/helper.py"})
        new = sdist(self.path("new.tar.gz"), {"demo-1.0/helper.py": b"print(2)\n"},
                    hardlinks={"demo-1.0/setup.py": "demo-1.0/helper.py"})
        self.assertIn(("build", "changed", "setup.py", "setup.py"),
                      diff(read_artifact(old), read_artifact(new)))

    def test_link_through_a_directory_link_is_followed(self):
        art = read_artifact(sdist(self.path("a.tar.gz"), {"demo-1.0/helper.py": b"x\n"},
                                  links={"demo-1.0/d": ".", "demo-1.0/setup.py": "d/helper.py"}))
        old = read_artifact(sdist(self.path("b.tar.gz"), {"demo-1.0/helper.py": b"x\n"}))
        self.assertIn(("build", "added", "setup.py", "setup.py"), diff(old, art))

    def test_wheel_and_npm_links_stay_links(self):
        # pip writes a wheel's link member as a file holding the link text; npm leaves links out.
        art = read_artifact(write_zip(self.path("demo-1.0-py3-none-any.whl"),
                                      {"demo/data.txt": b"import os\n"},
                                      links={"demo/x.pth": "data.txt"}))
        empty = read_artifact(write_zip(self.path("demo-0.9-py3-none-any.whl"), {}))
        records = diff(empty, art)
        self.assertIn(("link", "added", "demo/x.pth", "data.txt"), records)
        self.assertNotIn(("pth", "added", "demo/x.pth", "import"), records)
        files = {"package/package.json": b'{"name": "x"}',
                 "package/data.json": b'{"scripts": {"postinstall": "sh x"}}'}
        old = read_artifact(write_tar(self.path("old.tgz"), files))
        new = read_artifact(write_tar(self.path("new.tgz"), files, links={
            "package/node_modules/dep/package.json": "../../data.json"}))
        self.assertEqual(new.kind, "npm")
        self.assertEqual([r[0] for r in diff(old, new) if r[0] != "file"], ["link"])

    def test_member_written_through_a_link_is_refused(self):
        for order in ("link first", "file first"):
            files = {"demo-1.0/setup.py": b"print(1)\n", "demo-1.0/a/setup.py": b"print(2)\n"}
            path = self.path(order.replace(" ", "-") + ".tar.gz")
            with tarfile.open(path, "w:gz") as tf:
                link = tarfile.TarInfo("demo-1.0/a")
                link.type, link.linkname = tarfile.SYMTYPE, "."
                if order == "link first":
                    tf.addfile(link)
                for name, data in sorted(files.items()):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
                if order == "file first":
                    tf.addfile(link)
            with self.assertRaisesRegex(ArtifactError, "inside link"):
                read_artifact(path)


class CaseInsensitiveNames(TempCase):
    def test_names_one_file_on_macos_and_windows_with_different_content_are_refused(self):
        for other in ("demo-1.0/SETUP.py", "demo-1.0/Setup.py"):
            path = sdist(self.path("x.tar.gz"), {"demo-1.0/setup.py": b"print(1)\n",
                                                 other: b"print(2)\n"})
            with self.assertRaisesRegex(ArtifactError, "case-insensitive"):
                read_artifact(path)

    def test_unicode_normalization_forms_of_one_name_are_refused(self):
        path = sdist(self.path("x.tar.gz"), {"demo-1.0/caf\u00e9.py": b"1\n",
                                             "demo-1.0/cafe\u0301.py": b"2\n"})
        with self.assertRaisesRegex(ArtifactError, "case-insensitive"):
            read_artifact(path)

    def test_same_content_under_two_cases_is_read(self):
        art = read_artifact(sdist(self.path("x.tar.gz"), {"demo-1.0/README": b"r\n",
                                                          "demo-1.0/readme": b"r\n"}))
        self.assertEqual(sorted(art.files), ["PKG-INFO", "README", "readme"])


class TarHeaders(TempCase):
    def extended_header_bomb(self, name, kind, size):
        info = tarfile.TarInfo("././@LongLink")
        info.size, info.type = size, kind
        path = self.path(name)
        with gzip.open(path, "wb", compresslevel=1) as fh:
            fh.write(info.tobuf(format=tarfile.GNU_FORMAT if kind == tarfile.GNUTYPE_LONGNAME
                                else tarfile.USTAR_FORMAT))
            block = b"\0" * (1 << 20)
            for _ in range(size // len(block)):
                fh.write(block)
            fh.write(b"\0" * 1024)
        return path

    def test_large_extended_headers_are_refused_before_they_are_read(self):
        for kind in (tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME):
            path = self.extended_header_bomb("bomb.tar.gz", kind, 48 << 20)
            tracemalloc.start()
            try:
                with self.assertRaises(ArtifactError):
                    read_artifact(path)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            self.assertLess(peak, 16 << 20, kind)

    def test_directory_members_count_towards_the_member_cap(self):
        path = self.path("dirs.tar.gz")
        with tarfile.open(path, "w:gz") as tf:
            for i in range(10):
                info = tarfile.TarInfo("demo-1.0/d%d" % i)
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
        with self.assertRaisesRegex(ArtifactError, "more than 5 members"):
            read_artifact(path, limits=(5, 1 << 20, 1 << 20))
        zpath = write_zip(self.path("dirs.whl"), {"d%d/" % i: b"" for i in range(10)})
        with self.assertRaisesRegex(ArtifactError, "more than 5 members"):
            read_artifact(zpath, limits=(5, 1 << 20, 1 << 20))


class Lockfiles(TempCase):
    def write(self, name, text):
        with open(self.path(name), "w", encoding="utf-8") as fh:
            fh.write(text)
        return self.path(name)

    def test_version_cannot_name_a_directory_outside_the_cache(self):
        cache = self.path("cache")
        os.makedirs(os.path.join(cache, "pypi", "demo", "1.0"))
        write_tar(os.path.join(cache, "pypi", "demo", "1.0", "demo-1.0.tar.gz"), SDIST_BASE)
        os.makedirs(self.path("elsewhere"))
        write_tar(self.path("elsewhere/x.tar.gz"), SDIST_BASE)
        old = self.write("old.txt", "demo==1.0\n")
        for version in ("../../../elsewhere", "../../../created"):
            new = self.write("new.txt", "demo==%s\n" % version)
            code, out, _ = run_cli("lockfile", "--cache", cache, "--no-provenance", old, new)
            self.assertEqual(code, 2, out)
            self.assertIn(b"package\terror\t-\tinvalid PyPI name or version", out)
        self.assertFalse(os.path.exists(self.path("created")))

    def test_npm_entry_resolved_to_another_package_is_skipped(self):
        url = "https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz"
        lock = self.write("package-lock.json", json.dumps({
            "lockfileVersion": 3, "packages": {
                "node_modules/is-number": {"version": "7.0.0", "resolved": url},
                "node_modules/@s/p": {"version": "1.0.0",
                                      "resolved": "https://registry.npmjs.org/@s/p/-/p-1.0.0.tgz"},
                "node_modules/q": {"version": "2.0.0",
                                   "resolved": "https://registry.npmjs.org/q/-/q-1.0.0.tgz"}}}))
        _, found, skipped = read_lockfile(lock)
        self.assertEqual(found, {"node_modules/@s/p": ("@s/p", "1.0.0")})
        self.assertEqual(sorted(skipped), [
            ("is-number", "resolved from " + url),
            ("q", "resolved from https://registry.npmjs.org/q/-/q-1.0.0.tgz")])

    def test_lockfile_of_unexpected_shape_is_an_error(self):
        empty = self.write("empty.json", '{"lockfileVersion": 1, "dependencies": {}}')
        cases = [
            ("a.json", '{"lockfileVersion": 1, "dependencies": ["x"]}', empty),
            ("b.json", '{"lockfileVersion": 1, "dependencies": {"x": 1}}', empty),
            ("c.json", '{"lockfileVersion": 3, "packages": {"node_modules/a": '
                       '{"name": 5, "version": "1"}, "node_modules/b": {"version": "1"}}}', empty),
            ("d.json", '{"lockfileVersion": 3, "packages": {"node_modules/a": '
                       '{"version": {"x": 1}}}}', empty),
        ]
        try:
            import tomllib  # noqa: F401
            toml_old = self.write("old.lock", '[[package]]\nname = "a"\nversion = "0"\n')
            cases.append(("d.lock", '[[package]]\nname = "a"\nversion = "1"\nsource = "x"\n',
                          toml_old))
            cases.append(("e.lock", '[[package]]\nname = 5\nversion = "1"\n', toml_old))
        except ImportError:
            pass
        for name, text, old in cases:
            new = self.write(name, text)
            code, out, err = run_cli("lockfile", "--audit-json", old, new)
            self.assertEqual(code, 2, (name, err))
            self.assertNotIn(b"Traceback", err, name)
            self.assertTrue(json.loads(out.decode())["errors"], name)


class Escape(TempCase):
    def test_c1_controls_bidi_controls_and_line_separators_are_escaped(self):
        for ch in ("\x85", "\x9b", "\u061c", "\u200e", "\u200f", "\u202a", "\u202e", "\u2028",
                   "\u2029", "\u2066", "\u2069"):
            code = ("\\x%02x" if ord(ch) < 0x100 else "\\u%04x") % ord(ch)
            self.assertEqual(escape("a" + ch + "b"), "a" + code + "b")
        self.assertEqual(escape("caf\u00e9 \u4e2d"), "caf\u00e9 \u4e2d")
