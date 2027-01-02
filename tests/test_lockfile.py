# SPDX-License-Identifier: Apache-2.0
"""lockfile: read each format, list version changes, and diff upgraded packages from
artifacts placed in --cache, so no test uses the network."""

import base64
import io
import json
import os
import sys
import unittest
from unittest import mock

from fixtures import MALICIOUS_PTH, TempCase, run_cli, wheel_files, write_tar, write_zip

from release_drift import cli, fetch
from release_drift.lockfile import artifact_pair, changes, read_lockfile


def npm_lock(deps):
    packages = {"": {"name": "app", "version": "1.0.0"}}
    for path, version in deps.items():
        name = path.split("node_modules/")[-1]
        packages["node_modules/" + path] = {
            "version": version,
            "resolved": "https://registry.npmjs.org/%s/-/%s-%s.tgz" % (name, name.split("/")[-1], version)}
    return json.dumps({"name": "app", "lockfileVersion": 3, "packages": packages})


class Formats(TempCase):
    def read(self, name, text):
        with open(self.path(name), "w") as fh:
            fh.write(text)
        return read_lockfile(self.path(name))

    def test_npm_versions_by_install_path(self):
        registry, found, skipped = self.read("a.json", npm_lock(
            {"left-pad": "1.0.0", "@s/x": "2.0.0", "a/node_modules/left-pad": "0.9.0"}))
        self.assertEqual(registry, "npm")
        self.assertEqual(sorted(found.values()), [("@s/x", "2.0.0"), ("left-pad", "0.9.0"), ("left-pad", "1.0.0")])
        self.assertEqual(skipped, [])

    def test_npm_link_and_git_are_skipped(self):
        lock = {"lockfileVersion": 3, "packages": {
            "node_modules/local": {"resolved": "../local", "link": True},
            "node_modules/g": {"version": "1.0.0", "resolved": "git+ssh://git@github.com/x/g.git#abc"}}}
        _, found, skipped = self.read("b.json", json.dumps(lock))
        self.assertEqual(found, {})
        self.assertEqual([n for n, _ in skipped], ["local", "g"])

    def test_npm_lockfile_version_1(self):
        lock = {"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {
            "b": {"version": "2.0.0"}}}}}
        _, found, _ = self.read("c.json", json.dumps(lock))
        self.assertEqual(sorted(found.values()), [("a", "1.0.0"), ("b", "2.0.0")])

    def test_requirements_pins_and_skips(self):
        text = ("# pip-compile output\nRequests[socks]==2.31.0 \\\n    --hash=sha256:abc\n"
                "zope.interface==6.0 ; python_version >= '3.8'\n-e .\nflask>=2\n")
        registry, found, skipped = self.read("r.txt", text)
        self.assertEqual(registry, "pypi")
        self.assertEqual(found, {"requests": ("requests", "2.31.0"), "zope-interface": ("zope-interface", "6.0")})
        self.assertEqual([n for n, _ in skipped], ["-e", "flask>=2"])

    @unittest.skipIf(sys.version_info < (3, 11), "tomllib needs Python 3.11")
    def test_uv_and_poetry(self):
        uv = ('version = 1\n[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { editable = "." }\n'
              '[[package]]\nname = "Idna"\nversion = "3.7"\nsource = { registry = "https://pypi.org/simple" }\n')
        _, found, skipped = self.read("uv.lock", uv)
        self.assertEqual((found, [n for n, _ in skipped]), ({"idna": ("idna", "3.7")}, ["app"]))
        poetry = ('[[package]]\nname = "six"\nversion = "1.16.0"\n\n[[package]]\nname = "x"\nversion = "1"\n'
                  '[package.source]\ntype = "git"\nurl = "https://github.com/x/x"\n')
        _, found, skipped = self.read("poetry.lock", poetry)
        self.assertEqual((found, [n for n, _ in skipped]), ({"six": ("six", "1.16.0")}, ["x"]))

    def test_changes(self):
        old = {"a": ("a", "1"), "b": ("b", "1"), "c": ("c", "1")}
        new = {"a": ("a", "2"), "b": ("b", "1"), "d": ("d", "1")}
        self.assertEqual(changes(old, new), ([("a", "1", "2")], [("d", "1")], [("c", "1")]))


class Command(TempCase):
    def setUp(self):
        super().setUp()
        self.cache = self.path("cache")

    def cached(self, registry, name, version, filename, writer, files):
        directory = os.path.join(self.cache, registry, name.replace("/", "+"), version)
        os.makedirs(directory)
        writer(os.path.join(directory, filename), files)

    def locks(self, old, new, name="requirements.txt"):
        for which, text in (("old", old), ("new", new)):
            os.makedirs(self.path(which), exist_ok=True)
            with open(os.path.join(self.path(which), name), "w") as fh:
                fh.write(text)
        return os.path.join(self.path("old"), name), os.path.join(self.path("new"), name)

    def run_lock(self, old, new, *extra):
        return run_cli("lockfile", old, new, "--cache", self.cache, "--no-provenance", *extra)

    def test_pth_added_in_an_upgrade_is_a_finding(self):
        self.cached("pypi", "demo", "1.0", "demo-1.0-py3-none-any.whl", write_zip, wheel_files("1.0"))
        self.cached("pypi", "demo", "1.1", "demo-1.1-py3-none-any.whl", write_zip,
                    wheel_files("1.1", {"demo_init.pth": MALICIOUS_PTH}))
        old, new = self.locks("demo==1.0\nsix==1.16.0\n", "demo==1.1\nsix==1.16.0\nidna==3.7\n")
        code, out, err = self.run_lock(old, new, "--type", "wheel")
        lines = out.decode().splitlines()
        self.assertEqual((code, err), (1, b""))
        self.assertTrue(any(l.startswith("demo\t1.0\t1.1\tpth\tadded\tdemo_init.pth\t") for l in lines), lines)
        self.assertIn("idna\t-\t3.7\tpackage\tadded\t-\tnot compared", lines)
        self.assertFalse(any(l.startswith("six\t") for l in lines), lines)

    def both(self, sdist=({}, {}), wheel=({}, {}), tags=("py3-none-any",) * 2, more=(), unread=()):
        """The audit result of demo 1.0 -> 1.1, and the exit status. None: that kind is not published.
        MORE has (version, tag, extra files) of other wheels. UNREAD has (version, file name) that the
        registry lists and that cannot be downloaded; the registry is asked only then."""
        wheels = [(v, tags[i], wheel[i]) for i, v in enumerate(("1.0", "1.1")) if wheel[i] is not None]
        for i, version in enumerate(("1.0", "1.1")):
            os.makedirs(os.path.join(self.cache, "pypi", "demo", version))
            if sdist[i] is not None:
                top = "demo-%s/" % version
                files = dict({"PKG-INFO": b"Name: demo\n", "src/demo/core.py": b"x = %d\n" % i}, **sdist[i])
                write_tar(os.path.join(self.cache, "pypi", "demo", version, top[:-1] + ".tar.gz"),
                          {top + n: d for n, d in files.items()})
        for version, tag, extra in wheels + list(more):
            files = dict(wheel_files(version), **{"demo/core.py": b"x = %s\n" % version[-1:].encode()})
            write_zip(os.path.join(self.cache, "pypi", "demo", version, "demo-%s-%s.whl" % (version, tag)),
                      dict(files, **extra))

        def registry(name, version):
            names = os.listdir(os.path.join(self.cache, "pypi", "demo", version)) + [n for v, n in unread if v == version]
            kinds = {".whl": "bdist_wheel", ".egg": "bdist_egg"}
            return [(n, "https://x.invalid/" + n, "sha256", "0", kinds.get(n[-4:], "sdist"))
                    for n in sorted(set(names))]
        out = io.TextIOWrapper(io.BytesIO())
        # In this process, so that the registry can be replaced: these tests use no network.
        with mock.patch("release_drift.lockfile.pypi_files", side_effect=registry) as asked, \
                mock.patch("release_drift.lockfile._get", side_effect=fetch.FetchError("offline")), \
                mock.patch("release_drift.cli.provenance", return_value=[]), mock.patch("sys.stdout", out):
            code = cli.main(["lockfile", *self.locks("demo==1.0\n", "demo==1.1\n"), "--cache", self.cache,
                             "--type", "both", "--audit-json"] + ([] if unread else ["--no-provenance"]))
        self.assertEqual(asked.called, bool(unread))
        result = json.loads(out.buffer.getvalue())
        self.assertEqual(result["exit"], code)
        return code, result

    def rules(self, result, *severities):
        return sorted((f["rule"].split(".", 1)[1], f["evidence"].get("path")) for f in result["findings"]
                      if f["severity"] in (severities or ("high", "medium")))

    def test_both_finds_what_only_the_wheel_has(self):
        code, result = self.both(wheel=({}, {"demo_init.pth": MALICIOUS_PTH}))
        self.assertEqual(code, 1)
        self.assertEqual(self.rules(result, "high"), [("pth.added", "demo-1.1-py3-none-any.whl/demo_init.pth")])
        self.assertIn("demo-1.1-py3-none-any.whl/demo_init.pth", [f for f in result["findings"]
                                                                  if f["severity"] == "high"][0]["message"])

    def test_both_finds_what_only_the_sdist_has(self):
        code, result = self.both(sdist=({}, {"setup.py": b"import os\n"}))
        self.assertEqual((code, self.rules(result)), (1, [("build.added", "setup.py")]))

    def test_both_tells_a_dependency_and_a_changed_file_once(self):
        meta = b"Metadata-Version: 2.1\nName: demo\nVersion: 1.1\nRequires-Dist: evil\n"
        code, result = self.both(sdist=({}, {"PKG-INFO": meta}),
                                 wheel=({}, {"demo-1.1.dist-info/METADATA": meta}))
        self.assertEqual((code, self.rules(result)), (1, [("dependency.added", "PKG-INFO")]))
        changed = [f["evidence"]["path"] for f in result["findings"] if f["rule"] == "release-drift.file.changed"]
        self.assertIn("src/demo/core.py", changed)
        self.assertNotIn("demo-1.1-py3-none-any.whl/demo/core.py", changed)

    def test_both_keeps_a_dependency_only_the_wheel_has(self):
        meta = b"Metadata-Version: 2.1\nName: demo\nVersion: 1.1\nRequires-Dist: evil\n"
        code, result = self.both(wheel=({}, {"demo-1.1.dist-info/METADATA": meta}))
        self.assertEqual((code, [r for r, _ in self.rules(result)]), (1, ["dependency.added"]))

    def test_both_a_rebuilt_compiled_file_is_information(self):
        elf, blob = b"\x7fELF\x02\x01\x01" + b"\0" * 9, base64.b64encode(bytes(range(256)) * 3)
        code, result = self.both(wheel=({"demo/_c.so": elf + b"1"}, {"demo/_c.so": elf + b"2\n'" + blob + b"'\n"}))
        self.assertEqual((code, self.rules(result)), (0, []))
        path = "demo-1.1-py3-none-any.whl/demo/_c.so"
        self.assertEqual([r for r in self.rules(result, "info") if r[1] == path and r[0] != "file.changed"],
                         [("blob.added", path), ("native.changed", path)])

    def test_both_a_new_compiled_file_or_a_string_in_code_is_a_finding(self):
        elf, blob = b"\x7fELF\x02\x01\x01" + b"\0" * 9, base64.b64encode(bytes(range(256)) * 3)
        code, result = self.both(wheel=({}, {"demo/_c.so": elf, "demo/b.py": b"p = '" + blob + b"'\n"}))
        self.assertEqual((code, [r for r, _ in self.rules(result)]), (1, ["blob.added", "native.added"]))

    def said(self, result):
        return [f["record"]["detail"] for f in result["findings"] if f["rule"] == "release-drift.package.not-compared"]

    def test_both_says_which_kind_is_not_published(self):
        code, result = self.both(sdist=(None, None), wheel=({}, {"demo_init.pth": MALICIOUS_PTH}))
        self.assertEqual((code, result["errors"], self.rules(result, "high")[0][0]), (1, [], "pth.added"))
        self.assertEqual(self.said(result), ["no sdist of demo 1.1 in the cache"])

    def test_both_reads_a_large_compiled_file(self):
        elf = b"\x7fELF\x02\x01\x01" + b"\0" * (65 << 20)
        code, result = self.both(wheel=({"c.so": elf + b"1"}, {"c.so": elf + b"2"}))
        self.assertEqual((code, result["errors"], self.rules(result)), (0, [], []))

    def test_both_refuses_a_large_text_file_that_starts_like_a_compiled_one(self):
        code, result = self.both(wheel=({}, {"x.pth": b"\x7fELF" + b"\n" * (65 << 20)}))
        self.assertEqual(code, 2)
        self.assertIn("member 'x.pth' is larger than", result["errors"][0]["message"])

    def test_both_without_enough_memory_is_an_error_of_that_file(self):
        real = cli.read_artifact
        with mock.patch.object(cli, "read_artifact", lambda p: (_ for _ in ()).throw(MemoryError()) if p.endswith(".whl") else real(p)):
            code, result = self.both(sdist=({}, {"setup.py": b"import os\n"}))
        self.assertEqual(code, 2)
        self.assertIn("wheel: not enough memory to compare it", result["errors"][0]["message"])
        self.assertEqual(self.rules(result), [("build.added", "setup.py")])

    def test_both_when_the_new_version_has_no_wheel(self):
        code, result = self.both(wheel=({}, None))
        self.assertEqual((code, result["errors"], self.said(result)), (0, [], ["no wheel of demo 1.1 in the cache"]))

    def test_both_a_first_wheel_is_compared_with_the_sdist(self):
        needs = b"Name: demo\nRequires-Dist: six\n"
        meta = {"demo-1.1.dist-info/METADATA": b"Name: demo\nVersion: 1.1\nRequires-Dist: six\n"}
        code, result = self.both(sdist=({"PKG-INFO": needs},) * 2, wheel=(None, meta))
        self.assertEqual((code, self.rules(result)), (0, []))
        self.tearDown()
        self.setUp()
        code, result = self.both(sdist=({"PKG-INFO": needs},) * 2, wheel=(None, dict(meta, **{"x.pth": MALICIOUS_PTH})))
        self.assertEqual((code, self.rules(result)), (1, [("pth.added", "demo-1.1-py3-none-any.whl/x.pth")]))

    def test_both_a_first_sdist_is_compared_with_the_wheel(self):
        code, result = self.both(sdist=(None, {"setup.py": b"import os\n"}))
        self.assertEqual((code, self.rules(result)), (1, [("build.added", "setup.py")]))

    def test_both_a_first_sdist_with_what_the_wheel_had_is_not_a_finding(self):
        had = {"x.pth": MALICIOUS_PTH}
        code, result = self.both(sdist=(None, had), wheel=(had, had))
        self.assertEqual((code, self.rules(result)), (0, []))

    def test_both_other_tags_do_not_hide_a_wheel(self):
        bad, linux = {"x.pth": MALICIOUS_PTH}, "cp312-cp312-manylinux_2_17_x86_64"
        for name, args in {
                "another tag for every platform": dict(wheel=({}, bad), tags=("py2.py3-none-any", "py3-none-any")),
                "one of two such tags": dict(wheel=({}, bad), tags=("py2.py3-none-any", "py3-none-any"),
                                             more=[("1.1", "py2-none-any", {})]),
                "only for one platform now": dict(wheel=({}, bad), tags=("py3-none-any", linux)),
                "for Linux beside one for all": dict(more=[("1.1", linux, bad)]),
                "a second tag set": dict(more=[("1.1", "1-py3-abi3.none-any", bad)]),
                "a platform twice": dict(more=[("1.1", "1-py3-none-any.any", bad)]),
                "another case": dict(more=[("1.1", "1-py3-none-Any", bad)]),
                "every platform and one more": dict(more=[("1.1", "1-py3-none-any.win_amd64", bad)]),
                "Linux in another case": dict(more=[("1.1", "cp312-cp312-ManyLinux_2_17_X86_64", bad)]),
                "already in a wheel nobody compared": dict(
                    wheel=({}, bad), tags=(linux, "py3-none-any"), more=[("1.0", "py3-none-win32", bad)]),
                "already in one, and no wheel for Linux": dict(
                    wheel=(bad, bad), tags=("py3-none-win32", "py3-none-any")),
                "already in another wheel for Linux": dict(
                    wheel=({}, bad), tags=(linux, "py3-none-manylinux_2_17_x86_64"),
                    more=[("1.0", "py3-none-manylinux_2_99_x86_64", bad)]),
                "the same, for the same Python": dict(
                    wheel=({}, bad), tags=(linux, "cp310-cp310-manylinux_2_17_x86_64"),
                    more=[("1.0", "cp310-cp310-manylinux_2_17_x86_64", bad)]),
                "the highest build number": dict(tags=(linux, linux), more=[
                    ("1.1", "9-" + linux, {}), ("1.1", "10-" + linux, bad)]),
                "a build number with a letter": dict(tags=(linux, linux), more=[
                    ("1.1", "1a-" + linux, {}), ("1.1", "1b-" + linux, bad)]),
                "for a newer Linux": dict(tags=(linux, linux), more=[
                    ("1.1", "cp312-cp312-manylinux_2_28_x86_64", bad)]),
                "for one more Python": dict(tags=(linux, linux), more=[
                    ("1.1", "cp311.cp312-cp312-manylinux_2_28_x86_64", bad)]),
                "for one more ABI": dict(tags=(linux, linux), more=[
                    ("1.1", "cp312-cp312.abi3-manylinux_2_28_x86_64", bad)]),
                "already in the sdist, and the first wheel": dict(
                    sdist=(bad, bad), wheel=(None, bad)),
                "a build number": dict(more=[("1.1", "1-py3-none-any", bad)]),
                "a build number, for Linux": dict(tags=(linux, linux), more=[("1.1", "1-" + linux, bad)]),
                "only for a Mac": dict(wheel=({}, bad), tags=(linux, "cp312-cp312-macosx_11_0_arm64"))}.items():
            with self.subTest(name):
                self.tearDown()
                self.setUp()
                code, result = self.both(**args)
                self.assertEqual((code, [r for r, _ in self.rules(result, "high")]), (1, ["pth.added"]))

    def test_both_pairs_the_same_python_when_the_platform_is_written_otherwise(self):
        elf, a, b = b"\x7fELF\x02\x01\x01" + b"\0" * 9, "manylinux_2_17_x86_64.manylinux2014_x86_64", \
            "manylinux2014_x86_64.manylinux_2_17_x86_64"
        code, result = self.both(wheel=({"c.cp311.so": elf + b"1"}, {"c.cp311.so": elf + b"2"}),
                                 tags=("cp311-cp311-" + a, "cp311-cp311-" + b),
                                 more=[("1.0", "cp310-cp310-" + a, {"c.cp310.so": elf})])
        self.assertEqual((code, self.rules(result)), (0, []))

    def test_both_a_string_in_one_wheel_does_not_hide_it_in_another(self):
        elf, blob = b"\x7fELF\x02\x01\x01" + b"\0" * 9, base64.b64encode(bytes(range(256)) * 3)
        linux = "cp312-cp312-manylinux_2_17_x86_64"
        code, result = self.both(wheel=({"demo/_n.so": elf}, {"demo/_n.so": elf + b"\n'" + blob + b"'\n"}), more=[
            ("1.0", linux, {}), ("1.1", linux, {"demo/__init__.py": b"exec('" + blob + b"')\n"})])
        self.assertEqual((code, self.rules(result)), (1, [("blob.added", "demo-1.1-%s.whl/demo/__init__.py" % linux)]))

    def test_both_without_a_file_to_compare_is_an_error(self):
        for sdist, wheel in ((({}, None), ({}, None)), ((None, {}), (None, {}))):
            self.tearDown()
            self.setUp()
            code, result = self.both(sdist=sdist, wheel=wheel, unread=[("1.1", "demo-1.1-py3.egg"), ("1.0", "demo-1.0-py3.egg")])
            self.assertEqual((code, len(result["errors"])), (2, 1))

    def test_wheel_asks_the_registry_when_the_cache_holds_some_of_the_wheels(self):
        mac, linux = "cp39-cp39-macosx_11_0_arm64", "cp312-cp312-manylinux_2_%d_x86_64"
        for version, glibc in (("1.0", 17), ("1.1", 28)):
            self.cached("pypi", "demo", version, "demo-%s-%s.whl" % (version, linux % glibc), write_zip, wheel_files(version))
        with mock.patch("release_drift.lockfile.pypi_files", lambda n, v: [("demo-%s-%s.whl" % (v, mac),) + ("",) * 4]), \
                mock.patch("release_drift.lockfile._fetch_one_wheel") as got:
            paths = artifact_pair("pypi", "demo", "1.0", "1.1", self.cache, "wheel")
        self.assertEqual([os.path.basename(p) for p in paths], ["demo-%s-%s.whl" % (v, mac) for v in ("1.0", "1.1")])
        self.assertEqual(got.call_count, 2)

    def test_both_a_startup_file_that_every_old_wheel_has_is_known(self):
        had, linux = {"x.pth": MALICIOUS_PTH}, "cp3%d-cp3%d-manylinux_2_17_x86_64"
        code, result = self.both(wheel=(had, had), tags=(linux % (12, 12),) * 2, more=[
            ("1.0", linux % (11, 11), had), ("1.1", linux % (11, 11), had)])
        self.assertEqual((code, self.rules(result)), (0, []))

    def test_both_pairs_wheels_for_a_mac(self):
        elf, arm = b"\x7fELF\x02\x01\x01" + b"\0" * 9, "cp312-cp312-macosx_1%d_0_arm64"
        for name, args in {"one more platform": dict(tags=(arm % 1, arm % 1), more=[
                               ("1.1", "cp312-cp312-macosx_10_13_x86_64", {"c.so": elf})]),
                           "a newer system": dict(tags=(arm % 1, arm % 2))}.items():
            with self.subTest(name):
                self.tearDown()
                self.setUp()
                code, result = self.both(wheel=({"c.so": elf},) * 2, **args)
                self.assertEqual((code, self.rules(result)), (0, []))

    def test_both_says_how_many_wheels_it_left_out(self):
        linux = "cp3%d-cp3%d-manylinux_2_17_x86_64"
        code, result = self.both(tags=(linux % (12, 12),) * 2, more=[
            ("1.1", linux % (11, 11), {}), ("1.1", "cp312-cp312-win_amd64", {"x.pth": MALICIOUS_PTH})])
        self.assertEqual((code, self.said(result)), (0, ["2 more wheel(s) of demo 1.1"]))

    def test_both_a_cache_with_some_of_the_files_is_not_the_list(self):
        mac, linux = "cp312-cp312-macosx_11_0_arm64", "cp312-cp312-manylinux_2_17_x86_64"
        code, result = self.both(tags=(mac, mac), unread=[("1.1", "demo-1.1-%s.whl" % linux)])
        self.assertEqual((code, result["errors"]), (2, [{"message": "demo 1.0 -> 1.1: wheel: offline"}]))

    def test_both_a_failed_wheel_download_keeps_what_the_sdist_shows(self):
        code, result = self.both(sdist=({}, {"setup.py": b"import os\n"}), wheel=(None, None),
                                 unread=[("1.1", "demo-1.1-py3-none-any.whl")])
        self.assertEqual((code, self.rules(result, "high")), (2, [("build.added", "setup.py")]))

    def test_both_a_file_of_the_sdist_named_like_one_in_the_wheel_counts(self):
        elf, name = b"\x7fELF\x02\x01\x01" + b"\0" * 9, "demo-1.1-py3-none-any.whl/demo/_c.so"
        code, result = self.both(sdist=({name: elf + b"1"}, {name: elf + b"2"}),
                                 wheel=({"demo/_c.so": elf + b"1"}, {"demo/_c.so": elf + b"2"}))
        self.assertEqual((code, self.rules(result)), (1, [("native.changed", name)]))

    def test_both_is_the_same_as_before_for_npm(self):
        for version, scripts in (("1.0.0", {}), ("1.1.0", {"postinstall": "node x.js"})):
            self.cached("npm", "left-pad", version, "left-pad-%s.tgz" % version, write_tar, {
                "package/package.json": json.dumps({"name": "left-pad", "version": version, "scripts": scripts}).encode()})
        old, new = self.locks(npm_lock({"left-pad": "1.0.0"}), npm_lock({"left-pad": "1.1.0"}), "package-lock.json")
        self.assertEqual(self.run_lock(old, new, "--type", "both"), self.run_lock(old, new))

    def test_clean_npm_upgrade_exits_0(self):
        files = {"package/package.json": b'{"name": "left-pad", "version": "%s"}',
                 "package/index.js": b"module.exports = 1\n"}
        for v in ("1.0.0", "1.0.1"):
            self.cached("npm", "left-pad", v, "left-pad-%s.tgz" % v, write_tar,
                        {k: (d % v.encode() if k.endswith(".json") else d) for k, d in files.items()})
        old, new = self.locks(npm_lock({"left-pad": "1.0.0"}), npm_lock({"left-pad": "1.0.1"}),
                              "package-lock.json")
        code, out, err = self.run_lock(old, new, "--json")
        self.assertEqual((code, err), (0, b""))
        rows = json.loads(out)
        self.assertTrue(rows and all(r["name"] == "left-pad" and r["new"] == "1.0.1" for r in rows), rows)

    def test_a_package_that_cannot_be_compared_exits_2(self):
        os.makedirs(os.path.join(self.cache, "pypi", "demo", "1.0"))
        with open(os.path.join(self.cache, "pypi", "demo", "1.0", "demo-1.0.tar.gz"), "wb") as fh:
            fh.write(b"not an archive")
        self.cached("pypi", "demo", "1.1", "demo-1.1.tar.gz", write_tar, {"demo-1.1/setup.py": b""})
        old, new = self.locks("demo==1.0\n", "demo==1.1\n")
        code, out, _ = self.run_lock(old, new)
        self.assertEqual(code, 2)
        self.assertIn(b"demo\t1.0\t1.1\tpackage\terror\t-\t", out)

    def test_deeply_nested_lockfile_exits_2(self):
        for name, text in (("package-lock.json", "[" * 200000),
                           ("uv.lock", "[[package]]\nx = " + "[" * 200000)):
            with self.subTest(name=name):
                old, new = self.locks(text, text, name)
                code, out, err = self.run_lock(old, new)
                self.assertEqual((code, out), (2, b""))
                self.assertNotIn(b"Traceback", err)

    def test_mixed_formats_are_a_usage_error(self):
        old, _ = self.locks("demo==1.0\n", "demo==1.0\n")
        _, new = self.locks("{}", npm_lock({}), "package-lock.json")
        code, out, err = self.run_lock(old, new)
        self.assertEqual((code, out), (2, b""))
        self.assertIn(b"pypi lockfile and NEW a npm one", err)


if __name__ == "__main__":
    unittest.main()
