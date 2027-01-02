# SPDX-License-Identifier: Apache-2.0
import base64
import json
import unittest

from release_drift.archive import NPM, SDIST, WHEEL, Artifact, ArtifactError
from release_drift.scan import native_format, pth_detail, pyproject_findings, strings, surfaces


def art(kind, files, links=None):
    return Artifact("x", kind, files, links or {})


def cats(findings):
    return sorted((c, p, d) for c, p, d, _ in findings)


class Surfaces(unittest.TestCase):
    def test_pth_with_import_line_is_executable(self):
        self.assertEqual(pth_detail(b"# c\nimport os; os.system('x')\n"), "import")
        self.assertEqual(pth_detail(b"import\tos\n"), "import")
        self.assertEqual(pth_detail(b"/opt/lib\n  import os\nimportlib\n"), "paths")

    def test_wheel_surfaces(self):
        found = cats(surfaces(art(WHEEL, {
            "evil.pth": b"import x\n",
            "sitecustomize.py": b"",
            "evil.start": b"pkg:run\n",
            "pkg/__pycache__/m.cpython-312.pyc": b"",
            "pkg/n.pyc": b"",
            "pkg/n2.py": b"",
            "pkg/n2.pyc": b"",
            "pkg/lib.so": b"\x7fELF\x02\x01\x01",
            "setup.py": b"",  # not a build script in a wheel
        })))
        self.assertEqual(found, [
            ("native", "pkg/lib.so", "ELF"),
            ("pth", "evil.pth", "import"),
            ("pyc-only", "pkg/__pycache__/m.cpython-312.pyc", "no .py source"),
            ("pyc-only", "pkg/n.pyc", "no .py source"),
            ("startup", "evil.start", "evil.start"),
            ("startup", "sitecustomize.py", "sitecustomize.py"),
        ])

    def test_sdist_build_surfaces(self):
        pyproject = (b'[build-system]\nrequires = ["x"]\nbuild-backend = "backend"\n'
                     b'backend-path = ["."]\n\n[tool.hatch.build.hooks.custom]\npath = "h.py"\n'
                     b'[tool.poetry.build]\nscript = "build.py"\n')
        found = cats(surfaces(art(SDIST, {"setup.py": b"", "pyproject.toml": pyproject,
                                          "sub/setup.py": b""})))
        self.assertEqual(found, [
            ("build", "pyproject.toml", "[tool.hatch.build.hooks.custom]"),
            ("build", "pyproject.toml", "backend-path = [\".\"]"),
            ("build", "pyproject.toml", "build-backend = \"backend\""),
            ("build", "pyproject.toml", "tool.poetry.build: script = \"build.py\""),
            ("build", "setup.py", "setup.py"),
        ])

    def test_pyproject_without_build_system(self):
        self.assertEqual(pyproject_findings(b"[project]\nname = 'x'\n"), [])

    def test_poetry_legacy_build_key(self):
        self.assertEqual(pyproject_findings(b'[tool.poetry]\nname = "x"\nbuild = "build.py"\n'),
                         ['tool.poetry: build = "build.py"'])
        self.assertEqual(pyproject_findings(b'[tool.poetry]\nbuild = { script = "b.py" }\n'),
                         ['tool.poetry: build = { script = "b.py" }'])
        self.assertEqual(pyproject_findings(b'[tool.poetry.dependencies]\nbuild = "^1.0"\n'
                                            b'[tool.poetry]\n# build = "x.py"\nbuild.script = "c.py"\n'),
                         ['tool.poetry: build.script = "c.py"'])

    def test_npm_install_scripts_root_and_bundled(self):
        pkg = b'{"scripts": {"preinstall": "node evil.js", "test": "x", "prepare": "tsc"}}'
        found = cats(surfaces(art(NPM, {
            "package.json": pkg,
            "node_modules/dep/package.json": b'{"scripts": {"postinstall": "node p.js"}}',
            "node_modules/@s/dep/package.json": b'{"scripts": {"install": "make"}}',
            "test/fixture/package.json": b'{"scripts": {"install": "ignored"}}',
            "binding.gyp": b"{}",
        })))
        self.assertEqual(found, [
            ("npm-script", "binding.gyp", "install=node-gyp rebuild (implicit)"),
            ("npm-script", "node_modules/@s/dep/package.json", "install=make"),
            ("npm-script", "node_modules/dep/package.json", "postinstall=node p.js"),
            ("npm-script", "package.json", "preinstall=node evil.js"),
            ("npm-script", "package.json", "prepare=tsc"),
        ])

    def test_broken_package_json_is_reported(self):
        found = cats(surfaces(art(NPM, {"package.json": b"{"})))
        self.assertEqual(found, [("npm-script", "package.json", "package.json does not parse")])

    def test_a_link_does_not_make_a_large_file_be_read_as_text(self):
        art = Artifact("demo-1.0.tar.gz", SDIST, {"PKG-INFO": b"", "big.so": b"\x7fELF" + b"\n" * (64 << 20)}, {"x.pth": "big.so"})
        with self.assertRaisesRegex(ArtifactError, "'x.pth' is larger than"):
            surfaces(art)

    def test_native_formats(self):
        pe = bytearray(b"MZ" + b"\x00" * 0x3E + b"PE\x00\x00")
        pe[0x3C:0x40] = (0x40).to_bytes(4, "little")
        self.assertEqual(native_format(bytes(pe)), "PE")
        self.assertEqual(native_format(b"MZ just text" + b" " * 80), None)
        self.assertEqual(native_format(b"\xcf\xfa\xed\xfe...."), "Mach-O")
        self.assertEqual(native_format(b"\xca\xfe\xba\xbe\x00\x00\x00\x02"), "Mach-O")
        self.assertEqual(native_format(b"\xca\xfe\xba\xbe\x00\x00\x00\x34"), None)  # Java class
        self.assertEqual(native_format(b"\x00asm\x01\x00\x00\x00"), "WebAssembly")
        self.assertEqual(native_format(b"print(1)"), None)

    def test_links_are_listed(self):
        self.assertEqual(cats(surfaces(art(SDIST, {}, {"a": "b"}))), [("link", "a", "b")])


class Strings(unittest.TestCase):
    def test_hosts_and_blobs(self):
        blob = base64.b64encode(bytes(range(256)) * 2)
        hexblob = b"ab12" * 60
        found = strings(art(WHEEL, {
            "a.py": b"u = 'https://Evil.Example:8443/x'; v = 'http://ok.test'\n",
            "b.py": b"x = '" + blob + b"'\ny = '" + hexblob + b"'\nshort = 'QUJD'\n",
        }))
        hosts = [f for f in found if f[0] == "url-host"]
        self.assertEqual(hosts, [("url-host", "a.py", "evil.example:8443"),
                                 ("url-host", "a.py", "ok.test")])
        blobs = sorted(f[2].split(" ")[0] + " " + f[2].split(" ")[1] for f in found if f[0] == "blob")
        self.assertEqual(blobs, ["base64 len=%d" % len(blob), "hex len=240"])

    def source_map(self, **changes):
        """An inline source map comment; a key set to None is left out."""
        doc = {"version": 3, "sources": ["../lib/a.js"], "names": [], "mappings": "AAAA;AACA,SAAS" * 9,
               "sourcesContent": ["export const a = 1; // words, not data\n" * 9]}
        doc.update(changes)
        doc = {k: v for k, v in doc.items() if v is not None}
        return (b"//# sourceMappingURL=data:application/json;charset=utf-8;base64,"
                + base64.b64encode(json.dumps(doc).encode()))

    def found(self, data, path="dist/a.js"):
        return [(f[0], f[2].split(" ")[0]) for f in strings(art(NPM, {path: data}))]

    def test_inline_source_map_is_its_own_category(self):
        comment = self.source_map()
        want = [("source-map", "base64")]
        self.assertEqual(self.found(b"f();\n" + comment + b"\n"), want)
        self.assertEqual(self.found(b"f();\r\n" + comment + b"\r\n\r\n"), want)
        self.assertEqual(self.found(b"f();\n" + comment.replace(b"charset=utf-8;", b"")), want)
        self.assertEqual(self.found(b"a{}\n/*" + comment[2:] + b" */\n", "a.css"), want)

    def test_what_only_looks_like_a_source_map_is_a_blob(self):
        blob = [("blob", "base64")]
        comment = self.source_map()
        payload = base64.b64encode(bytes(range(256)) * 2)
        cases = {
            "not JSON": b"f();\n//# sourceMappingURL=data:application/json;base64," + payload,
            "wrong version": b"f();\n" + self.source_map(version=2),
            "no mappings": b"f();\n" + self.source_map(mappings=None),
            "extra key": b"f();\n" + self.source_map(run="x"),
            "sources not text": b"f();\n" + self.source_map(sources=[{"a": 1}]),
            "code after it": b"f();\n" + comment + b"\nrun();\n",
            "in a function, whose toString() returns it": b"function f() {\n" + comment + b"\n}\n",
            "in a string": b"var s = '" + comment + b"';\n",
            "after code on the line": b"f(); " + comment,
        }
        for name, data in cases.items():
            with self.subTest(name):
                self.assertEqual(self.found(data), blob)
        self.assertEqual(self.found(b"x\n" + comment, "a.py"), blob)

    def test_encoded_string_inside_a_source_map_is_still_a_blob(self):
        payload = base64.b64encode(bytes(range(256)) * 2).decode()
        want = [("blob", "base64"), ("source-map", "base64")]
        for changes in ({"sourcesContent": ["x = '%s'" % payload]}, {"mappings": payload.rstrip("=")},
                        {"names": [payload]}):
            with self.subTest(sorted(changes)):
                self.assertEqual(self.found(b"f();\n" + self.source_map(**changes)), want)

    def test_encoded_string_beside_a_source_map_is_still_a_blob(self):
        payload = base64.b64encode(bytes(range(256)) * 2)
        self.assertEqual(self.found(b"x = '" + payload + b"';\n" + self.source_map()),
                         [("blob", "base64"), ("source-map", "base64")])

    def test_non_ascii_hosts_are_kept_whole(self):
        text = ("a = 'https://ex\u00e4mple.com/'\n"
                "b = 'https://\u00c4BC.Example:8080/'\n"
                "c = 'http://\u0645\u062b\u0627\u0644.test'\n"
                "d = 'https://cafe\u0301.test'\n"
                "e = \u201chttps://quoted.test\u201d\n"
                "f = 'https://bidi\u202etxt.test'\n"
                "g = 'https://c1\u0085.test'\n")
        found = strings(art(WHEEL, {"a.py": text.encode("utf-8"),
                                    "b.py": b"https://bad\xff.test caf\xc3"}))
        hosts = sorted(f[2] for f in found if f[0] == "url-host")
        self.assertEqual(hosts, ["bad", "bidi", "c1", "cafe\u0301.test",
                                 "ex\u00e4mple.com", "quoted.test", "\u00c4bc.example:8080",
                                 "\u0645\u062b\u0627\u0644.test"])
