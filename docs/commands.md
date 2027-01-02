# Commands

```
release-drift diff OLD NEW [--json | --audit-json] [--informational LIST]
release-drift source ARTIFACT --repo DIR --ref REF [--prefix PATH] [--json | --audit-json]
release-drift lockfile OLD NEW [--type {sdist,wheel,both}] [--cache DIR] [--no-provenance] [--json | --audit-json] [--informational LIST]
release-drift provenance {pypi,npm} NAME OLD NEW [--json | --audit-json] [--informational LIST]
release-drift fetch {pypi,npm} NAME VERSION DIR [--type {sdist,wheel,all}]
release-drift --version
```

Artifacts are local files: a wheel (`.whl`), an sdist (`.tar.gz`, `.zip` or another tar
format) or an npm tarball (`.tgz`). The kind is taken from the file: `.whl` is a wheel; a `.tgz`
with a `package.json` at its root is an npm tarball; a tar or zip with `PKG-INFO`, `setup.py` or
`pyproject.toml` at its root is an sdist; any other tar or zip with a `package.json` is an npm
tarball, and anything else is treated as an sdist. The top directory of an sdist or npm tarball
(`name-1.0/`, `package/`) is removed from every path. A `._NAME` metadata file that tar on macOS
writes beside that directory is kept, as a file at the root, and compared like any other.

A member that appears twice in an archive is read once when both copies are identical, as some
build tools write them; copies that differ are an error, because tools disagree on which one wins.

An artifact that is already unpacked can be given as a directory: the directory is the artifact's
root (for an sdist or npm tarball, the inside of its top directory). A directory that holds nothing
but one directory, as `tar xzf` leaves an npm tarball (`package/`) or an sdist (`NAME-VERSION/`),
is read from inside that directory, like the archive. It is a wheel when it holds a
`.dist-info` directory, and otherwise its kind is decided as above. Symbolic links in it are
recorded, not followed, and one that points outside the directory is an error.

A directory that holds nothing but one archive file, as `fetch` leaves it, is read as that
archive, so `release-drift diff old new` on two directories `fetch` filled gives the same output
as `diff` on the two files. An archive file is a regular file named `*.whl`, `*.zip`, `*.egg`,
`*.tar`, `*.tgz`, `*.tar.gz`, `*.tar.bz2` or `*.tar.xz`. A directory with more than one archive
file (`fetch --type wheel` or `--type all`), or with one beside anything else, is an error
(exit 2) that names the archives: give the one to compare as a file. A directory with
`PKG-INFO`, `setup.py`, `pyproject.toml`, `package.json` or a `*.dist-info` directory at its top
is an unpacked artifact, read as above, whatever archives it holds. The same applies to `source`.

## Output

One record per line, four TAB-separated fields:

```
CATEGORY	STATUS	PATH	DETAIL
```

Lines are sorted by their bytes (the order of `LC_ALL=C sort`) and repeated lines are dropped,
so the same inputs always give byte-identical output. In PATH and DETAIL, a backslash is written
`\\`, TAB `\t`, newline `\n`, carriage return `\r` and any other control character (C0, DEL
and C1) `\xHH`; the line and paragraph separators and the bidirectional text controls (U+061C,
U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069) are written `\uXXXX`. A DETAIL of `-` means
there is none.

With `--json` the same records are printed as a JSON array of objects with the keys `category`,
`status`, `path` and `detail`, in the same order, ASCII only, without the escaping above.

To see only the findings of `diff`, leave out the `file` records: `grep -v '^file'`.

### Categories

| Category | Where | DETAIL |
| --- | --- | --- |
| `file` | every artifact | `-` |
| `pth` | any `*.pth` file | `import` if a line starts with `import ` or `import<TAB>` (Python's `site` module runs those lines at every interpreter start when the file is in site-packages), otherwise `paths` |
| `startup` | any `sitecustomize.py` or `usercustomize.py`, and any `*.start` file | the file name; Python imports the two modules at start-up when they are on the path, and Python 3.15 and later run the entry points a `.start` file in site-packages names ([PEP 829](https://peps.python.org/pep-0829/)) |
| `build` | sdist: `setup.py` or `hatch_build.py` at the root | the file name |
| `build` | sdist: root `pyproject.toml` | the `build-backend` and `backend-path` lines of `[build-system]`; hook tables under `[tool.hatch.build]`; `script`, `setup-script` and `build` keys of `[tool.hatch.build]`, `[tool.poetry.build]` and `[tool.pdm.build]`; the `build` key of `[tool.poetry]` itself (older Poetry: `build = "build.py"` or `build = { script = "build.py" }`) |
| `npm-script` | npm: the root `package.json` and those under `node_modules/` (bundled dependencies) | `NAME=COMMAND` for each of `preinstall`, `install`, `postinstall`, `prepare`; `package.json does not parse` if it is not valid JSON once read as npm reads it (a byte order mark skipped, bytes that are not UTF-8 read as U+FFFD), reported as `changed` when the file changes |
| `dependency` | npm: the root `package.json` | `FIELD NAME` for each name in `dependencies`, `optionalDependencies` and `peerDependencies`; versions are left out |
| `dependency` | wheel `*.dist-info/METADATA`, sdist `PKG-INFO` | `Requires-Dist NAME` for each `Requires-Dist` header, the name normalised as pip compares it (`Evil_Pkg` is `evil-pkg`), with ` [extra=X]` when it only installs with an extra |
| `npm-script` | npm: `binding.gyp` at the root | `install=node-gyp rebuild (implicit)`: npm runs this when a package has `binding.gyp` and no `install` or `preinstall` script |
| `pyc-only` | any `*.pyc` whose `.py` source is not in the artifact | `no .py source` |
| `native` | any file starting with an ELF, Mach-O, PE or WebAssembly header | `ELF`, `Mach-O`, `PE` or `WebAssembly` |
| `link` | a symbolic or hard link member | its target |
| `url-host` | any file containing `http://`, `https://`, `ws://`, `wss://` or `ftp://` | the host (and port) as found, with ASCII letters lower-cased; a host is a run of letters and digits of any script, combining marks and `._~%-`, so it never holds a control character, and it is not converted to or from punycode (`xn--`) |
| `blob` | any run of 200 or more characters from `A-Za-z0-9+/_-` (plus `=` padding), also inside a decoded `source-map` | `base64` or `hex`, its length and the first 16 hex digits of its SHA-256 |
| `source-map` | `.js`, `.cjs`, `.mjs` and `.css`: a base64 `sourceMappingURL=data:application/json` comment that is the whole last line of the file and decodes to a version 3 source map with only the format's own keys; any other is a `blob` | as for `blob` |
| `provenance` | `provenance` and `lockfile` only: the registry's record of how a release was published | see [provenance](#provenance) |

### Exit status

| Status | Meaning |
| --- | --- |
| 0 | no findings; `diff` may still have printed `file` records |
| 1 | one or more findings |
| 2 | error: an unreadable or unsafe artifact, a git failure, a bad argument or a failed download |

A finding is any record of `diff` other than a `file`, `url-host` or `source-map` record: a new
or changed execution surface, a new dependency or a new blob. A new inline source map is printed but
is not a finding, because it changes whenever its file does. A new URL host is printed but does not
set the exit status on its own, because ordinary releases add links often (in the measurement in
[Findings on ordinary releases](noise.md), 26 of 199 ordinary updates had no other record). Every record of `source` is a finding, because each names a
file of the artifact that is not, as it is, in the tag. So `diff` between two releases that only
change ordinary files prints those files and exits 0.

`--informational LIST` makes the records it names printed but not findings, for `diff`,
`lockfile` and `provenance`. LIST is comma-separated: `native-changed` (a native file in both
releases, changed), `build-changed` (a build script or build section in both releases, changed)
and `publisher-changed` (an npm release without provenance, published by a different account).
The default treats all three as findings, because a modified `setup.py` or a replaced binary is a
way to run code at install, and a release from another account is how a stolen account shows. [Findings on ordinary releases](noise.md#optional-informational-records) gives the measured
trade-off. Any other value is a usage error (exit 2).

On exit 2 nothing is printed to standard output, except with `--audit-json` (see [Audit result
output](#audit-result-output)), and the reason is on standard error, starting with
`release-drift: error:`.

### Audit result output

`--audit-json`, for `diff`, `source`, `lockfile` and `provenance`, prints one JSON object in the
audit result format (`audit-result/1`), for a CI job or an agent that runs several audit tools
and reads their results the same way. Each record becomes a finding with what a reader needs to
act on it: a rule id, a severity, one sentence and the evidence to check it. A record that is not
a finding is listed with severity `info`, so the exit status is the same as with the other
outputs. For an sdist that adds a `.pth` file with an import line
(`release-drift diff --audit-json demo-1.0.tar.gz demo-1.1.tar.gz`):

```json
{
  "errors": [],
  "exit": 1,
  "findings": [
    {
      "evidence": {
        "path": "demo_init.pth"
      },
      "message": "New file demo_init.pth",
      "record": {
        "category": "file",
        "detail": "-",
        "path": "demo_init.pth",
        "status": "added"
      },
      "rule": "release-drift.file.added",
      "severity": "info"
    },
    {
      "evidence": {
        "path": "demo.py"
      },
      "message": "Changed file demo.py",
      "record": {
        "category": "file",
        "detail": "-",
        "path": "demo.py",
        "status": "changed"
      },
      "rule": "release-drift.file.changed",
      "severity": "info"
    },
    {
      "evidence": {
        "path": "demo_init.pth"
      },
      "message": "New .pth file demo_init.pth, with an import line that Python runs at every start",
      "record": {
        "category": "pth",
        "detail": "import",
        "path": "demo_init.pth",
        "status": "added"
      },
      "rule": "release-drift.pth.added",
      "severity": "high"
    }
  ],
  "format": "audit-result/1",
  "target": {
    "base": "demo-1.0.tar.gz",
    "kind": "artifact",
    "name": "demo-1.1.tar.gz"
  },
  "tool": {
    "name": "release-drift",
    "version": "0.13.0"
  }
}
```

| Key | Value |
| --- | --- |
| `format` | `audit-result/1`. |
| `tool` | `release-drift` and its version. |
| `target` | `diff` and `lockfile`: `kind` `artifact`, `name` the file name of NEW, `base` that of OLD. `source`: `kind` `artifact`, `name` the file name of ARTIFACT, `ref` REF. `provenance`: `kind` `package`, `name` `REGISTRY/NAME`, `ref` NEW, `base` OLD. |
| `exit` | The exit status of the run, 0, 1 or 2. |
| `findings` | One object per record, in the order of `--json`. |
| `errors` | One object per error, with the `message` also written to standard error. |

Each finding has:

- `rule`: `release-drift.CATEGORY.STATUS`, for example `release-drift.npm-script.added`.
- `severity`: `info` for a record that does not set exit status 1 (a `file`, `url-host` or
  `source-map` record of `diff`, a pair named by `--informational`, and the `package` records of `lockfile`).
  Otherwise fixed by the category, never by what the file contains: `high` for `build`,
  `npm-script`, `provenance`, `pth`, `pyc-only` and `startup`, which run code at install or start
  or show a change in who publishes; `medium` for `blob`, `dependency`, `link`, `native`, and, in
  `source`, `file`, `source-map` and `url-host`.
- `message`: one sentence from the record, for example `New install script in package.json:
  postinstall=node setup.js` or `File extra.py is not in v1.0`; for `lockfile`, it starts with
  the package and its versions, for example `demo 1.0 -> 1.1: `.
- `evidence`: `path`, when the record has one; for `source`, `ref` and `commit`, the full id of the
  commit REF names; for `lockfile` and `provenance`, `url`, the registry page of the new version
  (of the old one for a removed package).
- `record`: the `--json` record, unchanged.

The object is printed on every run, also on an error, so a reader always gets one object. In
`lockfile`, a package that could not be compared is an entry in `errors` (exit status 2) and its
record is also listed, as `info`; the other packages' findings are kept. Any other error,
including a usage error such as `--json` with `--audit-json`, gives no findings, the message in
`errors` and exit status 2.

## diff

`release-drift diff OLD NEW` reports what NEW adds over OLD.

- `file` records: STATUS is `added`, `removed` or `changed` (same path, different bytes). A wheel's
  `NAME-VERSION.dist-info/` and `NAME-VERSION.data/` directories are matched without their version,
  so `six-1.16.0.dist-info/RECORD` and `six-1.17.0.dist-info/RECORD` are the same file.
- Execution surfaces (`pth`, `startup`, `build`, `npm-script`, `pyc-only`, `native`, `link`):
  `added` when NEW has a surface with a path and DETAIL that OLD does not have; `changed` when the
  surface is in both but its file's bytes differ (for `pth`, `startup`, `build` scripts,
  `pyc-only` and `native`). `npm-script` and `pyproject.toml` records are compared by DETAIL only,
  because `package.json` and `pyproject.toml` change in every release.
- `dependency`: `added` when NEW installs a name OLD does not, compared by DETAIL only, so a new
  version of an existing dependency is not reported. A new dependency carries its own install
  scripts and code, which release-drift sees only when that package is compared itself.
- `url-host`, `blob` and `source-map`: `added` when the DETAIL does not appear anywhere in OLD; one record
  for each file of NEW it appears in.
- Surfaces that NEW drops are not reported, apart from the `file removed` record.

Two identical artifacts give no output. Releases that differ only in ordinary files give `file`
records and exit 0.

## source

`release-drift source ARTIFACT --repo DIR --ref REF` reports the files of ARTIFACT that are not,
as they are, in the tree of REF in the git repository at DIR.

- Each file maps to `PREFIX/PATH` in the tree. `--prefix PATH` sets the directory; without it,
  sdists and npm tarballs map to the repository root, and wheels map to the root or to `src/`,
  whichever holds more identical files (the root on a tie).
- STATUS is `not-in-tag` (no file at that path) or `differs` (a file, but different bytes, or a
  link where the repository has a file or the reverse). Contents are compared by git blob id, so
  the comparison works with SHA-1 and SHA-256 repositories.
- For each reported file, its execution surfaces, URL hosts, blobs and source maps are reported with the same
  STATUS.
- Files that packaging tools generate are not reported; [Source comparison](source-comparison.md)
  lists them and why each is accepted.
- Files in the repository that are missing from the artifact are not reported.

REF must not start with `-`. It can be any name `git rev-parse` accepts: a tag, branch or commit.

## lockfile

`release-drift lockfile OLD NEW` reads two versions of a lockfile, downloads both versions of every
package whose version changed, and compares each pair as `diff` does. It is meant for a dependency
pull request: OLD is the lockfile on the base branch and NEW the one in the pull request.

```sh
git show origin/main:requirements.txt > /tmp/old-requirements.txt
release-drift lockfile /tmp/old-requirements.txt requirements.txt
```

- Formats, detected from the content, not the file name: npm `package-lock.json` or
  `npm-shrinkwrap.json` (lockfileVersion 1, 2 or 3); a requirements file with `NAME==VERSION` pins,
  as `pip-compile` and `uv export` write it; `uv.lock` and `poetry.lock` (these two need Python
  3.11 or later). OLD and NEW must be the same kind.
- npm packages are matched by install path, so two copies of one package at different paths are
  compared separately. Python packages are matched by normalized name.
- Downloads use `fetch`, so digests are checked against the registry. PyPI packages are compared
  as sdists, or with `--type wheel` as the wheels of both versions that share a file tag.
- `--type both` (PyPI only) compares the sdist and the wheels of each upgrade, because pip installs a
  wheel when there is one for the machine. It starts from the files the new version publishes:
  - Its sdist, every wheel for every platform (`...-none-any.whl`) and the wheels of one Python
    version for Linux on x86-64 are compared; if it has neither of those wheels, one other. **Other wheels are not compared**: an
    upgrade that is bad only in the wheel for Windows, or for another Python version, can be missed. A
    `not-compared` record gives their number.
  - Each is compared with the closest file of the old version: the same kind and platform, otherwise
    another of those above, otherwise its file of the other kind. Renaming a wheel therefore does not
    avoid the check. File names are read as pip reads them, in any case and with sets such as `py2.py3`.
  - In a wheel, a `pth`, `startup` or `pyc-only` file counts as known only if every old wheel for the
    same platform has it, as some of them may never have been compared. In an sdist is not enough. Those wheels are downloaded
    only when the new one has such a file.
  - Records of a wheel have its file name before the PATH, as in
    `demo-1.1-py3-none-any.whl/demo_init.pth`. A `dependency`, `blob`, `source-map` or `url-host` with
    the same DETAIL as one of the sdist, and a `file` record for the same path (with or without
    `src/`), is printed once, for the sdist.
  - `native changed` in a wheel, and a `blob` inside that file, do not set exit status 1: a release
    rebuilds its compiled files. A change hidden in a rebuilt file is therefore only listed.
    `native added` counts.
  - If one file cannot be downloaded or read, that is an `error`, and what the others show is printed.
  - The registry's list of files is used even if `--cache` holds some of them. With
    `--no-provenance`, the files in the cache are the list, if there are any. Nothing then says that
    a file is missing from the cache, except when it has no sdist or no wheel at all.
- `--cache DIR` keeps the downloads in `DIR/REGISTRY/NAME/VERSION/` and uses files already there
  without downloading them again or checking their digest. Without it, downloads go to a temporary
  directory that is removed afterwards.
- Each upgraded package is also checked as `provenance` does, and its `provenance` records are
  printed with the `diff` records. `--no-provenance` leaves this out, for a `--cache` used without
  network access.
- Output adds three fields before the `diff` fields: `NAME`, `OLD` and `NEW`. Each `diff` record of
  an upgraded package is printed with them. Other records use category `package`:

| STATUS | Meaning |
|---|---|
| `unchanged` | The two versions have the same files. |
| `added` | The package is only in NEW. It is not compared. |
| `removed` | The package is only in OLD. |
| `skipped` | An entry in NEW that is not installed from the registry (a link, git or file source, an editable install, a line that is not a pin, or an npm entry whose `resolved` URL is not the registry's tarball of its name and version, which npm installs instead). DETAIL says which. |
| `not-compared` | With `--type both`: the new version has no sdist or no wheel, or has more wheels than were compared. DETAIL says which. |
| `error` | The package could not be downloaded or read. DETAIL is the error. |

Exit status is 2 if any package has an `error` record, otherwise 1 if any upgraded package has a
record that sets exit status 1 under the `diff` rules (with the same `--informational`), otherwise 0.

## provenance

`release-drift provenance npm NAME OLD NEW` and `release-drift provenance pypi NAME OLD NEW`
compare how two published versions were published, from the registry's own metadata. Nothing is
downloaded but metadata.

```sh
release-drift provenance pypi pluggy 1.6.0 1.7.0
```

```text
provenance	workflow-changed	-	GitHub pytest-dev/pluggy main.yml -> GitHub pytest-dev/pluggy deploy.yml
```

pluggy moved its release job to another workflow file between these versions; the record says
so, and exit status 1 asks a person to look.

- **npm:** a version has provenance when `https://registry.npmjs.org/NAME/VERSION` lists
  `dist.attestations`. Its workflow is the repository and workflow path in the SLSA provenance
  attestation at the URL given there (read only from `registry.npmjs.org`). Its publisher is the
  `_npmUser` account.
- **PyPI:** a version has provenance when any of its files has a PEP 740 provenance URL in the
  JSON simple index (`https://pypi.org/simple/NAME/`). Its workflow is the trusted publisher of
  the first such file, by URL order: kind, repository, workflow file and environment when set.
  PyPI does not publish which account uploaded a file, so there is no publisher record.

Each record has category `provenance`, PATH `-`:

| STATUS | When | DETAIL |
|---|---|---|
| `removed` | OLD has provenance and NEW has none | which workflow OLD came from |
| `workflow-changed` | both have provenance, from different workflows or repositories | `OLD WORKFLOW -> NEW WORKFLOW` |
| `publisher-changed` | npm: NEW has no provenance and another account published it | `OLD ACCOUNT -> NEW ACCOUNT` |

A version that gains provenance gives no record. An account change is not reported when NEW has
provenance, because the attestation then names the build; a different build is
`workflow-changed`. Every record is a finding (exit 1) unless `--informational publisher-changed`
is given. A version the registry does not list is an error (exit 2).

release-drift trusts the registry's record: npm and PyPI check an attestation's Sigstore signature
when the release is published, and release-drift does not check it again.

## fetch

`release-drift fetch pypi NAME VERSION DIR` and `release-drift fetch npm NAME VERSION DIR`
download one published version into an existing directory and print the saved paths, sorted.

- PyPI: the files of the version listed by `https://pypi.org/pypi/NAME/VERSION/json`. By default
  only the sdist; `--type wheel` downloads every wheel, `--type all` every file. Each file's SHA-256
  is checked against the digest in that response. If the version has no file of the chosen type
  (for example a release published as wheels only), nothing is downloaded and the command exits 2
  with an error naming `--type`.
- npm: `--type` is ignored; a version has one tarball.
- npm: the tarball named in `https://registry.npmjs.org/NAME/VERSION`. Its SHA-512 is checked
  against the `dist.integrity` value. npm publishes no SHA-256; a version without a SHA-512
  integrity value is refused. A scoped package `@scope/name` is saved as
  `scope-name-VERSION.tgz`.
- Only `https://` URLs are used, including redirects. Metadata is capped at 32 MiB and each file at
  512 MiB.
- A file that already exists is left alone if its bytes equal the download, otherwise the command
  fails. New files are written to a temporary name and renamed when complete.
- Nothing is installed, unpacked or run.
