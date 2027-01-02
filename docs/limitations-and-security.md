# Limitations and security

## What release-drift reads and writes

- `diff` and `source` read the artifact files given on the command line into memory. Nothing from
  an artifact is written to disk, unpacked, imported or run. A directory given as an artifact is
  read the same way: regular files only, under the same size limits, without following links.
  A directory that holds nothing but one archive file is read as that archive.
- `source` runs `git rev-parse`, `git ls-tree` and `git cat-file` in the repository given with
  `--repo`. It does not change the repository. git may not fetch, because that can run commands
  the repository's config names. In a partial clone (`git clone --filter`) with a needed object
  missing, `source` exits 2; run `git fetch --refetch --no-filter` there first.
- `fetch` connects to `pypi.org`, `registry.npmjs.org` and the download host the registry names,
  over HTTPS only, and writes the downloaded files into the directory given. It never installs,
  unpacks or runs them.
- `provenance`, and `lockfile` unless `--no-provenance` is given, read version metadata, the
  JSON simple index and provenance attestations from `pypi.org` and `registry.npmjs.org` over
  HTTPS. They write nothing.

## Hostile artifacts

Every artifact is treated as hostile. An artifact is refused (exit 2) when it has:

- a member name that is absolute (`/x`, `C:x`), contains `..`, a backslash or a NUL byte;
- a symbolic or hard link whose target is absolute or leads outside the artifact;
- a member inside a link (an unpacker writes it through the link);
- a device, FIFO or other special member;
- two members with the same path and different content (identical copies are read once);
- two members whose paths name one file on a case-insensitive file system (macOS, Windows: they
  differ only in letter case or Unicode normalization) and whose content differs;
- for an sdist or npm tarball, members that are not all under one top-level directory;
- more than 50,000 members (directories included), a member larger than 64 MiB that is not a
  compiled file, or more than 512 MiB in total once decompressed, repeated members included. Sizes
  are counted while reading, not taken from the archive's headers. A compiled file is known by its
  first bytes, and one named like a file that is read as text, such as `package.json` or a `.pth`,
  has the 64 MiB limit too. Comparing two artifacts at these limits took 1.1 GB of memory with
  ordinary content, and 3.7 GB with content made for it;
- a tar extended (pax) header or GNU long name larger than 1 MiB;
- a zip member name marked as UTF-8 that is not;
- for an npm package, a `package.json` nested too deeply for Python's JSON parser.

Links that stay inside the artifact are kept as links, with their targets; `diff` reports new
ones as `link` records. In an sdist, a link that leads to a file also counts as that file for the
execution surfaces, since pip unpacks the link and the build reads through it: a `setup.py` that
links to `helper.py` is a `build` record compared by the content of `helper.py`. A wheel's links
and an npm tarball's links are not followed: pip installs a wheel's link member as a file holding
the link text, and npm leaves links out.

The Python `tarfile` and `zipfile` modules parse the archive headers.

Run release-drift on artifacts you do not trust with the same care as any other parser of
untrusted input: as an unprivileged user, and with Python's isolated mode (`python3 -I`) when
the current directory holds downloaded files.

## What it does not detect

release-drift lists facts about files. It does not decide whether a package is malicious.

- It does not read code: a changed `install.js` that a `postinstall` script runs is a
  `file changed` record, not an `npm-script` record. Script commands are not followed.
- Execution surfaces are the ones listed in [Commands](commands.md#categories). Code that runs on
  `import` of an ordinary module, entry points and console scripts, and install-time behaviour
  of other ecosystems are not covered. This is the gap real attacks fall through: in a test on 119
  hijacked releases from 2026 that the tool had not been tuned on, all 5 misses were PyPI wheels
  whose payload is ordinary Python added to a package's `__init__.py` (see
  [Replaying the 2026 attacks](https://github.com/jacob-adm/jacob-adm/blob/main/replays.md)). A
  rule that reports an `__init__.py` newly importing `subprocess`, `socket`, `ctypes`,
  `urllib.request`, `http.client`, `requests` or `httpx` was tested and not adopted: on 6 other
  hijacked PyPI releases (2024 to 2025) it caught nothing release-drift missed, and on new packages
  it fired for 34 of 100 malicious ones and 12 of 100 ordinary ones.
- URL hosts are found only in plain text: a URL built at run time, encoded or compressed is not
  seen. Blobs shorter than 200 characters are not reported.
- The text in an inline source map is not read as code. A valid map that carries plain source text
  for another file to load and run is a `source-map` record, which is not a finding of `diff`.
  Encoded strings of 200 or more characters inside the map are reported as `blob`.
- Source maps in the middle of a file, as in a bundle made by joining files, are reported as `blob`:
  a comment inside a function can be read by the code around it.
- Files are read as UTF-8: a host in another encoding ends at its first byte that is not
  UTF-8. A host written in punycode (`xn--`) and the same host written in Unicode count as two
  hosts.
- `diff` does not report surfaces that a release removes.
- `source` maps artifact paths to repository paths by a fixed prefix. Packages whose files come
  from several directories (for example a wheel's `.data/` directories, or a tree rearranged by
  the build) show those files as `not-in-tag`. Line-ending conversion at build time shows files
  as `differs`.
- `lockfile` compares only packages whose version changed. A package that a lockfile change adds
  is listed, not compared, and does not set exit status 1. Packages from other registries or
  indexes than registry.npmjs.org and pypi.org are listed as `skipped`, as is an npm entry whose
  `resolved` URL is not the registry's tarball of its name and version. Names and versions are
  checked as `fetch` checks them before they name a cache directory.
- It does not check signatures itself. `provenance` reads whether a release has a provenance
  attestation and which workflow it names, as the registry records them; the registry checked the
  signature at publication.
- `provenance` cannot tell a stolen account from a maintainer handover, and a release built by
  the project's own workflow after its CI was compromised has the same provenance as an honest
  one. It reports only a change between the two versions compared, so a package that never had
  provenance gives no `removed` record.
- PyPI: the workflow is read from one attested file of each version; files of the same version
  attested by different workflows are not compared with each other.

## Determinism

Output depends only on the bytes of the inputs, and, for `source`, on the git objects of the ref.
It does not depend on time, locale, environment or the order of members in the archive.
