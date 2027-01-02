# SPDX-License-Identifier: Apache-2.0
"""Read a package artifact into memory without extracting it.

Every artifact is treated as hostile: member names are checked before use,
sizes are capped while reading (header sizes are not trusted), and nothing is
written to disk. An artifact someone else unpacked can be given as a
directory; its files are read under the same checks and limits.
"""

import json
import os
import posixpath
import stat
import tarfile
import unicodedata
import zipfile
import zlib

try:
    import lzma
    _DECOMPRESS_ERRORS = (zlib.error, lzma.LZMAError)
except ImportError:  # Python built without lzma
    _DECOMPRESS_ERRORS = (zlib.error,)

MAX_MEMBERS = 50000
MAX_MEMBER_BYTES = 64 * 1024 * 1024  # except a compiled file: one of an ordinary wheel can be 300 MiB
MAX_TOTAL_BYTES = 512 * 1024 * 1024
SOURCE_MAP_FILES = (".js", ".cjs", ".mjs", ".css")
# Files read as text or JSON, which takes many times their size in memory. Any file can start like
# a compiled one, so these have the limit by their name.
READ_AS_TEXT = SOURCE_MAP_FILES + (".pth", "pyproject.toml", "package.json", "setup.cfg", "metadata",
                                   "pkg-info")
MAX_HEADER_BYTES = 1024 * 1024

WHEEL = "wheel"
SDIST = "sdist"
NPM = "npm"


class ArtifactError(Exception):
    """The artifact cannot be read safely; the message names the reason."""


class Artifact:
    """files maps each member path (top directory removed for sdists and npm
    tarballs) to its bytes; links maps link members to their targets."""

    def __init__(self, path, kind, files, links):
        self.path = path
        self.kind = kind
        self.files = files
        self.links = links


def load_json(data, name):
    """Parse a JSON member as npm reads package.json: a leading byte order mark is skipped and
    bytes that are not UTF-8 read as U+FFFD. ValueError means it is not JSON, which each caller
    reports in its own way; a document nested too deeply for the parser is refused."""
    text = data.decode("utf-8", "replace")
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        return json.loads(text)
    except RecursionError:
        raise ArtifactError("%s is nested too deeply to read" % name)


def check_name(name):
    """Return the member name as a relative POSIX path, or raise ArtifactError."""
    if not name or "\x00" in name or "\\" in name:
        raise ArtifactError("unsafe member name %r" % name)
    if name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        raise ArtifactError("absolute member name %r" % name)
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        raise ArtifactError("unsafe member name %r" % name)
    return "/".join(parts)


def _link_target_ok(name, target):
    """A link must stay inside the artifact: relative, and never above its root."""
    if not target or target.startswith("/") or "\\" in target or "\x00" in target:
        return False
    if len(target) > 1 and target[1] == ":":
        return False
    depth = name.count("/")  # directories the link sits in
    for part in target.split("/"):
        if part == "..":
            depth -= 1
            if depth < 0:
                return False
        elif part not in ("", "."):
            depth += 1
    return True


def native_format(data):
    """Name the executable format the bytes start with, or None."""
    head = data[:8]
    if head.startswith(b"\x7fELF"):
        return "ELF"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "Mach-O"
    if head[:4] == b"\xca\xfe\xba\xbe" and len(head) == 8:
        # Java class files share this magic; their version number is 45 or more,
        # a universal Mach-O's architecture count is small.
        if int.from_bytes(head[4:8], "big") < 45:
            return "Mach-O"
        return None
    if head[:2] == b"MZ" and len(data) >= 0x40:
        offset = int.from_bytes(data[0x3C:0x40], "little")
        if data[offset:offset + 4] == b"PE\x00\x00":
            return "PE"
    if head[:4] == b"\x00asm":
        return "WebAssembly"
    return None


class _Reader:
    def __init__(self, limits):
        self.max_members, self.max_member, self.max_total = limits
        self.total = 0
        self.count = 0
        self.files = {}
        self.links = {}

    def add_dir(self, name):
        self.count += 1
        if self.count > self.max_members:
            raise ArtifactError("more than %d members" % self.max_members)
        check_name(name)

    def add(self, name, read):
        self.count += 1
        if self.count > self.max_members:
            raise ArtifactError("more than %d members" % self.max_members)
        name = check_name(name)
        if name in self.links:
            raise ArtifactError("duplicate member %r" % name)
        # Never more than what is left of the total, and one byte to see that there is more.
        data = read(self.max_total - self.total + 1)
        if len(data) > self.max_member and (
                not native_format(data) or name.lower().endswith(READ_AS_TEXT)):
            raise ArtifactError("member %r is larger than %d bytes" % (name, self.max_member))
        self.total += len(data)
        if self.total > self.max_total:
            raise ArtifactError("artifact is larger than %d bytes uncompressed" % self.max_total)
        if name in self.files:
            # Some build tools write a file twice (pyarrow 26 repeats LICENSE.txt). An identical
            # copy changes nothing; a different one is refused, since tools disagree on which
            # copy wins when the archive is unpacked.
            if self.files[name] != data:
                raise ArtifactError("duplicate member %r with different content" % name)
            return
        self.files[name] = data

    def add_link(self, name, target):
        self.count += 1
        if self.count > self.max_members:
            raise ArtifactError("more than %d members" % self.max_members)
        name = check_name(name)
        if name in self.files or (name in self.links and self.links[name] != target):
            raise ArtifactError("duplicate member %r" % name)
        if not _link_target_ok(name, target):
            raise ArtifactError("link %r points outside the artifact (%r)" % (name, target))
        self.links[name] = target

    def check_paths(self):
        """Refuse members an unpacker would not write where their names say: one inside a link
        (it is written through the link) and two whose names are one file on a case-insensitive
        file system, as on macOS and Windows, with different content (one overwrites the other)."""
        content = dict(self.files)
        content.update((n, ("link", t)) for n, t in self.links.items())
        seen = {}
        for name in sorted(content):
            parts = name.split("/")
            for i in range(1, len(parts)):
                if "/".join(parts[:i]) in self.links:
                    raise ArtifactError("member %r is inside link %r" % (name, "/".join(parts[:i])))
            other = seen.setdefault(unicodedata.normalize("NFD", name.casefold()), name)
            if content[other] != content[name]:
                raise ArtifactError("members %r and %r are one file on a case-insensitive file "
                                    "system and differ" % (other, name))


_EXTENDED_HEADERS = (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
                     tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)


class _TarInfo(tarfile.TarInfo):
    """tarfile reads a pax header or GNU long name whole, at the size its header gives; one
    larger than MAX_HEADER_BYTES is refused before it is read."""

    def _proc_member(self, tf):
        if self.type in _EXTENDED_HEADERS and self.size > MAX_HEADER_BYTES:
            raise ArtifactError("extended header of %d bytes is larger than %d"
                                % (self.size, MAX_HEADER_BYTES))
        return super()._proc_member(tf)


def _read_zip(path, reader):
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            # orig_filename is the name as stored: zipfile cuts .filename at a NUL
            # and, on Windows, turns "\\" into "/", which would hide both from check_name.
            name = info.orig_filename
            if info.is_dir():
                reader.add_dir(name)
                continue
            mode = (info.external_attr >> 16) & 0o170000
            if info.create_system == 3 and mode == 0o120000:  # Unix symlink
                with zf.open(info) as fh:
                    target = fh.read(4097)
                reader.add_link(name, target.decode("utf-8", "surrogateescape"))
                continue
            with zf.open(info) as fh:
                reader.add(name, fh.read)


def _read_tar(path, reader):
    try:
        tf = tarfile.open(path, "r:*", tarinfo=_TarInfo)
    except tarfile.ReadError:
        raise ArtifactError("not a wheel, zip or tar archive")
    with tf:
        while True:
            member = tf.next()
            if member is None:
                break
            if member.isdir():
                reader.add_dir(member.name)
            elif member.isfile():
                fh = tf.extractfile(member)
                reader.add(member.name, fh.read)
            elif member.issym():
                reader.add_link(member.name, member.linkname)
            elif member.islnk():
                # A hard link names another member by its full path in the archive.
                target = check_name(member.linkname)
                name = check_name(member.name)
                rel = posixpath.relpath(target, posixpath.dirname(name) or ".")
                reader.add_link(member.name, rel)
            else:
                raise ArtifactError("member %r is a device, FIFO or other special file" % member.name)


def _read_dir(root, reader):
    """Read an unpacked artifact. Links are recorded, never followed."""
    for folder, dirs, names in os.walk(root):
        rel = os.path.relpath(folder, root)
        prefix = "" if rel == "." else "/".join(rel.split(os.sep)) + "/"
        for name in sorted(dirs + names):
            full = os.path.join(folder, name)
            mode = os.lstat(full).st_mode
            if stat.S_ISLNK(mode):
                reader.add_link(prefix + name, os.readlink(full))
            elif stat.S_ISREG(mode):
                with open(full, "rb") as fh:
                    reader.add(prefix + name, fh.read)
            elif not stat.S_ISDIR(mode):
                raise ArtifactError("member %r is a device, FIFO or other special file"
                                    % (prefix + name))
        dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(folder, d)))


def _strip_top(names_files, names_links):
    """sdists and npm tarballs keep everything under one top directory. tar on
    macOS also writes "._NAME" metadata files at the top level; those stay in
    the artifact, as files at its root, so they are compared like any other."""
    extra = {n for n in names_files if "/" not in n and n.startswith("._")}
    names = [n for n in list(names_files) + list(names_links) if n not in extra]
    tops = {n.split("/", 1)[0] for n in names}
    if len(tops) != 1:
        raise ArtifactError("expected one top-level directory, found %d" % len(tops))
    if any("/" not in n for n in names):
        raise ArtifactError("expected one top-level directory, found a top-level file")
    files = {n.split("/", 1)[1]: d for n, d in names_files.items() if n not in extra}
    links = {n.split("/", 1)[1]: t for n, t in names_links.items()}
    for n in extra:
        if n in files or n in links:
            raise ArtifactError("duplicate member %r" % n)
        files[n] = names_files[n]
    return files, links


_ARCHIVES = (".whl", ".zip", ".egg", ".tar", ".tgz", ".tar.gz", ".tar.bz2", ".tar.xz")
_ROOT_FILES = ("PKG-INFO", "setup.py", "pyproject.toml", "package.json")


def _archive_in(directory):
    """The archive a download directory holds, as `fetch` leaves it, or None when the
    directory is an unpacked artifact. Comparing a directory of archives as a listing of
    archive files would hide what changed inside them, so any other mix is an error."""
    names = sorted(os.listdir(directory))
    if any(n in _ROOT_FILES or n.endswith(".dist-info") for n in names):
        return None
    archives = [n for n in names if n.lower().endswith(_ARCHIVES)
                and stat.S_ISREG(os.lstat(os.path.join(directory, n)).st_mode)]
    if not archives:
        return None
    if len(archives) > 1:
        shown = ", ".join(archives[:3]) + (", ..." if len(archives) > 3 else "")
        raise ArtifactError("%s holds %d package archives (%s); give the one to compare as a file"
                            % (directory, len(archives), shown))
    if len(names) > 1:
        raise ArtifactError("%s holds %s and other files; give the archive to compare as a file"
                            % (directory, archives[0]))
    return os.path.join(directory, archives[0])


def read_artifact(path, limits=(MAX_MEMBERS, MAX_MEMBER_BYTES, MAX_TOTAL_BYTES)):
    """Read a .whl, .zip, .tar.gz, .tgz (or other tar) artifact, the directory
    one was unpacked into, or a directory holding nothing but the archive, into
    an Artifact."""
    if os.path.isdir(path):
        inner = _archive_in(path)
        if inner:
            return read_artifact(inner, limits)
    reader = _Reader(limits)
    lower = path.lower()
    unpacked = os.path.isdir(path)
    try:
        if unpacked:
            _read_dir(path, reader)
        elif lower.endswith((".whl", ".zip")):
            _read_zip(path, reader)
        else:
            _read_tar(path, reader)
    except (OSError, EOFError, UnicodeDecodeError, zipfile.BadZipFile, tarfile.TarError,
            RuntimeError) + _DECOMPRESS_ERRORS as exc:
        # zipfile raises RuntimeError for encrypted members; corrupt compressed
        # data raises the decompressor's own error, and a name marked UTF-8 that is
        # not raises UnicodeDecodeError.
        raise ArtifactError(str(exc) or exc.__class__.__name__)
    reader.check_paths()
    if lower.endswith(".whl"):
        return Artifact(path, WHEEL, reader.files, reader.links)
    if unpacked:
        # The directory is the artifact's root: a wheel's contents, or the
        # inside of an sdist's or npm tarball's top directory. A directory that
        # holds nothing but one directory is where an archive was unpacked
        # (`tar xzf` leaves `package/` or `NAME-VERSION/`): read from inside it,
        # as from the archive, so its files are not compared one level too high.
        files, links = reader.files, reader.links
        names = list(files) + list(links)
        if names and all("/" in n for n in names) and \
                len({n.split("/", 1)[0] for n in names}) == 1:
            files, links = _strip_top(files, links)
        if any(n.split("/")[0].endswith(".dist-info") and "/" in n for n in files):
            return Artifact(path, WHEEL, files, links)
    else:
        files, links = _strip_top(reader.files, reader.links)
    if lower.endswith(".tgz") and "package.json" in files:
        kind = NPM
    elif "PKG-INFO" in files or "setup.py" in files or "pyproject.toml" in files:
        kind = SDIST
    elif "package.json" in files:
        kind = NPM
    else:
        kind = SDIST
    return Artifact(path, kind, files, links)
