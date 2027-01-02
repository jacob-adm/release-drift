# SPDX-License-Identifier: Apache-2.0
"""Find execution surfaces and notable strings in an artifact's files.

Each finding is a tuple (category, path, detail, content_sensitive). A
content-sensitive finding is reported as "changed" by `diff` when the file it
sits in changes; the others are compared by their detail only.
"""

import base64
import hashlib
import json
import re
import unicodedata

from .archive import MAX_MEMBER_BYTES, NPM, SDIST, ArtifactError, load_json, native_format

NPM_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
STARTUP_MODULES = ("sitecustomize.py", "usercustomize.py")
BUILD_SCRIPTS = ("setup.py", "hatch_build.py")
BLOB_MIN = 200
MAX_LINK_HOPS = 40
# A package.json that cannot be read hides its scripts, so these are compared by the file's content.
NPM_UNREAD = ("package.json does not parse", "package.json is not an object")

_URL = re.compile(r"(?ai)\b(?:https?|wss?|ftp)://")
_PORT = re.compile(r":[0-9]{1,5}")
_BLOB = re.compile(rb"[A-Za-z0-9+/_-]{%d,}={0,2}" % BLOB_MIN)
_HEX = re.compile(rb"[0-9A-Fa-f]+")

SOURCE_MAP_FILES = (".js", ".cjs", ".mjs", ".css")
# Files read as text or JSON, which takes many times their size in memory.
_READ_AS_TEXT = SOURCE_MAP_FILES + (".pth", "pyproject.toml", "package.json", "metadata", "pkg-info")
_CHUNK = 16 * 1024 * 1024
_BREAK = re.compile(rb"[\x00-\x20]")  # in no URL's scheme, host or port
_SOURCE_MAP = re.compile(rb"(//|/\*)[#@] sourceMappingURL=data:application/json;(?:charset=utf-8;)?"
                         rb"base64,([A-Za-z0-9+/]+={0,2})\s*(\*/)?")
# Key -> type of its value (or of the list's items) in a version 3 source map.
_SOURCE_MAP_TEXT = ("file", "sourceRoot", "mappings", "debugId")
_SOURCE_MAP_LISTS = {"sources": str, "sourcesContent": str, "names": str,
                     "ignoreList": int, "x_google_ignoreList": int}


def pth_detail(data):
    """site.py executes the lines of a .pth file that start with 'import'."""
    for line in data.splitlines():
        if line.startswith((b"import ", b"import\t")):
            return "import"
    return "paths"


def _section_lines(text, header, nested=True):
    """Lines of one TOML table (and, if nested, its sub-tables), matched textually
    (no TOML parser before Python 3.11)."""
    out = []
    inside = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            inside = stripped == header or (nested and stripped.startswith(header[:-1] + "."))
            if inside and stripped != header:
                out.append(stripped)
            continue
        if inside and stripped and not stripped.startswith("#"):
            out.append(stripped)
    return out


def pyproject_findings(data):
    """Build settings in pyproject.toml that decide which code runs at build time."""
    text = data.decode("utf-8", "replace")
    details = []
    for line in _section_lines(text, "[build-system]"):
        key = line.split("=", 1)[0].strip()
        if key in ("build-backend", "backend-path"):
            details.append(" ".join(line.split()))
    for line in _section_lines(text, "[tool.poetry]", nested=False):
        # Older Poetry: build = "build.py" or build = { script = "build.py" }
        if line.split("=", 1)[0].split(".", 1)[0].strip() == "build":
            details.append("tool.poetry: " + " ".join(line.split()))
    for header in ("[tool.hatch.build]", "[tool.poetry.build]", "[tool.pdm.build]"):
        for line in _section_lines(text, header):
            if line.startswith("[") and "hooks" in line:
                details.append(line)
            elif line.split("=", 1)[0].strip() in ("script", "setup-script", "build"):
                details.append(header[1:-1] + ": " + " ".join(line.split()))
    return details


def npm_script_findings(data):
    try:
        manifest = load_json(data, "package.json")
    except ValueError:
        return [NPM_UNREAD[0]]
    if not isinstance(manifest, dict):
        return [NPM_UNREAD[1]]
    scripts = manifest.get("scripts")
    if not isinstance(scripts, dict):
        return []
    out = []
    for name in NPM_INSTALL_SCRIPTS:
        if name in scripts:
            out.append("%s=%s" % (name, scripts[name]))
    return out


NPM_DEPENDENCY_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies")
_REQUIREMENT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_EXTRA = re.compile(r"""\bextra\s*==\s*['"]([^'"]+)['"]""")


def npm_dependency_findings(data):
    """Names a package.json installs with the package: `FIELD NAME`. Versions are
    left out, so a version change is not a new dependency."""
    try:
        manifest = load_json(data, "package.json")
    except ValueError:
        return []
    if not isinstance(manifest, dict):
        return []
    out = []
    for field in NPM_DEPENDENCY_FIELDS:
        deps = manifest.get(field)
        if isinstance(deps, dict):
            out.extend("%s %s" % (field, name) for name in sorted(deps))
    return out


def requires_dist_findings(data):
    """Requires-Dist names in wheel METADATA or sdist PKG-INFO, normalised as pip
    compares them: `Requires-Dist NAME`, with `[extra=X]` for an optional one."""
    out = []
    for line in data.decode("utf-8", "replace").splitlines():
        if not line.strip():
            break  # the headers end at the first blank line; the description follows
        if not line.lower().startswith("requires-dist:"):
            continue
        value = line.split(":", 1)[1].strip()
        name = _REQUIREMENT_NAME.match(value)
        if not name:
            continue
        detail = "Requires-Dist " + re.sub(r"[-_.]+", "-", name.group(0)).lower()
        extra = _EXTRA.search(value)
        out.append(detail + (" [extra=%s]" % extra.group(1) if extra else ""))
    return out


def _is_manifest_to_scan(path):
    """The root package.json, and those of bundled dependencies."""
    if path == "package.json":
        return True
    parts = path.split("/")
    if parts[-1] != "package.json" or len(parts) < 3:
        return False
    if parts[-3] == "node_modules":
        return True
    return len(parts) >= 4 and parts[-4] == "node_modules" and parts[-3].startswith("@")


def _pyc_source(path):
    parts = path.split("/")
    name = parts[-1]
    if len(parts) >= 2 and parts[-2] == "__pycache__":
        return "/".join(parts[:-2] + [name.split(".", 1)[0] + ".py"])
    return path[:-1]


def _resolve(links, path):
    """The path PATH leads to once each link on the way is followed, as on disk after
    unpacking; None if it leaves the artifact or the links loop."""
    parts, done, hops = path.split("/"), [], 0
    while parts:
        part = parts.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if not done:
                return None
            done.pop()
            continue
        if "/".join(done + [part]) in links:
            hops += 1
            if hops > MAX_LINK_HOPS:
                return None
            parts = links["/".join(done + [part])].split("/") + parts
            continue
        done.append(part)
    return "/".join(done)


def unpacked_files(artifact):
    """The artifact's files and, for an sdist, each link that leads to one of them, with that
    file's bytes: pip unpacks an sdist's links as links, so the build reads the target through
    them. pip writes a wheel's link member as a file holding the link text, and npm leaves an
    npm tarball's links out."""
    files = dict(artifact.files)
    if artifact.kind == SDIST:
        for path in artifact.links:
            target = _resolve(artifact.links, path)
            if target in artifact.files:
                files[path] = artifact.files[target]
    return files


def surfaces(artifact):
    """Execution surfaces of an artifact: what can run at install, build or startup."""
    out = []
    files = unpacked_files(artifact)
    for path in sorted(files):
        data = files[path]
        base = path.rsplit("/", 1)[-1]
        # A compiled file may be larger, and any file can start like one.
        if len(data) > MAX_MEMBER_BYTES and path.lower().endswith(_READ_AS_TEXT):
            raise ArtifactError("member %r is larger than %d bytes" % (path, MAX_MEMBER_BYTES))
        if base.endswith(".pth"):
            out.append(("pth", path, pth_detail(data), True))
        # Python 3.15 and later run the entry points a .start file names (PEP 829).
        if base in STARTUP_MODULES or base.endswith(".start"):
            out.append(("startup", path, base, True))
        if artifact.kind == SDIST and path in BUILD_SCRIPTS:
            out.append(("build", path, path, True))
        if artifact.kind == SDIST and path == "pyproject.toml":
            for detail in pyproject_findings(data):
                out.append(("build", path, detail, False))
        if artifact.kind == NPM and _is_manifest_to_scan(path):
            for detail in npm_script_findings(data):
                out.append(("npm-script", path, detail, detail in NPM_UNREAD))
        if artifact.kind == NPM and path == "package.json":
            for detail in npm_dependency_findings(data):
                out.append(("dependency", path, detail, False))
        if (base == "METADATA" and path.count("/") == 1 and path.split("/")[0].endswith(".dist-info")) \
                or (artifact.kind == SDIST and path == "PKG-INFO"):
            for detail in requires_dist_findings(data):
                out.append(("dependency", path, detail, False))
        if artifact.kind == NPM and base == "binding.gyp" and "/" not in path:
            out.append(("npm-script", path, "install=node-gyp rebuild (implicit)", False))
        if base.endswith(".pyc") and _pyc_source(path) not in files:
            out.append(("pyc-only", path, "no .py source", True))
        fmt = native_format(data)
        if fmt:
            out.append(("native", path, fmt, True))
    for path in sorted(artifact.links):
        out.append(("link", path, artifact.links[path], False))
    return out


def _host_char(ch):
    """Letters and digits of any script, combining marks and ._~%-: never a control character."""
    return ch.isalnum() or ch in "._~%-" or unicodedata.category(ch)[0] == "M"


def url_hosts(data):
    """Hosts (and ports) after a URL scheme, as found, with ASCII letters lower-cased."""
    if b"://" not in data:
        return
    start = 0
    while start < len(data):  # in parts: one character can make the whole text four times as large
        cut = _BREAK.search(data, start + _CHUNK)
        end = cut.start() if cut else len(data)
        yield from _hosts_in(data[start:end].decode("utf-8", "surrogateescape"))
        start = end


def _hosts_in(text):
    for match in _URL.finditer(text):
        start = end = match.end()
        while end < len(text) and _host_char(text[end]):
            end += 1
        if end == start:
            continue
        port = _PORT.match(text, end)
        host = text[start:end] + (port.group(0) if port else "")
        yield host.encode("utf-8").lower().decode("utf-8")


def _is_source_map(doc):
    """True if DOC is a version 3 source map with no key the format does not have."""
    if not isinstance(doc, dict) or doc.get("version") != 3:
        return False
    if not isinstance(doc.get("mappings"), str) or not isinstance(doc.get("sources"), list):
        return False
    for key, value in doc.items():
        if key in _SOURCE_MAP_LISTS:
            if not isinstance(value, list) or not all(
                    item is None or isinstance(item, _SOURCE_MAP_LISTS[key]) for item in value):
                return False
        elif key in _SOURCE_MAP_TEXT:
            if value is not None and not isinstance(value, str):
                return False
        elif key != "version":
            return False
    return True


def inline_source_map(path, data):
    """(offset of the encoded text, decoded bytes) of the source map comment that is the last
    line of a JavaScript or CSS file, or None. Anything else is left to be reported as a blob:
    a comment further up can be inside a function, and code can read it with toString()."""
    if not path.lower().endswith(SOURCE_MAP_FILES):
        return None
    end = len(data.rstrip())
    start = data.rfind(b"\n", 0, end) + 1
    match = _SOURCE_MAP.fullmatch(data, start, end)
    if match is None or (match.group(1) == b"/*") != (match.group(3) is not None):
        return None
    try:
        decoded = base64.b64decode(match.group(2), validate=True)
        doc = json.loads(decoded.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    return (match.start(2), decoded) if _is_source_map(doc) else None


def _encoded(blob):
    """The DETAIL of one encoded string."""
    return "%s len=%d sha256=%s" % ("hex" if _HEX.fullmatch(blob) else "base64", len(blob),
                                    hashlib.sha256(blob).hexdigest()[:16])


def strings(artifact):
    """URL hosts, long encoded blobs and inline source maps, as (category, path, detail) tuples."""
    out = set()
    for path, data in artifact.files.items():
        for host in url_hosts(data):
            out.add(("url-host", path, host))
        offset, decoded = inline_source_map(path, data) or (None, b"")
        for match in _BLOB.finditer(data):
            category = "source-map" if match.start() == offset else "blob"
            out.add((category, path, _encoded(match.group(0))))
        # A map's own mappings have a separator every few characters, so a long run inside the
        # decoded map is data that something put there.
        for match in _BLOB.finditer(decoded):
            out.add(("blob", path, _encoded(match.group(0))))
    return sorted(out)

