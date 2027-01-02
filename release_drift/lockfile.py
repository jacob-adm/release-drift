# SPDX-License-Identifier: Apache-2.0
"""Read two versions of a lockfile and list the packages whose version changed.

Formats, detected from content: npm package-lock.json or npm-shrinkwrap.json
(lockfileVersion 1-3), pinned requirements (NAME==VERSION, as pip-compile and
uv export write them), and uv.lock or poetry.lock (TOML, needs Python 3.11+)."""

import collections
import json
import os
import re

from .fetch import (_FILENAME, _NPM_NAME, _PYPI_NAME, _VERSION, MAX_DOWNLOAD, FetchError, _get,
                    check_digest, fetch, pypi_files)

NPM, PYPI = "npm", "pypi"
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;#\\]+)")


class LockfileError(Exception):
    pass


def pep503(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _strings(where, *values):
    if not all(isinstance(v, str) for v in values):
        raise LockfileError("%s: a name, version or source that is not a string" % where)


def _npm(data):
    """{install path: (name, version)} and [(name, reason)] skipped. An entry whose resolved URL
    is not the registry's tarball of its name and version is skipped: npm installs from that URL."""
    found, skipped = {}, []
    packages = data.get("packages")
    if isinstance(packages, dict):
        entries = [(path, meta) for path, meta in packages.items() if path]
    else:  # lockfileVersion 1: nested "dependencies"
        entries, stack = [], [("", data.get("dependencies") or {})]
        while stack:
            prefix, deps = stack.pop()
            if not isinstance(deps, dict):
                raise LockfileError("%s: dependencies is not an object" % (prefix or "lockfile"))
            for name, meta in deps.items():
                if not isinstance(meta, dict):
                    raise LockfileError("%s: entry %r is not an object" % (prefix or "lockfile", name))
                path = prefix + "node_modules/" + name
                entries.append((path, dict(meta, name=name)))
                stack.append((path + "/", meta.get("dependencies") or {}))
    for path, meta in entries:
        if not isinstance(meta, dict):
            continue
        name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
        version, resolved = meta.get("version", ""), meta.get("resolved", "")
        _strings(path, name, version, resolved)
        tarball = "https://registry.npmjs.org/%s/-/%s-%s.tgz" % (name, name.rsplit("/", 1)[-1], version)
        if meta.get("link") or not version or "node_modules/" not in path:
            skipped.append((name, "not installed from the registry"))
        elif resolved and resolved != tarball:
            skipped.append((name, "resolved from " + resolved.split("#")[0]))
        else:
            found[path] = (name, version)
    return found, skipped


def _toml(text):
    try:
        import tomllib
    except ImportError:
        raise LockfileError("uv.lock and poetry.lock need Python 3.11 or later")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise LockfileError("not a TOML lockfile: %s" % exc)
    except RecursionError:
        raise LockfileError("the TOML lockfile is nested too deeply to read")
    found, skipped = {}, []
    for pkg in data.get("package", []):
        if not isinstance(pkg, dict) or not isinstance(pkg.get("source") or {}, dict):
            raise LockfileError("a [[package]] entry or its source is not a table")
        name, version, source = pkg.get("name", ""), pkg.get("version", ""), pkg.get("source") or {}
        _strings("[[package]] %r" % (name,), name, version)
        # poetry.lock: no source means PyPI; uv.lock: source.registry names the index.
        index = "https://pypi.org/" if not source else source.get("registry") or source.get("url") or ""
        if not name or not version or not index.startswith("https://pypi.org/"):
            skipped.append((name, "not installed from PyPI"))
        else:
            found[pep503(name)] = (pep503(name), version)
    return found, skipped


def _requirements(text):
    found, skipped = {}, []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "--hash")):
            continue
        if line.startswith(("-", "git+", "http:", "https:", "file:", ".", "/")):
            skipped.append((line.split()[0], "not a NAME==VERSION pin"))
            continue
        m = _PIN.match(line)
        if m:
            found[pep503(m.group(1))] = (pep503(m.group(1)), m.group(3))
        else:
            skipped.append((line.split(";")[0].strip(), "not a NAME==VERSION pin"))
    return found, skipped


def read_lockfile(path):
    """(registry, {key: (name, version)}, [(name, reason)] skipped)."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise LockfileError("%s: %s" % (path, exc))
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    except RecursionError:
        raise LockfileError("%s is nested too deeply to read" % path)
    if isinstance(data, dict) and "lockfileVersion" in data:
        return (NPM,) + _npm(data)
    if re.search(r"^\[\[package\]\]", text, re.M):
        return (PYPI,) + _toml(text)
    if data is not None:
        raise LockfileError("%s: JSON without lockfileVersion is not a supported lockfile" % path)
    return (PYPI,) + _requirements(text)


def changes(old, new):
    """(upgraded [(name, old, new)], added [(name, version)], removed [(name, version)]),
    each sorted and without repeats."""
    up = {(o[0], o[1], new[k][1]) for k, o in old.items() if k in new and new[k][1] != o[1]}
    added = {new[k] for k in new if k not in old}
    removed = {old[k] for k in old if k not in new}
    return sorted(up), sorted(added), sorted(removed)


def _wheel_tag(filename):
    """The part of a wheel's name after NAME-VERSION: python, ABI and platform tags."""
    return filename[:-4].split("-", 2)[2] if filename.endswith(".whl") else None


def _cached(directory, kind):
    if not os.path.isdir(directory):
        return []
    names = sorted(n for n in os.listdir(directory) if not n.startswith("."))
    if kind == "wheel":
        return [n for n in names if n.endswith(".whl")]
    return [n for n in names if not n.endswith(".whl")]


def _check_names(registry, name, *versions):
    """The name and versions come from the lockfile and become directories under the cache."""
    if not (_PYPI_NAME if registry == PYPI else _NPM_NAME).match(name) or \
            not all(_VERSION.match(v) for v in versions):
        raise FetchError("invalid %s name or version" % ("PyPI" if registry == PYPI else "npm"))


def artifact_pair(registry, name, old, new, cache, kind="sdist"):
    """Paths of the OLD and NEW artifacts of NAME, from CACHE or downloaded into it.
    Wheels are paired by file tag; sdist and npm take the one file of each version."""
    _check_names(registry, name, old, new)
    dirs = [os.path.join(cache, registry, name.replace("/", "+"), v) for v in (old, new)]
    picked = []
    for version, directory in zip((old, new), dirs):
        files = _cached(directory, kind if registry == PYPI else "sdist")
        if not files:
            os.makedirs(directory, exist_ok=True)
            if registry == PYPI and kind == "wheel":
                files = [f[0] for f in pypi_files(name, version) if f[0].endswith(".whl")]
            else:
                fetch(registry, name, version, directory, kind if registry == PYPI else "sdist")
                files = _cached(directory, kind if registry == PYPI else "sdist")
        picked.append(files)
    if registry == PYPI and kind == "wheel":
        common = sorted(set(map(_wheel_tag, picked[0])) & set(map(_wheel_tag, picked[1])))
        if not common:
            # The cache may hold only some of a version's wheels: the registry has the list.
            picked = [[f[0] for f in pypi_files(name, v) if f[0].endswith(".whl")] for v in (old, new)]
            common = sorted(set(map(_wheel_tag, picked[0])) & set(map(_wheel_tag, picked[1])))
        if not common:
            raise FetchError("%s %s and %s share no wheel tag" % (name, old, new))
        out = []
        for version, directory, files in zip((old, new), dirs, picked):
            filename = [f for f in files if _wheel_tag(f) == common[0]][0]
            path = os.path.join(directory, filename)
            if not os.path.exists(path):
                _fetch_one_wheel(name, version, filename, directory)
            out.append(path)
        return out
    for version, files in zip((old, new), picked):
        if len(files) != 1:
            raise FetchError("%s %s: expected one %s file, found %d" % (name, version, kind, len(files)))
    return [os.path.join(d, f[0]) for d, f in zip(dirs, picked)]


def _fetch_one_wheel(name, version, filename, directory):
    for entry in pypi_files(name, version):
        if entry[0] == filename:
            return _save(entry, directory)
    raise FetchError("%s %s has no file %s" % (name, version, filename))


def _save(entry, directory):
    """Download one file of pypi_files into DIRECTORY after checking its name and digest."""
    filename, url, algorithm, digest, _ = entry
    if not _FILENAME.match(filename):
        raise FetchError("refusing file name %r" % filename)
    data = _get(url, MAX_DOWNLOAD)
    check_digest(data, algorithm, digest)
    tmp = os.path.join(directory, "." + filename)
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, os.path.join(directory, filename))


# --- the sdist and the wheel of one upgrade ------------------------------------------------

_Tag = collections.namedtuple("_Tag", "build python platform group")


def _tag(filename):
    """What a wheel's file name says, read as pip reads it: without regard to case, and with each
    part a set ("py2.py3"). BUILD is its number and what follows it, as pip orders them. GROUP is
    "any" for a wheel that installs on every platform, "linux" for Linux on x86-64, otherwise the platforms without their
    versions, so that macosx_11_0_arm64 and macosx_12_0_arm64 are one group."""
    parts = filename[:-len(".whl")].lower().split("-")
    build = re.match("([0-9]+)(.*)", parts[2]) if len(parts) > 5 else None
    platform = frozenset(parts[-1].split("."))
    group = ("any" if "any" in platform else "linux" if any(
        "linux" in p and p.endswith("x86_64") and not p.startswith("musl") for p in platform)
        else frozenset(re.sub("_[0-9]+_[0-9]+_", "_", p) for p in platform))
    return _Tag((int(build.group(1)), build.group(2)) if build else (),
                tuple(frozenset(p.split(".")) for p in parts[-3:-1]), platform, group)


def _pick_wheels(names, olds):
    """The wheels to compare, of a version's wheel NAMES: every one that is for every platform,
    and those of one Python for Linux on x86-64, also when they are for others too; if there is
    neither, one of the rest. Of several, the one with the highest build number (1-cp312-...), as
    pip prefers it; then one whose Python and platform a wheel of the old version, in OLDS, has."""
    known = {_tag(o)[1:] for o in olds}
    pythons = {(t[0], t[2]) for t in known}

    def rank(name):
        tag = _tag(name)
        return tag[1:] not in known, (tag.python, tag.group) not in pythons, name
    ranked = sorted(sorted(names, key=rank), key=lambda n: _tag(n).build, reverse=True)
    pure = [n for n in ranked if _tag(n).group == "any"]
    linux = [n for n in ranked if _tag(n).group == "linux"]
    return pure + [n for n in linux if _tag(n).python[0] & _tag(linux[0]).python[0]] or ranked[:1]


def _before(name, was):
    """(kind, file name, others) of the old version's file to compare the new wheel NAME with: a
    wheel of the same group, one for every platform or for Linux, the sdist, any wheel. OTHERS are
    the old wheels of the same group as that file: some may never have been compared."""
    new, groups = _tag(name), collections.defaultdict(list)
    for wheel in sorted(was["wheel"]):
        groups[_tag(wheel).group].append(wheel)
    files = groups.get(new.group) or groups.get("linux") or groups.get("any")
    if not files and was["sdist"]:
        return "sdist", min(was["sdist"]), []
    files = files or sorted(was["wheel"])
    best = min(files, key=lambda f: (_tag(f).python != new.python, _tag(f).platform != new.platform, f))
    return "wheel", best, [f for f in files if f != best]


def _listed(name, version, directory, offline):
    """{"sdist": {file name: registry entry or None}, "wheel": ...} of one PyPI version. With
    OFFLINE the files in DIRECTORY are the list, if there are any. Without it the registry's list
    is used even then: the directory may hold only some of the files."""
    if offline:
        found = {kind: dict.fromkeys(_cached(directory, kind)) for kind in ("sdist", "wheel")}
        if found["sdist"] or found["wheel"]:
            return found
    entries = pypi_files(name, version)
    return {"sdist": {e[0]: e for e in entries if e[4] == "sdist"},
            "wheel": {e[0]: e for e in entries if e[0].endswith(".whl")}}


def _local(directory, filename, entry):
    """The path of a listed file, downloaded into DIRECTORY unless it is there."""
    if not _FILENAME.match(filename):
        raise FetchError("refusing file name %r" % filename)
    path = os.path.join(directory, filename)
    if not os.path.exists(path):
        os.makedirs(directory, exist_ok=True)
        _save(entry, directory)
    return path


def both_pairs(name, old, new, cache, offline=False):
    """What to compare for one PyPI upgrade: ([(kind, function that returns the two paths, function
    that returns the paths of the old wheels _before calls others)], notes).

    Everything starts from what NEW publishes, as that is what gets installed: its sdist and
    wheels. Each is compared with OLD's closest file of the same kind, or, if OLD has none, with
    OLD's file of the other kind. The notes say what was not compared."""
    _check_names(PYPI, name, old, new)
    dirs = [os.path.join(cache, PYPI, name, v) for v in (old, new)]
    was, now = (_listed(name, v, d, offline) for v, d in zip((old, new), dirs))
    for version, files in ((old, was), (new, now)):
        if not files["sdist"] and not files["wheel"]:
            raise FetchError("%s %s has no sdist and no wheel" % (name, version))
    jobs, notes = [], []
    for kind in ("sdist", "wheel"):
        if not now[kind]:
            # With OFFLINE the cache is all that is known, and it may be incomplete.
            notes.append(("no %s of %s %s in the cache" if offline else "no %s of %s %s is published")
                         % (kind, name, new))
            continue
        picked = sorted(now[kind]) if kind == "sdist" else _pick_wheels(now[kind], was["wheel"])
        if len(now[kind]) > len(picked):
            notes.append("%d more wheel(s) of %s %s" % (len(now[kind]) - len(picked), name, new))
        for file in picked:
            if kind == "wheel":
                source, before, others = _before(file, was)
            else:
                source, before, others = ("sdist", min(was["sdist"]), []) if was["sdist"] else (
                    "wheel", _pick_wheels(was["wheel"], ())[0], [])
            jobs.append((kind, lambda b=before, f=file, s=source, k=kind: (
                _local(dirs[0], b, was[s][b]), _local(dirs[1], f, now[k][f])),
                lambda o=others: [_local(dirs[0], n, was["wheel"][n]) for n in o]))
    return jobs, notes


# Records whose DETAIL says all there is to know, so one of the sdist is not told again for the wheel.
_SAME_ANYWHERE = ("blob", "dependency", "source-map", "url-host")


def wheel_only(sdist, wheel, filename):
    """What the wheel's records add to the sdist's: (records, those of them that are only
    information). The wheel's FILENAME is put before each path.

    Every release rebuilds its compiled files, so a changed one, and the encoded strings in it,
    are information. A new compiled file is not."""
    told = {(r[0], r[1], r[3]) for r in sdist if r[0] in _SAME_ANYWHERE}
    files = {(r[1], r[2][4:] if r[2].startswith("src/") else r[2]) for r in sdist if r[0] == "file"}
    rebuilt = {r[2] for r in wheel if r[:2] == ("native", "changed")}
    records, quiet = set(), set()
    for r in wheel:
        if (r[0], r[1], r[3]) in told or (r[0] == "file" and (r[1], r[2]) in files):
            continue
        named = (r[0], r[1], filename if r[2] == "-" else filename + "/" + r[2], r[3])
        records.add(named)
        if r[2] in rebuilt and r[0] in ("native", "blob"):
            quiet.add(named)
    return records, quiet
