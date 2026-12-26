"""The pox-smart-contract-litvm checkout the tests read the spec round's
commit from, and `git show <commit>:<path>` in it. A spec/ file is read from
its local copy in tests/spec, else with `git show` from the checkout and then
written to its local copy; it is held to its line of spec/MANIFEST.sha256 at
the same commit, read the same way, and a file that does not hash to its line
raises ValueError. Where neither a local copy nor a checkout holds the commit
the tests skip. The local copies are ignored by git (.gitignore) and never
committed."""
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
LITVM_ENV = "POX_SMART_CONTRACT_LITVM"
# The commit of pox-smart-contract-litvm whose spec/ files the tests read and
# whose abi/ files the ABI copies of this repository are (spec/README.md
# "Pinning a copy").
SOURCE_COMMIT = "8c985f84"
MANIFEST = "MANIFEST.sha256"
# The directory of the local copies of SOURCE_COMMIT's spec/ files.
COPY_DIR = Path(__file__).resolve().parent / "spec"
LINE = re.compile(r"^([0-9a-f]{64})  (\S+)$")


def litvm_checkout():
    """POX_SMART_CONTRACT_LITVM, else the first pox-smart-contract-litvm
    beside this repository or beside a directory above it; None when none
    holds a .git."""
    candidates = [Path(os.environ[LITVM_ENV]).resolve()] if os.environ.get(LITVM_ENV) else []
    candidates += [base.parent / "pox-smart-contract-litvm" for base in [REPO] + list(REPO.parents)]
    return next((c for c in candidates if (c / ".git").exists()), None)


def shown_at(checkout, path, commit=SOURCE_COMMIT):
    """The bytes of `git show <commit>:<path>` in `checkout`; None when the
    checkout holds no such object."""
    shown = subprocess.run(["git", "-C", str(checkout), "show", f"{commit}:{path}"], capture_output=True)
    return shown.stdout if shown.returncode == 0 else None


def copy_path(name):
    """The path of the local copy of spec/<name> at SOURCE_COMMIT."""
    return COPY_DIR / name


def _found(name):
    """spec/<name> at SOURCE_COMMIT as (bytes, path, local): its local copy,
    else the checkout's; None where neither holds it."""
    path = copy_path(name)
    if path.is_file():
        return path.read_bytes(), path, True
    checkout = litvm_checkout()
    data = None if checkout is None else shown_at(checkout, f"spec/{name}")
    return None if data is None else (data, path, False)


def _keep(found):
    """Writes the bytes the checkout answered to their local copy."""
    data, path, local = found
    if not local:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


_manifest = []


def spec_manifest():
    """The entries {name: sha256} of spec/MANIFEST.sha256 at SOURCE_COMMIT,
    its local copy else the checkout's (then written to the local copy); None
    where neither holds it. The manifest is sha256sum text: LF lines, the last
    one ended, each '<sha256>  <name>'."""
    if not _manifest:
        found = _found(MANIFEST)
        entries = None
        if found is not None:
            data = found[0]
            if b"\r" in data or not data.endswith(b"\n"):
                raise ValueError(f"spec/{MANIFEST} at {SOURCE_COMMIT} is not LF-terminated lines")
            entries = {}
            for line in data.decode("ascii").rstrip("\n").split("\n"):
                m = LINE.match(line)
                if not m:
                    raise ValueError(f"a line of spec/{MANIFEST} at {SOURCE_COMMIT} is not '<sha256>  <name>': {line!r}")
                entries[m.group(2)] = m.group(1)
            _keep(found)
        _manifest.append(entries)
    return _manifest[0]


_loaded = {}


def spec_bytes(name):
    """The bytes of spec/<name> at SOURCE_COMMIT, its local copy else the
    checkout's (then written to the local copy), held to its line of
    spec/MANIFEST.sha256 at that commit; None where neither holds it. Bytes
    that do not hash to their line raise ValueError."""
    if name not in _loaded:
        found = _found(name)
        if found is not None:
            entries = spec_manifest()
            if entries is None or hashlib.sha256(found[0]).hexdigest() != entries.get(name):
                where = found[1] if found[2] else f"spec/{name}"
                raise ValueError(f"{where} does not hash to its line of spec/{MANIFEST} at {SOURCE_COMMIT}")
            _keep(found)
        _loaded[name] = None if found is None else found[0]
    return _loaded[name]


def spec_json(name):
    """The parsed spec/<name> at SOURCE_COMMIT, or None where neither a local
    copy nor a checkout holds it."""
    data = spec_bytes(name)
    return None if data is None else json.loads(data)


def not_held():
    """The skip reason of a test that reads spec/ where neither a local copy
    nor a checkout holds SOURCE_COMMIT."""
    return f"no local copy and no pox-smart-contract-litvm checkout holding {SOURCE_COMMIT} (set {LITVM_ENV})"


def suite2_spec(name):
    """The parsed spec/<name> at SOURCE_COMMIT; the calling test skips where
    neither a local copy nor a checkout holds the commit."""
    value = spec_json(name)
    if value is None:
        pytest.skip(not_held())
    return value


def times_figure(name):
    """The figure `name` of spec/session-rows.json times.figures at
    SOURCE_COMMIT, its seconds or its count; the calling test skips where
    neither a local copy nor a checkout holds the commit."""
    (figure,) = [entry for entry in suite2_spec("session-rows.json")["times"]["figures"] if entry["name"] == name]
    (value,) = [figure[unit] for unit in ("seconds", "count") if unit in figure]
    return value
