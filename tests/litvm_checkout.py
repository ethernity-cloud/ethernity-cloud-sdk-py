"""The pox-smart-contract-litvm checkout the tests read the spec round's
commit from, and `git show <commit>:<path>` in it. The tests read spec/
files only so, each held to its line of spec/MANIFEST.sha256 at the same
commit; where no checkout holds the commit they skip."""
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
SOURCE_COMMIT = "c7e8f4a9"
MANIFEST = "MANIFEST.sha256"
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


def manifest_at(checkout, commit=SOURCE_COMMIT):
    """The entries {name: sha256} of spec/MANIFEST.sha256 at `commit` in
    `checkout`, or None when the checkout holds no such object. The manifest
    is sha256sum text: LF lines, the last one ended, each '<sha256>  <name>'."""
    data = shown_at(checkout, f"spec/{MANIFEST}", commit)
    if data is None:
        return None
    if b"\r" in data or not data.endswith(b"\n"):
        raise ValueError(f"spec/{MANIFEST} at {commit} is not LF-terminated lines")
    entries = {}
    for line in data.decode("ascii").rstrip("\n").split("\n"):
        m = LINE.match(line)
        if not m:
            raise ValueError(f"a line of spec/{MANIFEST} at {commit} is not '<sha256>  <name>': {line!r}")
        entries[m.group(2)] = m.group(1)
    return entries


_loaded = {}


def spec_bytes(name, commit=SOURCE_COMMIT):
    """The bytes of spec/<name> at `commit`, held to its line of
    spec/MANIFEST.sha256 at that commit; None where no checkout holds the
    commit. Bytes that do not hash to their line raise ValueError."""
    key = (commit, name)
    if key not in _loaded:
        checkout = litvm_checkout()
        data = None if checkout is None else shown_at(checkout, f"spec/{name}", commit)
        if data is not None:
            entries = manifest_at(checkout, commit)
            if entries is None or hashlib.sha256(data).hexdigest() != entries.get(name):
                raise ValueError(f"spec/{name} at {commit} does not hash to its line of spec/{MANIFEST} at {commit}")
        _loaded[key] = data
    return _loaded[key]


def spec_json(name, commit=SOURCE_COMMIT):
    """The parsed spec/<name> at `commit`, or None where no checkout holds it."""
    data = spec_bytes(name, commit)
    return None if data is None else json.loads(data)


def not_held(commit=SOURCE_COMMIT):
    """The skip reason of a test that reads spec/ at `commit` where no
    checkout holds the commit."""
    return f"no pox-smart-contract-litvm checkout holding {commit} (set {LITVM_ENV})"


def suite2_spec(name):
    """The parsed spec/<name> at SOURCE_COMMIT; the calling test skips where
    no checkout holds the commit."""
    value = spec_json(name)
    if value is None:
        pytest.skip(not_held())
    return value
