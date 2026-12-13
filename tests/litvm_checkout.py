"""The pox-smart-contract-litvm checkout the tests read the spec round's
commit from, and `git show <commit>:<path>` in it."""
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
LITVM_ENV = "POX_SMART_CONTRACT_LITVM"
# The commit of pox-smart-contract-litvm the copies in this repository are
# taken from (spec/README.md "Pinning a copy").
SOURCE_COMMIT = "2f600f6"
# The commit of pox-smart-contract-litvm whose spec/ files of suite 2 the
# securelock's and the publish's tests read, by `git show` in the checkout
# litvm_checkout finds, and the SHA-256 of that commit's spec/MANIFEST.sha256,
# which names the SHA-256 of every file read.
SUITE2_COMMIT = "c4a7d918"
SUITE2_MANIFEST_SHA256 = "4363c1299d02dfabd544598c912dfb2dd40b1ccab9a567aa0adaed66edd39594"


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


def suite2_spec(name):
    """The parsed spec/<name> of SUITE2_COMMIT, its bytes held to that
    commit's manifest line and the manifest to SUITE2_MANIFEST_SHA256; the
    calling test is skipped where no checkout is found."""
    checkout = litvm_checkout()
    if checkout is None:
        pytest.skip(f"no pox-smart-contract-litvm checkout found (set {LITVM_ENV})")
    manifest = shown_at(checkout, "spec/MANIFEST.sha256", SUITE2_COMMIT)
    assert manifest is not None, f"{checkout} holds no {SUITE2_COMMIT}:spec/MANIFEST.sha256"
    assert hashlib.sha256(manifest).hexdigest() == SUITE2_MANIFEST_SHA256
    shown = shown_at(checkout, f"spec/{name}", SUITE2_COMMIT)
    assert shown is not None, f"{checkout} holds no {SUITE2_COMMIT}:spec/{name}"
    lines = dict(reversed(line.split("  ")) for line in manifest.decode("ascii").rstrip("\n").split("\n"))
    assert hashlib.sha256(shown).hexdigest() == lines[name], name
    return json.loads(shown)
