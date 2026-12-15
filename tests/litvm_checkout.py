"""The pox-smart-contract-litvm checkout the tests read the spec round's
commit from, `git show <commit>:<path>` in it, and the copies of that
commit's spec/ files in tests/spec."""
import hashlib
import json
import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SPEC = Path(__file__).resolve().parent / "spec"
LITVM_ENV = "POX_SMART_CONTRACT_LITVM"
# The commit of pox-smart-contract-litvm the copies in this repository are
# taken from (spec/README.md "Pinning a copy").
SOURCE_COMMIT = "c7e8f4a9"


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
    """The parsed copy tests/spec/<name>, its bytes held to its line of
    tests/spec/MANIFEST.sha256 (test_spec_manifest.py compares both with
    SOURCE_COMMIT's)."""
    data = (SPEC / name).read_bytes()
    lines = dict(reversed(line.split("  ")) for line in
                 (SPEC / "MANIFEST.sha256").read_text(encoding="ascii").rstrip("\n").split("\n"))
    assert hashlib.sha256(data).hexdigest() == lines[name], name
    return json.loads(data)
