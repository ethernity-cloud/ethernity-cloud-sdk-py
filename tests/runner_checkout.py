"""The ethernity-cloud-runner-py checkout the tests read the runner's source
from, at RUNNER_COMMIT, with `git show <commit>:<path>` in it
(litvm_checkout.shown_at). The bytes are parsed where they are read: no copy
of a file of the runner is written anywhere. Where no checkout holds the
commit the tests that read it skip."""
import os
from pathlib import Path

from tests.litvm_checkout import REPO, shown_at

RUNNER_ENV = "ETHERNITY_CLOUD_RUNNER_PY"
# The commit of ethernity-cloud-runner-py the command's calls are held to.
RUNNER_COMMIT = "39dd049b5886248c9b8e48142d21fc111b5b6fbc"


def runner_checkout():
    """ETHERNITY_CLOUD_RUNNER_PY, else the first ethernity-cloud-runner-py
    beside this repository or beside a directory above it; None when none
    holds a .git."""
    candidates = [Path(os.environ[RUNNER_ENV]).resolve()] if os.environ.get(RUNNER_ENV) else []
    candidates += [base.parent / "ethernity-cloud-runner-py" for base in [REPO] + list(REPO.parents)]
    return next((c for c in candidates if (c / ".git").exists()), None)


def runner_file(path):
    """The bytes of the runner's file `path` at RUNNER_COMMIT; None where no
    checkout holds the commit."""
    checkout = runner_checkout()
    return None if checkout is None else shown_at(checkout, path, RUNNER_COMMIT)


def not_held():
    """The skip reason of a test that reads the runner where no checkout
    holds RUNNER_COMMIT."""
    return f"no ethernity-cloud-runner-py checkout holding {RUNNER_COMMIT} (set {RUNNER_ENV})"
