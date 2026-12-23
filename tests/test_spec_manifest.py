"""The specification files of pox-smart-contract-litvm the SDK is held to, at
SOURCE_COMMIT (tests/litvm_checkout.py): the files spec/README.md's table of
consumers ("Pinning a copy") gives the SDKs. spec/MANIFEST.sha256 at that
commit names each of them in bytewise name order, and each file hashes to its
line there; where neither a local copy nor a checkout holds the commit those
tests skip. The local copies are ignored by git and none is tracked."""
import subprocess

import pytest

from tests.litvm_checkout import COPY_DIR, MANIFEST, REPO, SOURCE_COMMIT, copy_path, not_held, spec_bytes, spec_manifest

SPEC_FILES = [
    "abi-selectors.json", "agent-objects.json", "broker-interface-id.json", "contract-blocks.json",
    "execution-spec.json", "handover.json", "heartbeat.json", "image-terms.json", "key-set.json",
    "metadata-keys.md", "output-seal.json", "reserved-prefixes.json", "secret-kinds.json", "session-commits.json",
    "session-rows.json", "suite2-envelope.json",
]


def git(*args):
    return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True, check=False)


@pytest.fixture
def entries():
    found = spec_manifest()
    if found is None:
        pytest.skip(not_held())
    return found


def test_the_manifest_names_every_spec_file_the_sdk_is_held_to_in_bytewise_order(entries):
    names = list(entries)
    assert names == sorted(names, key=lambda n: n.encode())
    for name in SPEC_FILES:
        assert name in entries, f"{name} is not in spec/{MANIFEST} at {SOURCE_COMMIT}"


@pytest.mark.parametrize("name", SPEC_FILES)
def test_each_spec_file_hashes_to_its_manifest_line(entries, name):
    assert spec_bytes(name) is not None, f"spec/{name} is not readable at {SOURCE_COMMIT}"


def test_git_ignores_the_local_copy_of_every_spec_file_and_of_the_manifest():
    for name in [MANIFEST] + SPEC_FILES:
        path = copy_path(name).relative_to(REPO).as_posix()
        assert git("check-ignore", "-q", "--no-index", path).returncode == 0, f"{path} is not ignored"


def test_git_tracks_no_file_in_the_directory_of_the_local_copies():
    listed = git("ls-files", "--", COPY_DIR.relative_to(REPO).as_posix())
    assert listed.returncode == 0
    assert listed.stdout == ""
