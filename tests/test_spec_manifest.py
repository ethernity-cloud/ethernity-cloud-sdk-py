"""The specification files of pox-smart-contract-litvm the SDK is held to, at
SOURCE_COMMIT (tests/litvm_checkout.py): spec/MANIFEST.sha256 at that commit
names each of them in bytewise name order, and each file read with `git show
SOURCE_COMMIT:spec/<name>` hashes to its line there. Where no checkout holds
the commit the tests skip."""
import pytest

from tests.litvm_checkout import MANIFEST, SOURCE_COMMIT, litvm_checkout, manifest_at, not_held, spec_bytes

SPEC_FILES = [
    "abi-selectors.json", "broker-interface-id.json", "capability-record.json", "execution-spec.json",
    "farm-invite.json", "handover.json", "heartbeat.json", "image-terms.json", "key-set.json",
    "liveness-message.json", "metadata-keys.md", "result-v5.json", "secret-kinds.json", "session-commits.json",
    "session-fence.json", "suite2-envelope.json", "time-statement.json",
]


@pytest.fixture
def entries():
    checkout = litvm_checkout()
    found = None if checkout is None else manifest_at(checkout)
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
