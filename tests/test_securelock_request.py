"""The order's request at the securelock of a PoX 2.0 network: the payload
and input strings models.py's factories take, against pox-smart-contract-litvm
spec/reserved-prefixes.json at SOURCE_COMMIT (suitePrefix: the strings of
suite 2 taken, `v4:` for a payload and an input and `v4s:` for an input that
opens a session, with an empty or "0" checksum as none; every string of
another suite refused), and the stored PoX ABI (securelock src
abi/etnyImplementationV2.abi): the release's getDORequestStamp and
DORequestData fragments of abi/EthernityImplementationV2_2_0.json at
SOURCE_COMMIT, its _getOrder, and no _getDORequestMetadata. The read itself
(request_strings, load_order_metadata) is test_f_securelock_boot.py's."""
import importlib
import json
import sys

import pytest

from tests.f_session_support import SRC
from tests.litvm_checkout import SOURCE_COMMIT, litvm_checkout, not_held, shown_at, suite2_spec

H = "ab" * 32


@pytest.fixture
def models(monkeypatch):
    monkeypatch.syspath_prepend(str(SRC))
    monkeypatch.delitem(sys.modules, "models", raising=False)
    return importlib.import_module("models")


def _factories(models):
    return {"payload": models.PayloadFactory.create_payload_metadata,
            "input": models.InputFactory.create_input_metadata}


# The four forms of the strings of suite 2, each as (text, version, IPFS
# hash, checksum).
FORMS = {
    "a checksum": ("v4:QmFile:" + H, "v4", "QmFile", H),
    "an empty checksum": ("v4:QmFile:", "v4", "QmFile", None),
    "the checksum 0": ("v4:QmFile:0", "v4", "QmFile", None),
    "a session": ("v4s:QmFile:0x" + H, "v4s", "QmFile", "0x" + H),
}


@pytest.mark.parametrize("form", sorted(FORMS))
@pytest.mark.parametrize("kind", ["payload", "input"])
def test_the_strings_of_suite_2_are_taken(models, kind, form):
    text, version, ipfs_hash, checksum = FORMS[form]
    metadata = _factories(models)[kind](text)
    assert type(metadata) is models.Suite2Metadata
    assert (metadata.version, metadata.ipfs_hash, metadata.checksum) == (version, ipfs_hash, checksum)
    assert metadata.has_checksum is (checksum is not None)


@pytest.mark.parametrize("kind", ["payload", "input"])
def test_each_string_of_the_file_is_taken_where_it_names_suite_2_and_refused_otherwise(models, kind):
    vectors = suite2_spec("reserved-prefixes.json")["suitePrefix"]["vectors"]
    assert {vector["suite"] for vector in vectors} >= {1, 2, 3}
    factory = _factories(models)[kind]
    for vector in vectors:
        if vector["suite"] == 2:
            assert factory(vector["text"]).version == vector["text"].split(":")[0], vector["name"]
        else:
            with pytest.raises(ValueError, match=f"Invalid {kind} metadata type"):
                factory(vector["text"])


def test_the_strings_of_another_form_are_refused(models):
    for text in ("QmFile", "v3:QmFile:" + H, "v0:QmFile", "v4 :QmFile:" + H):
        for kind, factory in _factories(models).items():
            with pytest.raises(ValueError, match=f"Invalid {kind} metadata type"):
                factory(text)


def test_a_request_of_suite_2_is_read_with_the_order_s_data_owner(models):
    owner = "0x" + "11" * 20
    strings = ("v3:QmSecurelock:etny-pynithy-testnet:0:0:0x42", "v4:QmPayload:" + H, "v4s:QmInput:", "0x" + "22" * 20)
    metadata = models.DOReqMetadata((owner,) + strings, 12)
    assert (metadata.do_owner, metadata.trustedzone_image_name, metadata.node_address) == (
        owner, "etny-pynithy-testnet", strings[3])
    assert metadata.payload_metadata_obj.checksum == H and not metadata.input_metadata_obj.has_checksum


def test_the_stored_pox_abi_holds_the_release_s_reads_of_a_request_and_not_get_do_request_metadata():
    checkout = litvm_checkout()
    if checkout is None:
        pytest.skip(not_held())
    source = shown_at(checkout, "abi/EthernityImplementationV2_2_0.json")
    assert source is not None, f"{checkout} holds no {SOURCE_COMMIT}:abi/EthernityImplementationV2_2_0.json"
    release = {entry.get("name"): entry for entry in json.loads(source)}
    stored = {entry.get("name"): entry
              for entry in json.loads((SRC / "abi" / "etnyImplementationV2.abi").read_text(encoding="utf-8"))}
    for name in ("getDORequestStamp", "DORequestData"):
        assert stored[name] == release[name], name
    assert "_getDORequestMetadata" not in stored and "_getDORequestMetadata" not in release
    types = lambda entry, part: [field["type"] for field in entry[part]]
    for part in ("inputs", "outputs"):
        assert types(stored["_getOrder"], part) == types(release["_getOrder"], part)
