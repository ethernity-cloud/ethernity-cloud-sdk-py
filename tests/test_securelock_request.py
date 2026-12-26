"""The order's request at the securelock of a PoX 2.0 network: the payload
and input strings models.py's factories take, against pox-smart-contract-litvm
spec/reserved-prefixes.json at SOURCE_COMMIT (suitePrefix: the strings of
suite 2 taken, `v4:` for a payload and an input and `v4s:` for an input that
opens a session, which the input string alone tells; every string of
another suite refused; requestStrings: the checksum 64 hex digits of either
case, 0x before them or not, else none, nothing trimmed, the file's vectors
read and each of its fourteen cases ended at the securelock's checksum_end
and validate_client_payload as the trustedzone ends it, under the request
digest key of spec/proof-tags.json's vectors), and the stored PoX ABI
(securelock src abi/etnyImplementationV2.abi): the release's
getDORequestStamp and DORequestData fragments of
abi/EthernityImplementationV2_2_0.json at SOURCE_COMMIT, its _getOrder, and
no _getDORequestMetadata. The read itself (request_strings,
load_order_metadata) is test_f_securelock_boot.py's."""
import importlib
import json
import sys
from types import SimpleNamespace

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


# The forms of the strings of suite 2, each as (text, version, IPFS hash,
# checksum, session).
FORMS = {
    "a checksum": ("v4:QmFile:" + H, "v4", "QmFile", H, False),
    "a checksum of upper-case digits": ("v4:QmFile:" + H.upper(), "v4", "QmFile", H, False),
    "a checksum after 0x": ("v4:QmFile:0x" + H, "v4", "QmFile", H, False),
    "an empty checksum": ("v4:QmFile:", "v4", "QmFile", None, False),
    "the checksum 0": ("v4:QmFile:0", "v4", "QmFile", None, False),
    "a checksum of 63 digits": ("v4:QmFile:" + H[:63], "v4", "QmFile", None, False),
    "a checksum of 65 digits": ("v4:QmFile:" + H + "a", "v4", "QmFile", None, False),
    "a checksum after 0X": ("v4:QmFile:0X" + H, "v4", "QmFile", None, False),
    "a checksum with a space before it": ("v4:QmFile: " + H, "v4", "QmFile", None, False),
    "a checksum with a space after it": ("v4:QmFile:" + H + " ", "v4", "QmFile", None, False),
    "a checksum of letters that are no hex digits": ("v4:QmFile:" + "zz" * 32, "v4", "QmFile", None, False),
    "a fourth field": ("v4:QmFile:" + H + ":x", "v4", "QmFile", H, False),
    "no third field": ("v4:QmFile", "v4", "QmFile", None, False),
    "no file": ("v4::" + H, "v4", "", H, False),
    "no field after the prefix": ("v4:", "v4", "", None, False),
    "a session": ("v4s:QmFile:0x" + H, "v4s", "QmFile", H, True),
}


@pytest.mark.parametrize("form", sorted(FORMS))
@pytest.mark.parametrize("kind", ["payload", "input"])
def test_the_strings_of_suite_2_are_taken(models, kind, form):
    text, version, ipfs_hash, checksum, session = FORMS[form]
    metadata = _factories(models)[kind](text)
    assert type(metadata) is models.Suite2Metadata
    assert (metadata.version, metadata.ipfs_hash, metadata.checksum) == (version, ipfs_hash, checksum)
    assert metadata.has_checksum is (checksum is not None) and metadata.session is session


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
    assert metadata.input_metadata_obj.session and not metadata.payload_metadata_obj.session


def test_the_checksum_s_form_is_the_file_s(models):
    checksum = suite2_spec("reserved-prefixes.json")["requestStrings"]["checksum"]
    assert "64 hex digits of either case, 0x before them or not" in checksum
    assert models.CHECKSUM_FORM.pattern == "(?:0x)?([0-9a-fA-F]{64})"
    for vector in suite2_spec("reserved-prefixes.json")["requestStrings"]["vectors"]:
        metadata = models.Suite2Metadata(vector["string"])
        assert (metadata.ipfs_hash, metadata.checksum) == (vector["cid"], vector["checksum"]), vector["name"]
        assert metadata.session is vector["string"].startswith("v4s:"), vector["name"]


def _checker(models, payload, input_string, handed, key):
    """EtnySecureLock's checksum_end and validate_client_payload over the
    request's two strings and the plaintexts `handed` by their objects'
    names, the request digest key a bytearray of its own of `key`."""
    from tests.test_f_securelock_boot import _compile
    names = SimpleNamespace(payload="payload.securelock", input="input.securelock")
    cls = _compile(["checksum_end", "validate_client_payload", "drop_request_digest_key", "wipe", "handed_text"],
                   stub_methods=["def __handed_object(self, name, refusal):\n    return self.handed[name]\n"],
                   namespace={"task_digest": importlib.import_module("task_digest"), "NAMES": names,
                              "TaskStatus": SimpleNamespace(PAYLOAD_CHECKSUM_ERROR=6, INPUT_CHECKSUM_ERROR=7)})
    app = cls.__new__(cls)
    app._metadata = SimpleNamespace(payload_metadata_obj=models.Suite2Metadata(payload),
                                    input_metadata_obj=models.Suite2Metadata(input_string))
    app.handed, app.request_digest_key = handed, bytearray(key)
    app.is_valid_client_data, app.task_code, app.task_result = False, None, None
    return app


def test_the_securelock_ends_each_case_of_the_file_as_the_trustedzone_does(models):
    strings = suite2_spec("reserved-prefixes.json")["requestStrings"]
    key = bytes.fromhex(suite2_spec("proof-tags.json")["vectors"]["requestDigestKey"]["key"].removeprefix("0x"))
    plaintexts = {vector["kind"]: vector["plaintext"] for vector in strings["vectors"]
                  if vector["name"] in ("payload", "input")}
    cases = strings["cases"]["cases"]
    assert len(cases) == 14
    ends = {}
    for case in cases:
        payload = plaintexts["payload"].encode("utf-8")
        # The trustedzone hands over the input's plaintext where the string
        # names a file, and an empty one where it names none.
        given = models.Suite2Metadata(case["input"])
        input_data = plaintexts["input"].encode("utf-8") if given.ipfs_hash else b""
        handed = {"payload.securelock": payload, "input.securelock": input_data}
        end = _checker(models, case["payload"], case["input"], handed, key).checksum_end(payload, input_data)
        app = _checker(models, case["payload"], case["input"], handed, key)
        held = app.request_digest_key
        app.validate_client_payload()
        assert app.request_digest_key is None and len(held) == 32 and not any(held), case["name"]
        assert (app.task_code, app.task_result) == (end or (None, None)), case["name"]
        assert app.is_valid_client_data is (end is None), case["name"]
        if end is None:
            assert (app.payload_data, app.input_data) == (plaintexts["payload"], input_data.decode("utf-8"))
        ends[case["name"]] = end
        if all(case["facts"].values()):
            assert end == (None if case["ends"] is None else (case["ends"]["code"], case["ends"]["text"])), case["name"]
        else:
            # An end of a fact the trustedzone reads before it hands anything
            # over (the securelock image's key set, the payload's bytes of its
            # CID): the securelock is handed nothing, and its own reading of
            # the same strings runs nothing either.
            assert case["ends"]["code"] in (32, 45) and end is not None, case["name"]
    assert {name for name, end in ends.items() if end is None} == {"input-v4-colon", "checksum-0x-upper-case"}
    assert ends["payload-sha256-of-its-plaintext"] == (6, "PAYLOAD CHECKSUM DOESN'T MATCH")
    assert ends["input-sha256-of-the-empty-string"] == (7, "INPUT CHECKSUM DOESN'T MATCH")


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
