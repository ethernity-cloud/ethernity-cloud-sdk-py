"""The securelock's src/esr.abi, the ABI its state module (ecld_state.py) and
ecld-info (commands/info.py) read the EnclaveStateRegistry with, is a
byte-identical copy of pox-smart-contract-litvm's
abi/EnclaveStateRegistry.json at SOURCE_COMMIT, the file
ethernity-cloud-sdk-js's esr_abi.json equals. Each entry's selector or topic0
is the one spec/abi-selectors.json at SOURCE_COMMIT lists for
EnclaveStateRegistry.json, and that file lists no entry the copy lacks."""
import json
from pathlib import Path

import pytest

from tests.litvm_checkout import LITVM_ENV, SOURCE_COMMIT, litvm_checkout, not_held, shown_at, spec_json
from tests.test_image_registry_abi import selectors_of

REPO = Path(__file__).resolve().parents[1]
COPY = REPO / "ethernity_cloud_sdk_py" / "commands" / "pynithy" / "build" / "securelock" / "src" / "esr.abi"
SOURCE = "abi/EnclaveStateRegistry.json"
SELECTORS = spec_json("abi-selectors.json")
ROWS = None if SELECTORS is None else [e for e in SELECTORS["entries"] if e["abi"] == "EnclaveStateRegistry.json"]


@pytest.mark.skipif(ROWS is None, reason=not_held())
def test_every_entry_has_the_selector_abi_selectors_lists_and_it_lists_none_the_abi_lacks():
    listed = sorted((e["kind"], e["name"], e["signature"], e["topic0"] if e["kind"] == "event" else e["selector"])
                    for e in ROWS)
    assert len(ROWS) == 18
    assert selectors_of(json.loads(COPY.read_text(encoding="utf-8"))) == listed


def test_the_abi_holds_the_views_and_the_write_the_sdk_calls():
    entries = json.loads(COPY.read_text(encoding="utf-8"))
    names = {(e["type"], e.get("name")) for e in entries}
    for name in ("getState", "getVersion", "keyCount", "keysOf", "commitSeq", "commitDigest", "commitFor"):
        assert ("function", name) in names, name
    assert ("event", "StateCommitted") in names and len(entries) == 19


def test_the_abi_is_the_source_commit_s_enclave_state_registry():
    checkout = litvm_checkout()
    if checkout is None:
        pytest.skip(f"no pox-smart-contract-litvm checkout found (set {LITVM_ENV})")
    source = shown_at(checkout, SOURCE)
    assert source is not None, f"{checkout} holds no {SOURCE_COMMIT}:{SOURCE}"
    assert COPY.read_bytes() == source
