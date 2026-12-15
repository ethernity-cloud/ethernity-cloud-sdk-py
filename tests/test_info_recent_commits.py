"""ecld-info's ESR section reads an enclave's StateCommitted logs from the
chain head backwards in eth_getLogs ranges of at most LOG_RANGE_BLOCKS
blocks, inclusive, stopping at the range that completes the count asked for
and at COMMITS_LOOKBACK_BLOCKS below the head; the logs come back oldest
first. The section and `ecld-info esr count|state|list` read the
registry's commitSeq, an enclave's keyCount and keysOf, and getState's
pointer, whose CID they spell. Checked against esr_local's registry as the
chain."""
import argparse
import importlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from ethernity_cloud_sdk_py.commands import info

SRC = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py/commands/pynithy/build/securelock/src"
CALLER = "0x" + "11" * 20
ESR = "0x" + "e5" * 20


@pytest.fixture
def chain(monkeypatch):
    monkeypatch.syspath_prepend(str(SRC))
    for name in ("ecld_state", "esr_local"):
        sys.modules.pop(name, None)
    ecld_state = importlib.import_module("ecld_state")
    esr_local = importlib.import_module("esr_local")
    wired = esr_local.install(ecld_state, caller=CALLER, file_prefix=None)
    staged = []
    ecld_state.set_local_commit_apply(
        lambda enclave, key_hash, cid, expected_version, nonce=0:
            staged.append(key_hash.hex()[:16]))
    ecld_state.configure(
        identity_priv=b"ecld-local-test-identity-key-0001",
        swift_stream_service=wired["swift"], bucket="ecld-local",
        contract_address="0xLOCAL", web3=wired["web3"], caller=CALLER)
    registry = ecld_state.StateRegistry()

    def land(block, key="counter"):
        """One commit of `key`, landed at `block`."""
        registry.commit(key, lambda s: {"n": (s or {}).get("n", 0) + 1})
        wired["registry"].land_at(block)
        swift = wired["swift"]
        key16 = staged.pop(0)
        name = sorted(n for n in swift._store
                      if n.startswith("ecld-local/esr.commit.%s." % key16))[0]
        wired["registry"].relay(json.loads(swift._store.pop(name)))

    spans = []
    original = esr_local._StateCommittedEvent.get_logs

    def recording(self, argument_filters=None, from_block=None, to_block=None, **kwargs):
        spans.append((from_block, to_block))
        return original(self, argument_filters, from_block, to_block, **kwargs)
    monkeypatch.setattr(esr_local._StateCommittedEvent, "get_logs", recording)
    monkeypatch.setattr(info, "LOG_RANGE_BLOCKS", 7)
    monkeypatch.setattr(info, "COMMITS_LOOKBACK_BLOCKS", 100)

    for block in (10, 20, 25):
        land(block)
    w3 = wired["web3"]
    return w3, w3.eth.contract(), registry.wallet_address, spans, SimpleNamespace(reg=wired["registry"], land=land)


def blocks(logs):
    return [log.blockNumber for log in logs]


def test_the_walk_stops_at_the_range_that_completes_the_count(chain):
    w3, esr, wallet, spans, _ = chain
    assert blocks(info._recent_commits(w3, esr, wallet, 2)) == [20, 25]
    assert spans == [(19, 25)]


def test_the_ranges_are_contiguous_and_at_most_the_range_width_inclusive(chain):
    w3, esr, wallet, spans, _ = chain
    assert blocks(info._recent_commits(w3, esr, wallet, 3)) == [10, 20, 25]
    assert spans == [(19, 25), (12, 18), (5, 11)]
    assert all(hi - lo + 1 <= info.LOG_RANGE_BLOCKS for lo, hi in spans)


def test_the_walk_ends_at_the_lookback_below_the_head(chain, monkeypatch):
    w3, esr, wallet, spans, _ = chain
    monkeypatch.setattr(info, "COMMITS_LOOKBACK_BLOCKS", 10)
    assert blocks(info._recent_commits(w3, esr, wallet, 5)) == [20, 25]
    assert spans == [(19, 25), (15, 18)]


def test_the_walk_ends_at_block_zero_when_the_count_is_not_reached(chain):
    w3, esr, wallet, spans, _ = chain
    assert blocks(info._recent_commits(w3, esr, wallet, 5)) == [10, 20, 25]
    assert spans[-1] == (0, 4)
    assert len(spans) == 4


def test_another_enclaves_logs_are_not_read(chain):
    w3, esr, wallet, spans, _ = chain
    assert info._recent_commits(w3, esr, "0x" + "22" * 20, 1) == []


def test_the_section_reads_the_registrys_commits_the_enclaves_keys_and_the_cids(chain):
    w3, esr, wallet, spans, more = chain
    more.land(30, "other")
    reg = more.reg
    counter, other = info._key_hash("counter"), info._key_hash("other")
    out = info.section_esr(w3, ESR, wallet, 2)
    assert (out["esr_contract"], out["registry_commits"], out["enclave_keys"]) == (ESR, 4, 2)
    assert out["recent_commits"] == [
        {"key_hash": "0x" + counter.hex(), "version": 3, "cid": reg.state(wallet, counter)[0],
         "sequence": 3, "nonce": 3, "block": 25},
        {"key_hash": "0x" + other.hex(), "version": 1, "cid": reg.state(wallet, other)[0],
         "sequence": 4, "nonce": 1, "block": 30}]
    assert "enclave_keys" not in info.section_esr(w3, ESR, None, 2)


def _query(monkeypatch, w3, **kwargs):
    monkeypatch.setattr(info, "_resolve_network", lambda name, cfg: ("LOCAL", None, ESR))
    monkeypatch.setattr(info, "_w3", lambda rpc: w3)
    args = dict(network=None, contract=None, rpc="local", enclave=None, key=None, start=0, limit=50)
    args.update(kwargs)
    return info.esr_query(argparse.Namespace(**args))


def test_count_state_and_list_read_the_registry_in_its_pointer_form(chain, monkeypatch):
    w3, esr, wallet, spans, more = chain
    more.land(30, "other")
    reg = more.reg
    counter, other = info._key_hash("counter"), info._key_hash("other")
    assert _query(monkeypatch, w3, esr_cmd="count") == {"network": "LOCAL", "registry_commits": 4}
    assert _query(monkeypatch, w3, esr_cmd="count", enclave=wallet)["enclave_keys"] == 2
    state = _query(monkeypatch, w3, esr_cmd="state", enclave=wallet, key="counter")
    cid = reg.state(wallet, counter)[0]
    assert (state["exists"], state["version"], state["nonce"], state["cid"], state["committed_block"]) == (
        True, 3, 3, cid, 25)
    assert state["pointer_kind"] == 2 and cid.startswith("bafkrei")
    absent = _query(monkeypatch, w3, esr_cmd="state", enclave=wallet, key="never")
    assert (absent["exists"], absent["cid"], absent["pointer_kind"], absent["committed_block"]) == (False, None, 0, 0)
    listed = _query(monkeypatch, w3, esr_cmd="list", enclave=wallet, start=1, limit=5)
    assert (listed["total"], listed["start"], listed["returned"]) == (2, 1, 1)
    assert listed["entries"] == [{"key_hash": "0x" + other.hex(), "cid": reg.state(wallet, other)[0],
                                  "version": 1, "committed_block": 30}]
    assert _query(monkeypatch, w3, esr_cmd="list", enclave=CALLER)["entries"] == []


def test_list_and_count_take_the_enclave_on_the_command_line():
    parser = info.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["esr", "list"])
    args = parser.parse_args(["esr", "list", "--enclave", CALLER, "--limit", "3"])
    assert (args.esr_cmd, args.enclave, args.start, args.limit) == ("list", CALLER, 0, 3)
    assert parser.parse_args(["esr", "count", "--enclave", CALLER]).enclave == CALLER
    assert parser.parse_args(["esr", "count"]).enclave is None
