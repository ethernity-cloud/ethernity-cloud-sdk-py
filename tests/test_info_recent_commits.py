"""ecld-info's ESR section reads an enclave's StateCommitted logs from the
chain head backwards in eth_getLogs ranges of at most LOG_RANGE_BLOCKS
blocks, inclusive, stopping at the range that completes the count asked for
and at COMMITS_LOOKBACK_BLOCKS below the head; the logs come back oldest
first. The section and `ecld-info esr count|state|version|nonce|list` read
the registry's commitSeq, an enclave's keyCount and keysOf, and getState's
pointer, whose CID they spell, and its version, the nonce `esr nonce`
answers; no log and no answer holds a nonce. Checked against esr_local's
registry as the chain, each save of a run landed as the PoX lands it."""
import argparse
import importlib
import sys
from types import SimpleNamespace

import pytest

from ethernity_cloud_sdk_py.commands import info

from tests.esr_local_logs import logging_side
from tests.f_session_support import LOCAL, SRC

CALLER = "0x" + "11" * 20
ESR = "0x" + "e5" * 20


@pytest.fixture
def chain(monkeypatch):
    monkeypatch.syspath_prepend(str(LOCAL))
    monkeypatch.syspath_prepend(str(SRC))
    for name in ("ecld_state", "esr_local", "answered"):
        sys.modules.pop(name, None)
    ecld_state = importlib.import_module("ecld_state")
    esr_local = importlib.import_module("esr_local")
    side = logging_side(esr_local)
    wired = esr_local.install(ecld_state, caller=CALLER, file_prefix=None, registry=side.Registry())
    registry = ecld_state.StateRegistry()

    def land(block, key="counter"):
        """One commit of `key`, landed at `block`."""
        wired["registry"].land_at(block)
        registry.commit(key, lambda s: {"n": (s or {}).get("n", 0) + 1})

    spans = []
    original = side.StateCommitted.get_logs

    def recording(self, argument_filters=None, from_block=None, to_block=None, **kwargs):
        spans.append((from_block, to_block))
        return original(self, argument_filters, from_block, to_block, **kwargs)
    monkeypatch.setattr(side.StateCommitted, "get_logs", recording)
    monkeypatch.setattr(info, "LOG_RANGE_BLOCKS", 7)
    monkeypatch.setattr(info, "COMMITS_LOOKBACK_BLOCKS", 100)

    for block in (10, 20, 25):
        land(block)
    w3 = side.Web3(wired["registry"])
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
         "sequence": 3, "block": 25},
        {"key_hash": "0x" + other.hex(), "version": 1, "cid": reg.state(wallet, other)[0],
         "sequence": 4, "block": 30}]
    assert "enclave_keys" not in info.section_esr(w3, ESR, None, 2)


def test_the_full_summary_prints_each_recent_commit_with_no_nonce(chain, capsys):
    w3, esr, wallet, spans, more = chain
    info._print_full({"network": {"network": "LOCAL", "type": "testnet", "chain_id": 31337, "rpc": "local",
                                  "protocol_contract": "-", "image_registry": "-", "esr_contract": ESR},
                      "esr": info.section_esr(w3, ESR, wallet, 1),
                      "execution": {"error": "none"}})
    printed = capsys.readouterr().out
    cid = more.reg.state(wallet, info._key_hash("counter"))[0]
    assert f"    v3  sequence 3  0x{info._key_hash('counter').hex()}  {cid}  (block 25)" in printed
    assert "nonce" not in printed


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
    assert (state["exists"], state["version"], state["cid"], state["committed_block"]) == (True, 3, cid, 25)
    assert state["pointer_kind"] == 2 and cid.startswith("bafkrei") and "nonce" not in state
    absent = _query(monkeypatch, w3, esr_cmd="state", enclave=wallet, key="never")
    assert (absent["exists"], absent["cid"], absent["pointer_kind"], absent["committed_block"]) == (False, None, 0, 0)
    listed = _query(monkeypatch, w3, esr_cmd="list", enclave=wallet, start=1, limit=5)
    assert (listed["total"], listed["start"], listed["returned"]) == (2, 1, 1)
    assert listed["entries"] == [{"key_hash": "0x" + other.hex(), "cid": reg.state(wallet, other)[0],
                                  "version": 1, "committed_block": 30}]
    assert _query(monkeypatch, w3, esr_cmd="list", enclave=CALLER)["entries"] == []


def test_esr_nonce_and_version_answer_the_version_get_state_gives_the_next_save_s_number_being_it_and_1(
        chain, monkeypatch):
    w3, esr, wallet, spans, more = chain
    called = []
    functions = type(esr.functions)
    monkeypatch.setattr(functions, "getNonce", lambda self, *a: called.append(a), raising=False)
    nonce = _query(monkeypatch, w3, esr_cmd="nonce", enclave=wallet, key="counter")
    assert (nonce["nonce"], called) == (3, [])
    assert "nonce + 1" in nonce["note"]
    assert _query(monkeypatch, w3, esr_cmd="nonce", enclave=wallet, key="never")["nonce"] == 0
    assert _query(monkeypatch, w3, esr_cmd="version", enclave=wallet, key="counter")["version"] == 3


def test_list_and_count_take_the_enclave_on_the_command_line():
    parser = info.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["esr", "list"])
    args = parser.parse_args(["esr", "list", "--enclave", CALLER, "--limit", "3"])
    assert (args.esr_cmd, args.enclave, args.start, args.limit) == ("list", CALLER, 0, 3)
    assert parser.parse_args(["esr", "count", "--enclave", CALLER]).enclave == CALLER
    assert parser.parse_args(["esr", "count"]).enclave is None
