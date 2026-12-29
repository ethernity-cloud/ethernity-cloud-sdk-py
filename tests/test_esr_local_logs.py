"""esr_local's registry, its logs read through the tests' log side
(tests/esr_local_logs.py), in the interface of pox-smart-contract-litvm's
EnclaveStateRegistry at SOURCE_COMMIT (abi/EnclaveStateRegistry.json,
esr.abi): commitFor testing the version (VersionMismatch), then the kind
(UnknownKind), then the signature over commitDigest with the digest of the
pointer it holds for the key for the order it is sent for (BadSignature),
each refusal changing nothing; commitDigest as the registry computes it
(spec/session-commits.json record.digests); a landed commit one
StateCommitted log at the chain head with the CID's pointer (kind, digest),
the version, the sequence and the blocks of the key's and the registry's
commits before it, and no nonce; getState's pointer, version and committed
block; keysOf listing an enclave's keys once each in first-commit order;
land_at placing later landings on later blocks; w3.eth.get_logs answering
eth_getLogs with the ABI-encoded raw logs that
contract.events.StateCommitted().process_log decodes, a bound that is
absent or "latest" at the chain head; spec/session-commits.json
refused.sequence replayed on it; a registry file of another form not
loaded; and install's runs landing the records of their envelopes, each
state object put as state.<cid>.enc, a later run reading the state by its
want."""
import importlib
import json
import sys

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak

from tests.esr_local_logs import logging_side
from tests.f_session_support import LOCAL, SRC
from tests.litvm_checkout import suite2_spec

CALLER = "0x" + "11" * 20
SIGNER = Account.from_key(keccak(text="esr_local test enclave"))
OTHER_SIGNER = Account.from_key(keccak(text="esr_local test other enclave"))
ENCLAVE = SIGNER.address
OTHER = OTHER_SIGNER.address
K1 = keccak(text="counter")
K2 = keccak(text="log")
# keccak256("StateCommitted(address,bytes32,uint8,bytes32,uint64,uint256,uint64,uint64)")
TOPIC0 = "0x" + keccak(text="StateCommitted(address,bytes32,uint8,bytes32,uint64,uint256,uint64,uint64)").hex()


@pytest.fixture
def esr(monkeypatch):
    monkeypatch.syspath_prepend(str(LOCAL))
    monkeypatch.syspath_prepend(str(SRC))
    for name in ("ecld_state", "esr_local", "answered"):
        sys.modules.pop(name, None)
    esr_local = importlib.import_module("esr_local")
    return importlib.import_module("ecld_state"), esr_local, logging_side(esr_local)


def cid_of(ecld_state, label):
    return ecld_state.cidv1_raw(label.encode("utf-8"))


def signed(ecld_state, reg, wallet, key_hash, cid, expected_version, previous, order_id):
    """The record of `wallet` saving `cid` on `previous` at
    `expected_version` for `order_id`, signed over the digest of `reg`'s
    chain and address."""
    enclave = wallet.address.lower()
    digest = ecld_state.commit_digest(reg.chain_id, reg.address, order_id, enclave, key_hash, cid,
                                      expected_version, previous)
    signature = "0x" + bytes(wallet.sign_message(encode_defunct(primitive=digest)).signature).hex()
    return {"enclave": enclave, "keyHash": "0x" + key_hash.hex(), "cid": cid, "expectedVersion": expected_version,
            "previous": previous, "signature": signature, "callerUsed": "", "owned": False}


def sent(ecld_state, reg, order_id, record):
    kind, digest = ecld_state.cid_pointer(record["cid"])
    return reg.commit_for(order_id, record["enclave"], record["keyHash"], kind, digest, record["expectedVersion"],
                          record["signature"])


def landed(ecld_state, esr_local, reg, wallet, key_hash, cids):
    """`cids` landed on `key_hash` of `wallet` one after the other from
    version 0, each save made on the one before it."""
    previous = ""
    for version, cid in enumerate(cids):
        sent(ecld_state, reg, esr_local.LOCAL_ORDER_ID,
             signed(ecld_state, reg, wallet, key_hash, cid, version, previous, esr_local.LOCAL_ORDER_ID))
        previous = cid


def test_a_landed_commit_is_one_log_at_the_head_block_with_the_pointer_and_the_blocks_before_it(esr):
    ecld_state, esr_local, side = esr
    reg = side.Registry()
    a, b, c = (cid_of(ecld_state, label) for label in "abc")
    reg.land_at(10)
    landed(ecld_state, esr_local, reg, SIGNER, K1, [a, b])
    reg.land_at(25)
    landed(ecld_state, esr_local, reg, SIGNER, K2, [c])
    logs = reg.logs(enclave=ENCLAVE, key_hash=K1, from_block=0)
    assert [(log.blockNumber, log.args.version, log.args.sequence, log.args.previousKeyBlock,
             log.args.previousCommitBlock) for log in logs] == [(10, 1, 1, 0, 0), (10, 2, 2, 10, 10)]
    assert (logs[0].args.kind, logs[0].args.digest) == ecld_state.cid_pointer(a)
    assert logs[0].args.enclave == ENCLAVE and logs[0].args.key == K1
    assert sorted(logs[0].args) == sorted(["enclave", "key", "kind", "digest", "version", "sequence",
                                           "previousKeyBlock", "previousCommitBlock"])
    assert (logs[0].logIndex, logs[1].logIndex) == (0, 1) and logs[0].transactionHash != logs[1].transactionHash
    assert [(log.blockNumber, log.args.sequence, log.args.previousKeyBlock, log.args.previousCommitBlock)
            for log in reg.logs(from_block=0)] == [(10, 1, 0, 0), (10, 2, 10, 10), (25, 3, 0, 10)]
    assert reg.commit_seq() == 3 and reg.last_commit_block() == 25
    contract = side.Web3(reg).eth.contract()
    assert contract.functions.commitSeq().call() == 3 and contract.functions.lastCommitBlock().call() == 25


def test_get_state_answers_the_pointer_the_version_and_the_committed_block_zeros_for_a_key_never_committed(esr):
    ecld_state, esr_local, side = esr
    reg = side.Registry()
    contract = side.Web3(reg).eth.contract()
    assert contract.functions.getState(ENCLAVE, K1).call() == [0, bytes(32), 0, 0]
    assert contract.functions.exists(ENCLAVE, K1).call() is False
    reg.land_at(4)
    v0 = "QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn"
    landed(ecld_state, esr_local, reg, SIGNER, K1, [v0])
    kind, digest, version, block = contract.functions.getState(ENCLAVE, K1).call()
    assert (kind, ecld_state.pointer_cid(kind, digest), version, block) == (1, v0, 1, 4)
    assert contract.functions.exists(ENCLAVE, K1).call() is True
    assert contract.functions.getVersion(ENCLAVE, K1).call() == 1


def test_commit_for_refuses_a_version_that_is_not_the_key_s_before_an_unknown_kind_and_a_bad_signature_each_changing_nothing(  # noqa: E501
        esr):
    ecld_state, esr_local, side = esr
    reg = side.Registry()
    order = esr_local.LOCAL_ORDER_ID
    a, b = cid_of(ecld_state, "a"), cid_of(ecld_state, "b")
    first = signed(ecld_state, reg, SIGNER, K1, a, 0, "", order)
    _, digest = ecld_state.cid_pointer(a)
    # The version is tested before the kind.
    with pytest.raises(esr_local.Refused, match="VersionMismatch: expected 1, actual 0"):
        reg.commit_for(order, first["enclave"], K1, 4, digest, 1, first["signature"])
    with pytest.raises(esr_local.Refused, match="UnknownKind"):
        reg.commit_for(order, first["enclave"], K1, 4, digest, 0, first["signature"])
    with pytest.raises(esr_local.Refused, match="BadSignature"):
        sent(ecld_state, reg, order + 1, first)
    with pytest.raises(esr_local.Refused, match="BadSignature"):
        sent(ecld_state, reg, order, signed(ecld_state, reg, SIGNER, K1, a, 0, b, order))
    with pytest.raises(esr_local.Refused, match="BadSignature"):
        sent(ecld_state, reg, order, dict(first, enclave=OTHER.lower()))
    with pytest.raises(esr_local.Refused, match="BadSignature"):
        sent(ecld_state, reg, order, dict(first, signature="0x1234"))
    assert reg.commit_seq() == 0 and reg.state(ENCLAVE, K1) == ("", 0, 0) and reg.logs() == []
    assert sent(ecld_state, reg, order, first) == 1
    assert sent(ecld_state, reg, order, signed(ecld_state, reg, SIGNER, K1, b, 1, a, order)) == 2
    # land passes the three refusals over and raises nothing for them.
    assert reg.land(order, first) is False
    assert esr_local.PASSED_OVER == ("VersionMismatch", "BadSignature", "UnknownKind")


def test_commit_digest_is_the_registry_s_the_digests_of_record_digests_for_its_chain_registry_and_order(esr):
    ecld_state, esr_local, side = esr
    spec = suite2_spec("session-commits.json")
    reg = side.Registry(address=spec["registry"], chain_id=spec["chainId"])
    contract = side.Web3(reg).eth.contract()
    records = spec["steps"]["withCommits"]["envelope"]["esr"]["commits"]
    assert len(records) == len(spec["record"]["digests"])
    for record, want in zip(records, spec["record"]["digests"]):
        kind, digest = ecld_state.cid_pointer(record["cid"])
        previous = ecld_state.previous_digest(record["previous"])
        assert "0x" + previous.hex() == want["previousDigest"]
        assert "0x" + contract.functions.commitDigest(
            want["orderId"], record["enclave"], record["keyHash"], kind, digest, record["expectedVersion"],
            previous).call().hex() == want["commitDigest"]
        signer = Account.recover_message(encode_defunct(primitive=contract.functions.commitDigest(
            want["orderId"], record["enclave"], record["keyHash"], kind, digest, record["expectedVersion"],
            previous).call()), signature=record["signature"])
        assert signer.lower() == spec["esr"]["wallet"]


def test_refused_sequence_on_the_emulator_each_record_s_answer_and_the_key_s_state_after_it(esr):
    ecld_state, esr_local, side = esr
    spec = suite2_spec("session-commits.json")
    reg = side.Registry(address=spec["registry"], chain_id=spec["chainId"])
    wallet = Account.from_key(spec["esr"]["enclaveWalletPrivateKey"])
    steps = spec["refused"]["sequence"]["steps"]
    key_hash = bytes.fromhex(steps[0]["record"]["keyHash"][2:])
    # The key at version 4 with the pointer before.cid, landed by order 4100.
    before = steps[0]["before"]
    previous = ""
    for version in range(before["version"]):
        cid = before["cid"] if version == before["version"] - 1 else cid_of(ecld_state, f"refused setup {version}")
        assert reg.land(4100, signed(ecld_state, reg, wallet, key_hash, cid, version, previous, 4100))
        previous = cid

    def state():
        kind, digest, version, _ = reg.pointer_state(wallet.address, key_hash)
        return version, ecld_state.pointer_cid(kind, digest)
    for step in steps:
        assert state() == (step["before"]["version"], step["before"]["cid"]), step["name"]
        if step["answer"] == "lands":
            assert reg.land(step["orderId"], step["record"]) is True, step["name"]
        else:
            with pytest.raises(esr_local.Refused, match=step["answer"]):
                sent(ecld_state, reg, step["orderId"], step["record"])
            assert reg.land(step["orderId"], step["record"]) is False, step["name"]
        assert state() == (step["after"]["version"], step["after"]["cid"]), step["name"]


def test_keys_of_pages_an_enclave_s_keys_in_first_commit_order_without_duplicates_key_count_counts_them(esr):
    ecld_state, esr_local, side = esr
    reg = side.Registry()
    a, b, c, d = (cid_of(ecld_state, label) for label in "abcd")
    landed(ecld_state, esr_local, reg, SIGNER, K1, [a, c])
    landed(ecld_state, esr_local, reg, OTHER_SIGNER, K2, [b])
    landed(ecld_state, esr_local, reg, SIGNER, K2, [d])
    contract = side.Web3(reg).eth.contract()
    assert contract.functions.keyCount(ENCLAVE).call() == 2 and contract.functions.keyCount(OTHER).call() == 1
    assert contract.functions.keysOf(ENCLAVE, 0, 1).call() == ([K1], 2)
    assert contract.functions.keysOf(ENCLAVE.lower(), 1, 10).call() == ([K2], 2)
    assert contract.functions.keysOf(ENCLAVE, 2, 10).call() == ([], 2)
    assert contract.functions.keysOf(ENCLAVE, 0, 0).call() == ([], 2)
    assert contract.functions.keysOf(OTHER, 0, 10).call() == ([K2], 1)
    assert [contract.functions.getVersion(ENCLAVE, k).call() for k in (K1, K2)] == [2, 1]


def test_land_at_places_later_landings_on_later_blocks_and_never_moves_the_chain_back(esr):
    ecld_state, esr_local, side = esr
    reg = side.Registry()
    order = esr_local.LOCAL_ORDER_ID
    a, b, c, d = (cid_of(ecld_state, label) for label in "abcd")
    reg.land_at(5)
    landed(ecld_state, esr_local, reg, SIGNER, K1, [a])
    reg.land_at(15)
    sent(ecld_state, reg, order, signed(ecld_state, reg, SIGNER, K1, b, 1, a, order))
    landed(ecld_state, esr_local, reg, OTHER_SIGNER, K1, [c])
    reg.land_at(30)
    sent(ecld_state, reg, order, signed(ecld_state, reg, SIGNER, K1, d, 2, b, order))
    cids = lambda logs: [ecld_state.pointer_cid(log.args.kind, log.args.digest) for log in logs]
    event = side.Web3(reg).eth.contract().events.StateCommitted
    assert cids(event.get_logs(argument_filters={"enclave": ENCLAVE, "key": K1}, from_block=0, to_block=15)) == [a, b]
    assert cids(event.get_logs(argument_filters={"enclave": ENCLAVE, "key": K1}, fromBlock=15)) == [b, d]
    assert cids(event.get_logs(argument_filters={"key": K1}, from_block=15, to_block=15)) == [b, c]
    assert cids(event.get_logs(argument_filters={"enclave": OTHER}, from_block=0)) == [c]
    assert [log.logIndex for log in event.get_logs(from_block=15, to_block=15)] == [0, 1]
    reg.land_at(30)
    assert reg.block_number == 30
    with pytest.raises(ValueError):
        reg.land_at(29)


def test_eth_get_logs_answers_the_web3_filter_with_raw_logs_that_process_log_decodes(esr):
    from web3 import Web3
    ecld_state, esr_local, side = esr
    address = Web3.to_checksum_address("0x" + "ab" * 20)
    reg = side.Registry(address=address)
    order = esr_local.LOCAL_ORDER_ID
    a, b, c = (cid_of(ecld_state, label) for label in "abc")
    reg.land_at(5)
    landed(ecld_state, esr_local, reg, SIGNER, K1, [a])
    reg.land_at(9)
    sent(ecld_state, reg, order, signed(ecld_state, reg, SIGNER, K1, b, 1, a, order))
    landed(ecld_state, esr_local, reg, OTHER_SIGNER, K2, [c])
    w3 = side.Web3(reg)
    raw = w3.eth.get_logs({"topics": [TOPIC0, "0x" + "00" * 12 + ENCLAVE[2:].lower(), "0x" + K1.hex()],
                           "address": [address], "fromBlock": 0, "toBlock": 8})
    assert [(log.blockNumber, log.logIndex) for log in raw] == [(5, 0)]
    log = raw[0]
    assert log.address == address and log.removed is False and log.transactionIndex == 0
    assert [t.hex() for t in log.topics] == [TOPIC0[2:], "00" * 12 + ENCLAVE[2:].lower(), K1.hex()]
    abi = [e for e in json.loads((SRC / "esr.abi").read_text(encoding="utf-8")) if e.get("name") == "StateCommitted"]
    real = Web3().eth.contract(address=address, abi=abi).events.StateCommitted()
    decoded = w3.eth.contract().events.StateCommitted().process_log(log)
    assert dict(real.process_log(dict(log))) == {
        **{k: v for k, v in decoded.items() if k != "args"}, "args": dict(decoded.args)}
    assert decoded.args.enclave == ENCLAVE and decoded.args.key == K1
    assert (decoded.args.kind, decoded.args.digest, decoded.args.version, decoded.args.sequence,
            decoded.args.previousKeyBlock, decoded.args.previousCommitBlock) == (
        2, ecld_state.cid_pointer(a)[1], 1, 1, 0, 0)
    both = w3.eth.get_logs({"topics": [TOPIC0, None, ["0x" + K1.hex(), "0x" + K2.hex()]], "fromBlock": 0})
    assert [real.process_log(dict(log))["args"]["previousCommitBlock"] for log in both] == [0, 5, 9]
    assert w3.eth.get_logs({"topics": [TOPIC0], "fromBlock": 0, "address": CALLER}) == []
    assert w3.eth.get_logs({"topics": [TOPIC0], "fromBlock": 0, "address": address.lower()}) == both
    assert w3.eth.get_logs({"fromBlock": 0}) == both


def test_a_block_bound_absent_or_latest_is_the_chain_head(esr):
    ecld_state, esr_local, side = esr
    reg = side.Registry()
    a, b = cid_of(ecld_state, "a"), cid_of(ecld_state, "b")
    landed(ecld_state, esr_local, reg, SIGNER, K1, [a])
    reg.land_at(4)
    sent(ecld_state, reg, esr_local.LOCAL_ORDER_ID,
         signed(ecld_state, reg, SIGNER, K1, b, 1, a, esr_local.LOCAL_ORDER_ID))
    da, db = ecld_state.cid_pointer(a)[1], ecld_state.cid_pointer(b)[1]
    w3 = side.Web3(reg)
    event = w3.eth.contract().events.StateCommitted
    assert [event().process_log(log).args.digest for log in w3.eth.get_logs({})] == [db]
    assert [log.args.digest for log in event.get_logs()] == [db]
    assert [log.args.digest for log in event.get_logs(from_block="latest")] == [db]
    assert [log.args.digest for log in event.get_logs(from_block="earliest")] == [da, db]
    assert [log.args.digest for log in event.get_logs(from_block="earliest", to_block="earliest")] == []
    assert [log.args.digest for log in event.get_logs(from_block=1, to_block=3)] == [da]


def test_the_registry_file_keeps_the_logs_the_entries_and_the_head(esr, tmp_path):
    ecld_state, esr_local, side = esr
    path = str(tmp_path / "registry.json")
    a, b, c = (cid_of(ecld_state, label) for label in "abc")
    persisted = side.Registry(file=path)
    persisted.land_at(7)
    landed(ecld_state, esr_local, persisted, SIGNER, K1, [a, b])
    reloaded = side.Registry(file=path)
    assert reloaded.block_number == 7 and reloaded.commit_seq() == 2 and reloaded.last_commit_block() == 7
    assert reloaded.keys_of(ENCLAVE, 0, 10) == ([K1], 1)
    assert reloaded.state(ENCLAVE, K1) == (b, 2, 7)
    assert [log.args.sequence for log in reloaded.logs(key_hash=K1, from_block=0)] == [1, 2]
    order = esr_local.LOCAL_ORDER_ID
    assert sent(ecld_state, reloaded, order, signed(ecld_state, reloaded, SIGNER, K1, c, 2, b, order)) == 3


@pytest.mark.parametrize("logs", [
    None,
    [{"enclave": ENCLAVE, "key": K1.hex(), "cid": "bafy9", "version": 3, "seq": 3, "nonce": 3,
      "blockNumber": 1, "transactionHash": "00" * 32, "logIndex": 0}],
    [{"enclave": ENCLAVE, "key": K1.hex(), "kind": 2, "digest": "00" * 32, "version": 3, "sequence": 3, "nonce": 3,
      "blockNumber": 1, "transactionHash": "00" * 32, "logIndex": 0}],
], ids=["no logs", "no pointer", "a nonce"])
def test_a_registry_file_of_another_form_is_not_loaded(esr, tmp_path, logs):
    ecld_state, esr_local, side = esr
    path = tmp_path / "registry.json"
    key = "%s|%s" % (ENCLAVE.lower(), K1.hex())
    written = {"entries": {key: {"cid": "bafy9", "version": 3, "updatedAt": 0, "nonce": 3}}, "nonce": {key: 3}}
    if logs is not None:
        written.update(refs=[[ENCLAVE, K1.hex()]], logs=logs, seq=3, block=1)
    path.write_text(json.dumps(written))
    reg = side.Registry(file=str(path))
    assert reg.commit_seq() == 0 and reg.last_commit_block() == 0 and reg.block_number == 1
    assert reg.state(ENCLAVE, K1) == ("", 0, 0) and reg.logs() == [] and reg.keys_of(ENCLAVE, 0, 10) == ([], 0)
    a = cid_of(ecld_state, "a")
    landed(ecld_state, esr_local, reg, SIGNER, K1, [a])
    assert json.loads(path.read_text())["seq"] == 1
    assert side.Registry(file=str(path)).state(ENCLAVE, K1) == (a, 1, 1)


def test_install_s_runs_land_each_record_of_their_envelopes_and_a_later_run_reads_the_state_by_its_want(esr):
    ecld_state, esr_local, side = esr
    wired = esr_local.install(ecld_state, caller=CALLER, file_prefix=None, registry=side.Registry())
    registry = ecld_state.StateRegistry()
    registry.commit("counter", lambda s: {"n": (s or {}).get("n", 0) + 1})
    registry.commit("counter", lambda s: {"n": (s or {}).get("n", 0) + 1})
    enclave = registry.wallet_address
    reg, swift = wired["registry"], wired["swift"]
    assert reg.state(enclave, K1)[1] == 2
    logs = reg.logs(enclave=enclave, key_hash=K1, from_block=0)
    cids = [ecld_state.pointer_cid(log.args.kind, log.args.digest) for log in logs]
    for cid in cids:
        assert f"{esr_local.LOCAL_BUCKET}/state.{cid}.enc" in swift._store
    # A run of its own: its read asks for the object by state.want.<cid>.
    esr_local.install(ecld_state, caller=CALLER, swift=swift, registry=reg)
    assert ecld_state.StateRegistry().get("counter") == {"n": 2}
    assert swift.get_file_content_bytes(esr_local.LOCAL_BUCKET, f"state.want.{cids[1]}") == (
        True, cids[1].encode("ascii"))


def test_a_cid_of_no_pointer_kind_is_refused_by_the_land_and_changes_nothing(esr):
    ecld_state, esr_local, side = esr
    reg = side.Registry()
    a = cid_of(ecld_state, "a")
    record = signed(ecld_state, reg, SIGNER, K1, a, 0, "", esr_local.LOCAL_ORDER_ID)
    for cid in ("bafy1", "", a.upper(), a[:-1] + "j", "Qm" + "1" * 44):
        with pytest.raises(ValueError):
            reg.land(esr_local.LOCAL_ORDER_ID, dict(record, cid=cid))
    assert reg.state(ENCLAVE, K1) == ("", 0, 0) and reg.logs() == [] and reg.commit_seq() == 0
