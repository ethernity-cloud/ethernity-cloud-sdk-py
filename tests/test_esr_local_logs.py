"""esr_local's registry as the chain the securelock reads back, in the
interface of pox-smart-contract-litvm c7e8f4a9 abi/EnclaveStateRegistry.json:
a landed commit is one StateCommitted log at the chain head with the CID's
pointer (kind, digest), the contract's version, sequence and nonce and the
blocks of the key's and the registry's commits before it; getState answers
the pointer, the version and the committed block; keysOf lists an enclave's
keys once each in first-commit order; land_at places later landings on later
blocks, so a read bounded by to_block sees the state as of that block;
w3.eth.get_logs answers eth_getLogs with the ABI-encoded raw logs that
contract.events.StateCommitted().process_log decodes, with a bound that is
absent or "latest" at the chain head; a CID of no pointer kind is refused
(UnknownKind); relay() applies a staged esr.commit.*.json as commitFor does
and refuses a relay nonce the registry has moved past; a registry file whose
logs carry no pointer is not loaded."""
import importlib
import json
import sys
from pathlib import Path

import pytest

from tests.litvm_checkout import suite2_spec

SRC = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py/commands/pynithy/build/securelock/src"
CALLER = "0x" + "11" * 20
ENCLAVE = "0xabCDeF0123456789AbcdEf0123456789aBCDEF01"
KEY = b"\x01" * 32
# keccak256("StateCommitted(address,bytes32,uint8,bytes32,uint64,uint256,uint56,uint64,uint64)")
TOPIC0 = "0x9276f9114c12d206aa5a394885e5fa07698673115dc9ef1580120e9b8f61105c"
# One CID of each pointer kind and its digest: CIDv1 raw (kind 2), CIDv0
# (kind 1), CIDv1 dag-pb (kind 3).
CID1 = "bafkreif45d2w2awn7ifohja6vwuolygphwsbusn4hpb2st7qxigesxp4oi"
CID2 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID3 = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
DIGEST1 = bytes.fromhex("bce8f56d02cdfa0ae3a41eada8e5e0cf3da41a49bc3bc3a94ff0ba0c495dfc72")
DIGEST2 = bytes.fromhex("9d6c2be50f706953479ab9df2ce3edca90b68053c00b3004b7f0accbe1e8eedf")
DIGEST3 = bytes.fromhex("c3c4733ec8affd06cf9e9ff50ffc6bcd2ec85a6170004bb709669c31de94391a")


@pytest.fixture
def esr(monkeypatch):
    monkeypatch.syspath_prepend(str(SRC))
    for name in ("ecld_state", "esr_local"):
        sys.modules.pop(name, None)
    ecld_state = importlib.import_module("ecld_state")
    esr_local = importlib.import_module("esr_local")
    wired = esr_local.install(ecld_state, caller=CALLER, file_prefix=None)
    # The node's relay: the staged authorizations, applied in staging order.
    staged = []
    ecld_state.set_local_commit_apply(
        lambda enclave, key_hash, cid, expected_version, nonce=0:
            staged.append(key_hash.hex()[:16]))

    def relay():
        swift = wired["swift"]
        while staged:
            key16 = staged.pop(0)
            names = sorted(n for n in swift._store
                           if n.startswith("ecld-local/esr.commit.%s." % key16))
            name = names[0]
            auth = json.loads(swift._store.pop(name))
            wired["registry"].relay(auth)

    def new_task():
        ecld_state.configure(
            identity_priv=b"ecld-local-test-identity-key-0001",
            swift_stream_service=wired["swift"], bucket="ecld-local",
            contract_address="0xLOCAL", web3=wired["web3"], caller=CALLER)
        return ecld_state.StateRegistry()

    return ecld_state, wired, relay, new_task


def increment(state):
    return {**(state or {}), "n": (state or {}).get("n", 0) + 1}


def test_a_landed_commit_is_one_log_at_the_head_block(esr):
    ecld_state, wired, relay, new_task = esr
    registry = new_task()
    registry.commit("counter", increment)
    relay()
    contract = wired["web3"].eth.contract()
    logs = contract.events.StateCommitted.get_logs()
    assert len(logs) == 1
    log = logs[0]
    key = ecld_state._key_hash("counter")
    cid, version, _ = wired["registry"].state(registry.wallet_address, key)
    kind, digest = ecld_state.cid_pointer(cid)
    assert log.args.enclave == registry.wallet_address
    assert log.args.key == key
    assert (log.args.kind, log.args.digest, log.args.version, log.args.sequence, log.args.nonce) == (
        kind, digest, 1, 1, 1)
    assert (log.args.previousKeyBlock, log.args.previousCommitBlock) == (0, 0)
    assert log.blockNumber == wired["web3"].eth.block_number == 1
    assert log.logIndex == 0 and len(log.transactionHash) == 32
    assert contract.functions.commitSeq().call() == 1
    assert contract.functions.lastCommitBlock().call() == 1
    assert contract.functions.getState(registry.wallet_address, key).call() == [kind, digest, 1, 1]
    assert contract.functions.getState(registry.wallet_address, b"\x09" * 32).call() == [0, bytes(32), 0, 0]


def test_keys_of_lists_each_key_once_in_first_commit_order(esr):
    ecld_state, wired, relay, new_task = esr
    registry = new_task()
    registry.commit("a", increment)
    registry.commit("b", increment)
    registry.commit("a", increment)
    relay()
    contract = wired["web3"].eth.contract()
    keys, total = contract.functions.keysOf(registry.wallet_address, 0, 10).call()
    assert total == 2 and contract.functions.keyCount(registry.wallet_address).call() == 2
    assert keys == [ecld_state._key_hash("a"), ecld_state._key_hash("b")]
    assert [contract.functions.getVersion(registry.wallet_address, k).call() for k in keys] == [2, 1]
    assert contract.functions.keysOf(registry.wallet_address, 1, 1).call() == ([keys[1]], 2)
    assert contract.functions.keysOf(registry.wallet_address, 2, 1).call() == ([], 2)
    assert contract.functions.keysOf(registry.wallet_address, 0, 0).call() == ([], 2)
    assert contract.functions.keysOf(CALLER, 0, 10).call() == ([], 0)
    assert contract.functions.keyCount(CALLER).call() == 0
    assert [l.args.sequence for l in contract.events.StateCommitted.get_logs()] == [1, 2, 3]


def test_a_commit_carries_the_blocks_of_the_keys_and_the_registrys_commits_before_it(esr):
    esr_local = sys.modules["esr_local"]
    reg = esr_local.MemRegistry()
    reg.land_at(3)
    reg.apply_commit(ENCLAVE, KEY, CID1, 0)
    reg.land_at(5)
    reg.apply_commit(CALLER, KEY, CID2, 0)
    reg.land_at(8)
    reg.apply_commit(ENCLAVE, KEY, CID3, 1)
    logs = reg.logs(from_block=0)
    assert [(l.blockNumber, l.args.previousKeyBlock, l.args.previousCommitBlock) for l in logs] == [
        (3, 0, 0), (5, 0, 3), (8, 3, 5)]
    assert [(l.args.kind, l.args.digest) for l in logs] == [(2, DIGEST1), (1, DIGEST2), (3, DIGEST3)]
    assert reg.last_commit_block() == 8
    assert reg.pointer_state(ENCLAVE, KEY) == [3, DIGEST3, 2, 8]
    assert reg.state(ENCLAVE, KEY) == (CID3, 2, 8)


def test_a_cid_of_no_pointer_kind_is_refused_and_changes_nothing(esr):
    esr_local = sys.modules["esr_local"]
    reg = esr_local.MemRegistry()
    # Not a CID; a CIDv1 in upper case; a CIDv1 whose last character sets a
    # padding bit; a CIDv1 of codec dag-cbor (0x71); a 46-character Qm text
    # that is no sha2-256 multihash.
    for cid in ("bafy1", "", "0x" + "ab" * 32, CID1.upper(), CID1[:-1] + "j",
                "bafyreigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
                "Qm" + "1" * 44):
        with pytest.raises(RuntimeError, match="UnknownKind"):
            reg.apply_commit(ENCLAVE, KEY, cid, 0)
    assert reg.state(ENCLAVE, KEY) == ("", 0, 0) and reg.logs() == [] and reg.commit_seq() == 0


def test_land_at_places_later_landings_on_later_blocks(esr):
    ecld_state, wired, relay, new_task = esr
    registry = new_task()
    key = ecld_state._key_hash("counter")
    registry.commit("counter", increment)
    wired["registry"].land_at(10)
    relay()
    registry.commit("counter", increment)
    wired["registry"].land_at(20)
    relay()
    registry.commit("other", increment)
    relay()
    contract = wired["web3"].eth.contract()
    event = contract.events.StateCommitted
    bound = event.get_logs(argument_filters={"enclave": registry.wallet_address, "key": key},
                           from_block=0, to_block=15)
    assert [(l.blockNumber, l.args.version) for l in bound] == [(10, 1)]
    at_20 = event.get_logs(argument_filters={"key": key}, fromBlock=11, toBlock=20)
    assert [(l.blockNumber, l.args.version) for l in at_20] == [(20, 2)]
    assert [l.logIndex for l in event.get_logs(from_block=20)] == [0, 1]
    assert wired["web3"].eth.block_number == 20
    with pytest.raises(ValueError):
        wired["registry"].land_at(19)


def test_relay_applies_a_staged_authorization_once(esr):
    ecld_state, wired, relay, new_task = esr
    registry = new_task()
    registry.commit("counter", increment)
    key = ecld_state._key_hash("counter")
    name = next(n for n in wired["swift"]._store if n.startswith("ecld-local/esr.commit."))
    auth = json.loads(wired["swift"]._store[name])
    assert name.endswith(".0.json") and auth["relayNonce"] == 0
    wired["registry"].relay(auth)
    assert wired["registry"].relay_nonce(registry.wallet_address, key) == 1
    assert wired["registry"].state(registry.wallet_address, key)[1] == 1
    with pytest.raises(RuntimeError, match="RelayNonceMismatch"):
        wired["registry"].relay(auth)
    assert wired["registry"].state(registry.wallet_address, key)[1] == 1
    assert len(wired["registry"].logs()) == 1


def test_eth_get_logs_answers_the_web3_filter_with_raw_logs_that_process_log_decodes(esr):
    from web3 import Web3
    ecld_state, wired, relay, new_task = esr
    esr_local = sys.modules["esr_local"]
    address = Web3.to_checksum_address("0x" + "ab" * 20)
    reg = esr_local.MemRegistry(address=address)
    reg.land_at(5)
    reg.apply_commit(ENCLAVE, KEY, CID1, 0)
    reg.land_at(9)
    reg.apply_commit(ENCLAVE, KEY, CID2, 1)
    reg.apply_commit(CALLER, b"\x02" * 32, CID3, 0)
    w3 = esr_local.MemWeb3(reg)
    # The filter contract.events.StateCommitted.get_logs(argument_filters=
    # {"enclave": ENCLAVE, "key": KEY}, to_block=8) sends to eth_getLogs.
    raw = w3.eth.get_logs({
        "topics": [TOPIC0, "0x" + "00" * 12 + ENCLAVE[2:].lower(), "0x" + KEY.hex()],
        "address": [address], "fromBlock": 0, "toBlock": 8})
    assert [(l.blockNumber, l.logIndex) for l in raw] == [(5, 0)]
    log = raw[0]
    assert log.address == address and log.removed is False and log.transactionIndex == 0
    assert [t.hex() for t in log.topics] == [TOPIC0[2:], "00" * 12 + ENCLAVE[2:].lower(), KEY.hex()]
    assert len(log.blockHash) == 32 and len(log.transactionHash) == 32
    abi = [e for e in json.loads((SRC / "esr.abi").read_text()) if e.get("name") == "StateCommitted"]
    real = Web3().eth.contract(address=address, abi=abi).events.StateCommitted()
    decoded = w3.eth.contract().events.StateCommitted().process_log(log)
    assert dict(real.process_log(dict(log))) == {
        **{k: v for k, v in decoded.items() if k != "args"}, "args": dict(decoded.args)}
    assert decoded.args.enclave == ENCLAVE and decoded.args.key == KEY
    assert (decoded.args.kind, decoded.args.digest, decoded.args.version, decoded.args.sequence,
            decoded.args.nonce, decoded.args.previousKeyBlock, decoded.args.previousCommitBlock) == (
        2, DIGEST1, 1, 1, 1, 0, 0)
    # Topic alternatives, an open position, and the address check.
    both = w3.eth.get_logs({"topics": [TOPIC0, None, ["0x" + KEY.hex(), "0x" + "02" * 32]], "fromBlock": 0})
    assert [(l.data[:32], l.data[32:64]) for l in both] == [
        ((2).to_bytes(32, "big"), DIGEST1), ((1).to_bytes(32, "big"), DIGEST2), ((3).to_bytes(32, "big"), DIGEST3)]
    assert [real.process_log(dict(l))["args"]["previousCommitBlock"] for l in both] == [0, 5, 9]
    assert w3.eth.get_logs({"topics": [TOPIC0], "fromBlock": 0, "address": CALLER}) == []
    assert w3.eth.get_logs({"topics": [TOPIC0], "fromBlock": 0, "address": address.lower()}) == both
    assert w3.eth.get_logs({"fromBlock": 0}) == both


def test_a_block_bound_absent_or_latest_is_the_chain_head(esr):
    ecld_state, wired, relay, new_task = esr
    esr_local = sys.modules["esr_local"]
    reg = esr_local.MemRegistry()
    reg.apply_commit(ENCLAVE, KEY, CID1, 0)
    reg.land_at(4)
    reg.apply_commit(ENCLAVE, KEY, CID2, 1)
    w3 = esr_local.MemWeb3(reg)
    event = w3.eth.contract().events.StateCommitted
    assert [event().process_log(l).args.digest for l in w3.eth.get_logs({})] == [DIGEST2]
    assert [l.args.digest for l in event.get_logs()] == [DIGEST2]
    assert [l.args.digest for l in event.get_logs(from_block="latest")] == [DIGEST2]
    assert [l.args.digest for l in event.get_logs(from_block="earliest")] == [DIGEST1, DIGEST2]
    assert [l.args.digest for l in event.get_logs(from_block="earliest", to_block="latest")] == [DIGEST1, DIGEST2]
    assert [l.args.digest for l in event.get_logs(from_block="earliest", to_block="earliest")] == []
    assert [l.args.digest for l in event.get_logs(from_block=1, to_block=3)] == [DIGEST1]
    assert [l.args.digest for l in reg.logs(from_block=2)] == [DIGEST2]


def test_the_registry_file_keeps_the_logs_the_entries_and_the_head(esr, tmp_path):
    ecld_state, wired, relay, new_task = esr
    esr_local = sys.modules["esr_local"]
    path = str(tmp_path / "registry.json")
    persisted = esr_local.MemRegistry(file=path)
    persisted.land_at(7)
    persisted.apply_commit(ENCLAVE, KEY, CID1, 0)
    persisted.apply_commit(ENCLAVE, KEY, CID2, 1)
    reloaded = esr_local.MemRegistry(file=path)
    assert reloaded.block_number == 7 and reloaded.commit_seq() == 2 and reloaded.last_commit_block() == 7
    assert reloaded.keys_of(ENCLAVE, 0, 10) == ([KEY], 1)
    assert reloaded.state(ENCLAVE, KEY) == (CID2, 2, 7)
    assert [(l.args.digest, l.blockNumber) for l in reloaded.logs(key_hash=KEY)] == [(DIGEST1, 7), (DIGEST2, 7)]
    assert reloaded.relay_nonce(ENCLAVE, KEY) == 2


@pytest.mark.parametrize("logs", [
    None,
    [{"enclave": ENCLAVE, "key": KEY.hex(), "cid": "bafy9", "version": 3, "seq": 3, "nonce": 3,
      "blockNumber": 1, "transactionHash": "00" * 32, "logIndex": 0}],
])
def test_a_registry_file_whose_logs_carry_no_pointer_is_not_loaded(esr, tmp_path, logs):
    ecld_state, wired, relay, new_task = esr
    esr_local = sys.modules["esr_local"]
    path = tmp_path / "registry.json"
    key = "%s|%s" % (ENCLAVE.lower(), KEY.hex())
    written = {"entries": {key: {"cid": "bafy9", "version": 3, "updatedAt": 0, "nonce": 3}},
               "nonce": {key: 3}}
    if logs is not None:
        written.update(refs=[[ENCLAVE, KEY.hex()]], logs=logs, seq=3, block=1)
    path.write_text(json.dumps(written))
    reg = esr_local.MemRegistry(file=str(path))
    assert reg.commit_seq() == 0 and reg.last_commit_block() == 0 and reg.block_number == 1
    assert reg.state(ENCLAVE, KEY) == ("", 0, 0)
    assert reg.relay_nonce(ENCLAVE, KEY) == 0 and reg.logs() == []
    assert reg.keys_of(ENCLAVE, 0, 10) == ([], 0)
    reg.apply_commit(ENCLAVE, KEY, CID1, 0)
    assert json.loads(path.read_text())["seq"] == 1
    assert esr_local.MemRegistry(file=str(path)).state(ENCLAVE, KEY) == (CID1, 1, 1)


def test_commit_digest_is_the_registrys_under_its_chain_id_and_address(esr):
    """MemRegistry.commitDigest against spec/session-commits.json at
    SOURCE_COMMIT (skipped where no checkout holds the commit): every
    signed record of the fixture (both steps' and the fence's) recovers to
    the fixture's ESR wallet over the digest of its CID's pointer, under the
    fixture's chain id and registry; another chain id or registry does not."""
    from eth_account import Account
    from eth_account.messages import encode_defunct
    esr_local = sys.modules["esr_local"]
    spec = suite2_spec("session-commits.json")
    records = spec["steps"]["withCommits"]["envelope"]["esr"]["commits"] + [json.loads(spec["fence"]["content"])]
    ecld_state = sys.modules["ecld_state"]

    def signer(reg, r):
        kind, digest = ecld_state.cid_pointer(r["cid"])
        d = reg.commit_digest(r["enclave"], r["keyHash"], kind, digest,
                              r["expectedVersion"], r["relayNonce"], r["nonce"])
        return Account.recover_message(encode_defunct(d), signature=r["signature"]).lower()

    reg = esr_local.MemRegistry(address=spec["registry"], chain_id=spec["chainId"])
    assert [signer(reg, r) for r in records] == [spec["esr"]["wallet"]] * 3
    other_chain = esr_local.MemRegistry(address=spec["registry"], chain_id=spec["chainId"] + 1)
    other_registry = esr_local.MemRegistry(chain_id=spec["chainId"])
    assert spec["esr"]["wallet"] not in [signer(other_chain, r) for r in records]
    assert spec["esr"]["wallet"] not in [signer(other_registry, r) for r in records]
