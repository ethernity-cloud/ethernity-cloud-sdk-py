"""A run's saves in the securelock's state module (ecld_state.py) against
pox-smart-contract-litvm spec/session-commits.json at SOURCE_COMMIT
(tests/litvm_checkout.py; the module skips where neither a local copy nor a
checkout holds the commit): the record (its digests, its form, its signature
over the digest the enclave computes), the state objects' CIDs
(objects.cid), the reads (reads.cases), the idempotency numbers
(idempotency.cases), the declared counts (gas-table.json declared.cases and
faults.declaredCase), the bound (faults.bound, both cases), and the turn of
the saves: two saves of one key from two threads, two in flight, a save asked
inside the mutate of another refused, a closed registry refusing a save that
waits for its turn and signing none whose mutate returns after it, and the
refusals in their order, the 257th save's of a run ending under 38 over
faults.commitLimitText. The store and the registry are esr_local's; the
envelopes are those the run seals (tests/f_session_support.py StateEnv)."""
import base64
import hashlib
import json
import re
import threading

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import keccak

from tests.f_session_support import CHAIN_ID, ORDER_ID, REGISTRY, StateEnv
from tests.litvm_checkout import not_held, spec_json

FIXTURE = spec_json("session-commits.json")
GAS = spec_json("gas-table.json")
HANDOVER = spec_json("handover.json")
if FIXTURE is None or GAS is None or HANDOVER is None:
    pytest.skip(not_held(), allow_module_level=True)
WALLET = Account.from_key(FIXTURE["esr"]["enclaveWalletPrivateKey"])
HALF_ORDER = int("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0", 16)
RECORD_FORM = {
    "enclave": re.compile(r"0x[0-9a-f]{40}"),
    "keyHash": re.compile(r"0x[0-9a-f]{64}"),
    "signature": re.compile(r"0x[0-9a-f]{128}(1b|1c)"),
    "callerUsed": re.compile(r"(|0x[0-9a-f]{40})"),
}


def increment(state):
    return {"n": (state or {}).get("n", 0) + 1}


@pytest.fixture
def env(monkeypatch):
    return StateEnv(monkeypatch)


def assert_record(ecld_state, record, wallet):
    """`record` holds to record.form and its signature recovers `wallet` over
    the digest of the run's chain, registry and order."""
    assert list(record) == FIXTURE["record"]["fields"]
    for member, form in RECORD_FORM.items():
        assert form.fullmatch(record[member]), member
    assert type(record["expectedVersion"]) is int and record["expectedVersion"] >= 0
    assert (record["previous"] == "") == (record["expectedVersion"] == 0)
    assert type(record["owned"]) is bool
    assert int(record["signature"][66:130], 16) <= HALF_ORDER
    digest = ecld_state.commit_digest(CHAIN_ID, REGISTRY, ORDER_ID, record["enclave"],
                                      bytes.fromhex(record["keyHash"][2:]), record["cid"], record["expectedVersion"],
                                      record["previous"])
    assert Account.recover_message(encode_defunct(digest), signature=record["signature"]).lower() == wallet


def test_record_the_digests_of_record_digests_and_the_signatures_of_steps_with_commits(env, monkeypatch):
    ecld_state = env.ecld_state
    records = FIXTURE["steps"]["withCommits"]["envelope"]["esr"]["commits"]
    for i, record in enumerate(records):
        digest = ecld_state.commit_digest(FIXTURE["chainId"], FIXTURE["registry"], FIXTURE["orderId"],
                                          record["enclave"], bytes.fromhex(record["keyHash"][2:]), record["cid"],
                                          record["expectedVersion"], record["previous"])
        assert "0x" + digest.hex() == FIXTURE["record"]["digests"][i]["commitDigest"]
        assert "0x" + ecld_state.previous_digest(record["previous"]).hex() == \
            FIXTURE["record"]["digests"][i]["previousDigest"]
        assert list(record) == FIXTURE["record"]["fields"]
    # The module signs each digest as the vector's wallet signed it.
    monkeypatch.setattr(env.m["esr_wallet"], "_derive_wallet_private_key", lambda identity: WALLET.key)
    env.run()
    for i, record in enumerate(records):
        digest = bytes.fromhex(FIXTURE["record"]["digests"][i]["commitDigest"][2:])
        assert ecld_state._sign(ecld_state._run, digest) == record["signature"]


def test_a_saved_record_holds_to_record_form_and_recovers_the_esr_wallet(env):
    registry = env.run()
    registry.commit("counter", increment)
    registry.commit("counter", increment)
    wallet = registry.wallet_address.lower()
    first, second = env.records()
    for record in (first, second):
        assert_record(env.ecld_state, record, wallet)
    assert (first["expectedVersion"], first["previous"]) == (0, "")
    assert (second["expectedVersion"], second["previous"]) == (1, first["cid"])
    assert first["keyHash"] == "0x" + keccak(text="counter").hex()


def test_objects_cid_the_pointer_each_case_s_bytes_give(env):
    ecld_state = env.ecld_state
    for case in FIXTURE["objects"]["cid"]["cases"]:
        named = re.search(r'the bytes "([^"]*)"', case["rule"])
        data = named.group(1).encode("utf-8") if named else b"a" * case["bytes"]
        assert len(data) == case["bytes"], case["name"]
        assert ecld_state.unixfs_cid(data) == case["pointer"], case["name"]
        assert ecld_state.cid_pointer(case["pointer"])[0] == case["pointerKind"], case["name"]
        assert (case["record"]["cid"] == case["pointer"]) == case["taken"], case["name"]


# The pointers of the reads' cases: X the answer the run has seen at version
# 4, B1 and B2 its own saves at 5 and 6, A1 and A3 other orders' saves.
READ_POINTERS = {
    "the-answer-seen": "X",
    "its-first-save-landed": "B1",
    "its-second-save-landed": "B2",
    "another-order-at-its-version": "A1",
    "above-its-saves": "A3",
    "a-replica-behind": "X",
}


def test_reads_cases_what_the_program_gets_for_each_answer_of_get_state(env, monkeypatch):
    assert sorted(c["name"] for c in FIXTURE["reads"]["cases"]) == sorted(READ_POINTERS)
    for case in FIXTURE["reads"]["cases"]:
        env = StateEnv(monkeypatch)
        registry = env.run()
        for _ in range(4):
            registry.commit("read", increment)
        registry.commit("other", lambda s: {"from": "A1"})
        registry.commit("other", lambda s: {"from": "A3"})
        saved = [r["cid"] for r in env.records()]
        cids = {"X": saved[3], "A1": saved[4], "A3": saved[5]}
        registry = env.run(land=False)
        assert registry.get("read") == {"n": 4}
        registry.commit("read", increment)
        registry.commit("read", increment)
        cids["B1"], cids["B2"] = [r["cid"] for r in env.records(6)]

        def answer(version, label):
            kind, digest = env.ecld_state.cid_pointer(cids[label])
            return [kind, digest, version, 1]
        answers = ([answer(case["answer"]["version"], "X"), answer(4, "X")] if case["reading"] == "asked again"
                   else [answer(case["answer"]["version"], READ_POINTERS[case["name"]])])
        asked = []
        monkeypatch.setattr(env.reg, "pointer_state",
                            lambda enclave, kh: asked.append(kh) or answers[min(len(asked), len(answers)) - 1])
        got = registry.get("read")
        if case["reading"] == "the registry's state":
            assert got == {"from": READ_POINTERS[case["name"]]}, case["name"]
            before = len(env.outputs)
            registry.commit("read", lambda s: {**s, "again": True})
            record = env.records(before)[0]
            assert (record["expectedVersion"], record["previous"]) == (
                case["answer"]["version"], cids[READ_POINTERS[case["name"]]]), case["name"]
        else:
            assert got == {"n": 6}, case["name"]
            assert len(asked) == (2 if case["reading"] == "asked again" else 1), case["name"]


def test_idempotency_cases_the_save_signed_for_the_next_number_alone_36_over_the_text_for_every_other(
        env, monkeypatch):
    version = FIXTURE["idempotency"]["version"]
    for case in FIXTURE["idempotency"]["cases"]:
        env = StateEnv(monkeypatch)
        registry = env.run()
        for _ in range(version):
            registry.commit("idem", increment)
        registry = env.run(land=False)
        assert registry.get_nonce("idem") == version and env.ecld_state.esr_nonce("idem") == version
        before = len(env.outputs)
        if case["answer"] == "signed":
            registry.commit("idem", increment, nonce=case["number"])
            assert env.records(before)[0]["expectedVersion"] == case["expectedVersion"]
            continue
        with pytest.raises(env.ecld_state.StateNonceError) as refused:
            registry.commit("idem", increment, nonce=case["number"])
        text = str(refused.value)
        assert text == case["text"]
        assert hashlib.sha256(text.encode("utf-8")).hexdigest() == case["textSha256"]
        assert FIXTURE["idempotency"]["text"].replace("<n>", str(case["number"])).replace(
            "<next>", str(version + 1)) == case["text"]
        assert len(env.outputs) == before, "nothing signed"

        def refusal(error=refused.value):
            raise error
        assert env.etny_exec.program_end(refusal) == (case["answer"], case["text"])


def test_faults_declared_through_gas_table_declared_cases_the_save_past_the_declared_counts_refused_34(
        env, monkeypatch):
    assert FIXTURE["faults"]["declaredCase"]["answer"] == 34
    for case in GAS["declared"]["cases"]:
        env = StateEnv(monkeypatch)
        ecld_state = env.ecld_state
        names = {}
        for record in [r for step in case["steps"] for r in step]:
            names.setdefault(record["keyHash"], (f"gas {len(names)}", record["expectedVersion"]))
        registry = env.run()
        for name, version in names.values():
            for _ in range(version):
                registry.commit(name, increment)
        declared = (case["declared"]["commits"], case["declared"]["newKeys"])
        registry = env.run(session=case["session"], land=False, declared=declared)
        before = len(env.outputs)
        refused = None
        for s, step in enumerate(case["steps"]):
            if case["session"]:
                ecld_state.begin_step(s)
            for record in step:
                if refused is not None:
                    break
                try:
                    registry.commit(names[record["keyHash"]][0], increment)
                except ecld_state.StateDeclaredError as error:
                    refused = error
            if case["session"]:
                ecld_state.step_output(s, 34 if refused else 0, str(refused) if refused else "saved",
                                       lambda text: env.outputs.append(text))
        if not case["endsUnder34"]:
            assert refused is None, case["name"]
            continue
        assert isinstance(refused, ecld_state.StateDeclaredError), case["name"]
        assert str(refused) == case["text"], case["name"]
        assert "0x" + hashlib.sha256(str(refused).encode("utf-8")).hexdigest() == case["textSha256"], case["name"]

        def refusal(error=refused):
            raise error
        assert env.etny_exec.program_end(refusal) == (34, case["text"])
        if case["session"]:
            steps = [json.loads(text) for text in env.outputs[before:]]
            assert [(e["code"], len(e["esr"]["commits"])) for e in steps] == \
                [(0, 1)] * (len(case["steps"]) - 1) + [(34, 0)], case["name"]

    def fill(n, m, c, k):
        return GAS["declared"]["text"].replace("<n>", str(n)).replace("<m>", str(m)).replace(
            "<c>", str(c)).replace("<k>", str(k))
    listed = FIXTURE["faults"]["declaredCase"]["text"]
    assert env.ecld_state.DECLARED_TEXT.format(n=4, m=1, c=3, k=1) == fill(4, 1, 3, 1)
    assert env.ecld_state.DECLARED_TEXT.format(n=listed["n"], m=listed["m"], c=listed["c"], k=listed["k"]) == \
        fill(listed["n"], listed["m"], listed["c"], listed["k"])


def test_faults_bound_an_envelope_of_8388607_bytes_signed_one_of_8388611_refused_61(env, monkeypatch):
    probe = StateEnv(monkeypatch)
    probe.run(land=False).commit("bound", lambda s: "")
    overhead = len(base64.b64decode(next(iter(json.loads(probe.outputs[0])["esr"]["objects"].values()))))
    tested = []
    for case in FIXTURE["faults"]["bound"]["cases"]:
        env = StateEnv(monkeypatch)
        registry = env.run(land=False)
        data = "a" * (case["stateBytes"] - overhead)
        if case["answer"] == "signed":
            registry.commit("bound", lambda s: data)
            text = env.outputs[0]
            assert len(text.encode("utf-8")) == case["envelopeBytes"]
            envelope = json.loads(text)
            assert (envelope["ack"], envelope["code"], envelope["data"]) == (0, 0, "")
            assert len(base64.b64decode(next(iter(envelope["esr"]["objects"].values())))) == case["stateBytes"]
            assert envelope["esr"]["commits"][0]["cid"].startswith("bafybei")
            tested.append("signed")
            continue
        with pytest.raises(env.ecld_state.StateBoundError) as refused:
            registry.commit("bound", lambda s: data)
        assert str(refused.value) == HANDOVER["texts"]["tooLarge"]["text"]
        assert env.outputs == [], "nothing signed"
        assert case["answer"] == 61

        def refusal(error=refused.value):
            raise error
        assert env.etny_exec.program_end(refusal) == (61, HANDOVER["texts"]["tooLarge"]["text"])
        tested.append(61)
    assert tested == ["signed", 61]


def test_two_threads_on_one_key_the_second_save_made_on_the_first_its_mutate_called_again(env):
    registry = env.run()
    calls = []
    barrier = threading.Barrier(2)

    def counted(state):
        calls.append((state or {}).get("n", 0))
        if len(calls) <= 2:
            barrier.wait(5)
        return increment(state)
    results = []
    threads = [threading.Thread(target=lambda: results.append(registry.commit("lock", counted))) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert sorted(r["n"] for r in results) == [1, 2]
    assert sorted(calls) == [0, 0, 1], "each mutate on the state read at its call, the second again on the first's"
    records = env.records()
    assert [(r["expectedVersion"], r["previous"]) for r in records] == [(0, ""), (1, records[0]["cid"])]
    assert env.reg.state(registry.wallet_address, keccak(text="lock"))[1] == 2
    assert registry.get_nonce("lock") == 2 and env.ecld_state.esr_nonce("lock") == 2


def test_a_save_made_while_no_step_is_in_hand_leaves_at_once_ack_0_on_a_plain_task_and_minus_1_on_a_session(
        env, monkeypatch):
    for session, ack in ((False, 0), (True, -1)):
        env = StateEnv(monkeypatch)
        registry = env.run(session=session, land=False)
        registry.commit("counter", increment)
        assert len(env.outputs) == 1
        registry.commit("counter", increment)
        envelopes = [json.loads(text) for text in env.outputs]
        assert [(e["ack"], e["code"], e["data"], len(e["esr"]["commits"])) for e in envelopes] == [(ack, 0, "", 1)] * 2
        assert [e["esr"]["commits"][0]["expectedVersion"] for e in envelopes] == [0, 1]
        assert envelopes[1]["esr"]["commits"][0]["previous"] == envelopes[0]["esr"]["commits"][0]["cid"]


def test_a_save_asked_inside_a_mutate_of_the_same_key_or_another_at_its_first_call_and_its_second_is_refused(
        env, monkeypatch):
    for inner in ("lock", "other"):
        env = StateEnv(monkeypatch)
        ecld_state = env.ecld_state
        registry = env.run(land=False)

        def nested_first(state):
            registry.commit(inner, increment)
            return increment(state)
        with pytest.raises(ecld_state.StateNestedError) as refused:
            registry.commit("lock", nested_first)
        assert str(refused.value) == ecld_state.NESTED_TEXT
        assert env.outputs == [], f"{inner}: nothing signed"
        # At its second call, in its save's turn after a save of the key from
        # another thread.
        calls = []
        first_called = threading.Event()
        first_may_go = threading.Event()

        def first(state):
            first_called.set()
            first_may_go.wait(5)
            return increment(state)

        def second(state):
            calls.append(1)
            if len(calls) == 2:
                registry.commit(inner, increment)
            return increment(state)
        outcome = {}

        def run_first():
            outcome["first"] = registry.commit("lock", first)
        thread = threading.Thread(target=run_first)
        thread.start()
        assert first_called.wait(5)
        # The first save stands at its turn, its mutate not returned: the
        # second reads and mutates at its call, then waits for its turn.
        second_done = {}

        def run_second():
            try:
                second_done["value"] = registry.commit("lock", second)
            except Exception as error:
                second_done["error"] = error
        other = threading.Thread(target=run_second)
        other.start()
        while not calls:
            other.join(0.01)
        first_may_go.set()
        thread.join(5)
        other.join(5)
        assert outcome["first"] == {"n": 1}
        assert isinstance(second_done.get("error"), ecld_state.StateNestedError), inner
        assert len(calls) == 2
        assert len(env.outputs) == 1, f"{inner}: the save beside it alone signed"
        assert registry.get_nonce("lock") == 1


def test_a_mutate_that_catches_the_refusal_of_a_save_asked_inside_it_the_save_is_made_with_what_it_gives(env):
    ecld_state = env.ecld_state
    registry = env.run(land=False)
    caught = []

    def catching(state):
        try:
            registry.commit("lock", increment)
        except ecld_state.StateNestedError as error:
            caught.append(error)
        return {"n": 7}
    assert registry.commit("lock", catching) == {"n": 7}
    assert len(caught) == 1 and len(env.outputs) == 1
    record = env.records()[0]
    assert (record["keyHash"], record["expectedVersion"]) == ("0x" + keccak(text="lock").hex(), 0)
    # A save asked once the mutate returned is made.
    assert registry.commit("lock", increment) == {"n": 8}


def test_a_closed_registry_refuses_the_save_waiting_for_its_turn_signs_none_whose_mutate_returns_after_it_and_finish_waits_for_the_puts_alone(  # noqa: E501
        env):
    ecld_state = env.ecld_state
    registry = env.run(session=True, land=False)
    registry.commit("before", increment)
    sealed = env.ecld_state._run.seal_output
    released = threading.Event()
    putting = threading.Event()

    def held_put(text):
        put = sealed(text)

        def later():
            putting.set()
            released.wait(5)
            put()
        return later
    env.ecld_state._run.seal_output = held_put
    outcomes = {}

    def save(name, key, mutate):
        def run():
            try:
                outcomes[name] = registry.commit(key, mutate)
            except Exception as error:
                outcomes[name] = error
        thread = threading.Thread(target=run)
        thread.start()
        return thread
    leaving = save("leaving", "leaving", increment)
    assert putting.wait(5), "a save envelope on its way to the store"
    stuck_entered = threading.Event()
    stuck_may_return = threading.Event()

    def stuck_mutate(state):
        stuck_entered.set()
        stuck_may_return.wait(10)
        return increment(state)
    stuck = save("stuck", "stuck", stuck_mutate)
    assert stuck_entered.wait(5)
    queued = save("queued", "queued", increment)
    while ecld_state._run.tickets < 4:
        queued.join(0.01)
    ecld_state.close_commits()
    queued.join(5)
    assert isinstance(outcomes["queued"], ecld_state.StatePermissionError)
    assert str(outcomes["queued"]) == ecld_state.CLOSED_TEXT
    finished = {}
    finishing = threading.Thread(target=lambda: finished.setdefault("tampered", ecld_state.finish()))
    finishing.start()
    finishing.join(0.2)
    assert finishing.is_alive(), "finish waits for the put in flight"
    released.set()
    finishing.join(5)
    assert finished == {"tampered": False}
    leaving.join(5)
    stuck_may_return.set()
    stuck.join(5)
    assert isinstance(outcomes["stuck"], ecld_state.StatePermissionError), "refused once its mutate returned"
    assert [r["keyHash"] for r in env.records()] == ["0x" + keccak(text=k).hex() for k in ("before", "leaving")]


def test_before_a_result_the_saves_in_their_turn_end_every_save_envelope_is_taken_and_the_module_closes(env):
    ecld_state = env.ecld_state
    registry = env.run(land=False)
    pending = threading.Thread(target=lambda: registry.commit("k", increment))
    pending.start()
    while ecld_state._run.tickets < 1:
        pending.join(0.01)
    assert ecld_state.finish() is False
    pending.join(5)
    assert len(env.outputs) == 1, "the save in its turn left before finish answered"
    with pytest.raises(ecld_state.StatePermissionError):
        registry.commit("k", increment)


def test_the_refusals_in_their_order_the_closed_module_the_number_the_257th_save_the_declared_counts_the_bound(
        env):
    ecld_state = env.ecld_state
    registry = env.run(land=False)
    for i in range(ecld_state.MAX_COMMITS_PER_TASK):
        registry.commit(f"many {i % 2}", increment)
    # The number before the 257th save.
    with pytest.raises(ecld_state.StateNonceError):
        registry.commit("many 0", increment, nonce=1)
    # The 257th save before the declared counts.
    with pytest.raises(ecld_state.StateLimitError) as refused:
        registry.commit("many 0", increment)

    def refusal():
        raise refused.value
    assert env.etny_exec.program_end(refusal) == (38, FIXTURE["faults"]["commitLimitText"])
    # The declared counts before the bound.
    registry = env.run(land=False, declared=(0, 0))
    with pytest.raises(ecld_state.StateDeclaredError):
        registry.commit("k", lambda s: "x" * ecld_state.BACK_MAX_BYTES)
    # The closed module before every other.
    ecld_state.close_commits()
    with pytest.raises(ecld_state.StatePermissionError) as closed:
        registry.commit("k", increment, nonce=9)
    assert str(closed.value) == ecld_state.CLOSED_TEXT


def test_a_permission_refusal_and_a_nested_save_end_under_4_as_every_other_error(env):
    ecld_state = env.ecld_state
    for error in (ecld_state.StatePermissionError(ecld_state.CLOSED_TEXT), ecld_state.StateNestedError(
            ecld_state.NESTED_TEXT)):
        def refusal(error=error):
            raise error
        code, text = env.etny_exec.program_end(refusal)
        assert code == 4 and text.startswith(f"BASE_EXCEPTION: {type(error).__name__}(")


def test_a_registry_address_that_is_not_0x_and_40_hex_digits_is_refused(env):
    for address in ("0xLOCAL", "", "0x" + "ab" * 19, "ab" * 21, "0x" + "zz" * 20):
        with pytest.raises(ValueError, match="0x and 40 hex digits"):
            env.run(contract_address=address)
    env.run(contract_address="0x" + "AB" * 20)
    assert env.ecld_state._run.address == "0x" + "ab" * 20


def test_a_pointer_of_no_cid_kind_raises_outside_the_calls_made_again(env, monkeypatch):
    registry = env.run()
    asked = []
    monkeypatch.setattr(env.reg, "pointer_state", lambda enclave, kh: asked.append(1) or [9, b"\x01" * 32, 1, 1])
    with pytest.raises(RuntimeError, match="holds a pointer of no CID kind"):
        registry.get("broken")
    assert asked == [1]


def _state_reads(env, monkeypatch):
    """The names of the state objects the run asks the store for, in turn."""
    reads = []
    get = env.swift.get_file_content_bytes

    def counted(bucket, name):
        if name.startswith("state.") and name.endswith(".enc"):
            reads.append(name)
        return get(bucket, name)
    monkeypatch.setattr(env.swift, "get_file_content_bytes", counted)
    return reads


def test_a_key_saved_three_times_holds_one_state(env):
    registry = env.run()
    for _ in range(3):
        registry.commit("thrice", increment)
    run, kh = env.ecld_state._run, env.ecld_state._key_hash("thrice")
    assert list(run.objects) == [kh] and run.objects[kh][0] == run.keys[kh].own.cid
    assert run.objects[kh][1][1] == {"n": 3} and run.keys[kh].own.version == 3


def test_a_key_read_at_every_step_of_a_long_session_holds_one_state(env, monkeypatch):
    registry = env.run(land=False)
    for _ in range(12):
        registry.commit("read", increment)
    saves = list(env.unlanded)
    env.unlanded.clear()
    registry = env.run(session=True)
    reads = _state_reads(env, monkeypatch)
    kh = env.ecld_state._key_hash("read")
    for n, text in enumerate(saves, start=1):
        env.land(text)
        env.ecld_state.begin_step(n)
        assert registry.get("read") == {"n": n}
        env.ecld_state.step_output(n, 0, "", lambda text: (lambda: None))()
        assert list(env.ecld_state._run.objects) == [kh], n
    assert len(reads) == 12


def test_a_commit_of_a_key_the_run_read_or_did_not_asks_the_store_for_its_state_object_once(env, monkeypatch):
    registry = env.run()
    registry.commit("asked", increment)
    registry = env.run()
    reads = _state_reads(env, monkeypatch)
    assert registry.get("asked") == {"n": 1} and len(reads) == 1
    registry.commit("asked", increment)
    assert len(reads) == 1, "a commit of a key the run read asks the store nothing"
    registry = env.run()
    reads.clear()
    registry.commit("asked", increment)
    assert len(reads) == 1, "a commit of a key the run did not read asks the store once"


@pytest.mark.parametrize("give", [
    lambda n: ((n,), {}), lambda n: ((), {"nonce": n})], ids=["the third argument", "nonce="])
def test_the_idempotency_number_is_an_int_given_as_the_third_argument_or_by_name_every_other_value_36(env, give):
    registry = env.run()
    registry.commit("idem", increment)
    args, kwargs = give(2)
    registry.commit("idem", increment, *args, **kwargs)
    assert registry.get_nonce("idem") == 2
    before = len(env.outputs)
    for number in ("3", True, [3], 3.0, b"3"):
        args, kwargs = give(number)
        with pytest.raises(env.ecld_state.StateNonceError):
            registry.commit("idem", increment, *args, **kwargs)
        assert len(env.outputs) == before, number
    args, kwargs = give(3)
    registry.commit("idem", increment, *args, **kwargs)
    assert registry.get_nonce("idem") == 3
    args, kwargs = give(True)
    with pytest.raises(env.ecld_state.StateNonceError):
        registry.commit("fresh", increment, *args, **kwargs)
    assert registry.get_nonce("fresh") == 0, "True is no int though the next number is 1"
