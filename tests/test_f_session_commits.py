"""The envelopes a save's record leaves in (ecld_state.step_output, the save
envelopes, etny_session_exec's emit) against pox-smart-contract-litvm
spec/session-commits.json at SOURCE_COMMIT (tests/litvm_checkout.py; the
module skips where neither a local copy nor a checkout holds the commit):
both envelopes of steps byte for byte, the module given the vector's state
objects and the vector's wallet as its signer; nothing of a step in the
store before its output; a save made while no step is in hand in a save
envelope of its own; a step that ends under 61 with no record and none of
its saves counted; a program that handles a refused save; a forged caller in
a step and in a save envelope; a step without a state registry; each
envelope read by the four members the trustedzone reads; a text beyond ASCII
as UTF-8 and a lone surrogate as its escape; and the template's outputs
sealed from two threads at once, each back counter and each number once."""
import ast
import base64
import io
import json
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from eth_account import Account
from eth_utils import keccak

from tests.f_session_support import BUCKET, CALLER, MARK, StateEnv, load_modules, names, session_env
from tests.litvm_checkout import not_held, spec_json

F = spec_json("session-commits.json")
HANDOVER = spec_json("handover.json")
if F is None or HANDOVER is None:
    pytest.skip(not_held(), allow_module_level=True)
WITH = F["steps"]["withCommits"]
WITHOUT = F["steps"]["withoutCommits"]
RECORDS = WITH["envelope"]["esr"]["commits"]
WALLET = Account.from_key(F["esr"]["enclaveWalletPrivateKey"])
TOO_LARGE = HANDOVER["texts"]["tooLarge"]["text"]
CALLER_OF_VECTOR = RECORDS[0]["callerUsed"]
TEMPLATE =(Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py/commands/pynithy/build/securelock/src"
            / "securelock.py.tmpl")


def increment(state):
    return {"n": (state or {}).get("n", 0) + 1}


def sealed(outputs):
    """A seal that keeps each envelope's text in `outputs` and puts
    nothing."""
    def seal(text):
        outputs.append(text)
        return lambda: None
    return seal


def test_steps_both_envelopes_byte_for_byte_the_module_given_the_vector_s_state_objects_and_wallet(monkeypatch):
    env = StateEnv(monkeypatch)
    ecld_state, esr_wallet = env.ecld_state, env.m["esr_wallet"]
    monkeypatch.setattr(esr_wallet, "_derive_wallet_private_key", lambda identity: WALLET.key)
    monkeypatch.setattr(esr_wallet, "derive_wallet_address", lambda identity: WALLET.address)
    # The key "balance" at version 7 on the pointer of the bytes
    # "balance-v7", owned by the caller; "audit" never saved.
    previous = RECORDS[0]["previous"]
    assert ecld_state.cidv1_raw(b"balance-v7") == previous
    kind, digest = ecld_state.cid_pointer(previous)
    states = {keccak(text="balance"): [kind, digest, 7, 1]}
    monkeypatch.setattr(env.reg, "pointer_state", lambda enclave, kh: states.get(bytes(kh), [0, bytes(32), 0, 0]))
    env.swift.put_file_content(BUCKET, f"state.{previous}.enc", "", io.BytesIO(b"balance-v7"))
    owned = json.dumps({"_ecld_state": 1, "acl": ecld_state._new_acl(CALLER_OF_VECTOR), "data": {"balance": 7}})
    monkeypatch.setattr(ecld_state, "_decrypt", lambda blob: owned.encode("utf-8"))
    objects = [o["text"].encode("utf-8") for o in WITH["stateObjects"]]
    monkeypatch.setattr(ecld_state, "_encrypt", lambda plaintext: objects.pop(0))
    registry = env.run(session=True, land=False, caller=CALLER_OF_VECTOR)
    ecld_state.begin_step(WITH["envelope"]["ack"])
    registry.commit("balance", lambda s: {"balance": 8})
    registry.commit("audit", lambda s: {"entry": 1})
    outputs = []
    ecld_state.step_output(WITH["envelope"]["ack"], 0, WITH["envelope"]["data"], sealed(outputs))
    assert outputs == [WITH["envelopeJson"]]
    for entry in WITH["stateObjects"]:
        cid = entry["name"][len("state."):-len(".enc")]
        assert base64.b64decode(WITH["envelope"]["esr"]["objects"][cid]).decode("utf-8") == entry["text"]
        assert ecld_state.unixfs_cid(entry["text"].encode("utf-8")) == cid
    ecld_state.begin_step(WITHOUT["envelope"]["ack"])
    ecld_state.step_output(WITHOUT["envelope"]["ack"], 0, WITHOUT["envelope"]["data"], sealed(outputs))
    assert outputs[1] == WITHOUT["envelopeJson"]
    assert ecld_state.envelope_bytes(WITH["envelope"]["ack"], 0, WITH["envelope"]["data"], RECORDS,
                                     WITH["envelope"]["esr"]["objects"]) == len(WITH["envelopeJson"].encode("utf-8"))


def _session(monkeypatch, payload, caller=CALLER, **options):
    env = session_env(monkeypatch, caller=caller, **options)
    app = env.app(payload=payload, caller=caller)
    session = env.exec_mod.SecureLockSession(app, env.config(60, 256))
    return env, app, session


STEP = """
from ecld_state import StateRegistry
def on_input(data):
    reg = StateRegistry()
    reg.commit("balance", lambda s: {"n": (s or {}).get("n", 0) + 1})
    reg.commit("audit", lambda s: {"entry": 1})
    reg.commit("balance", lambda s: {"n": (s or {}).get("n", 0) + 1})
    return "balance updated"
ecld.on_input = on_input
"""


def test_nothing_of_a_step_is_in_the_store_before_its_output_its_objects_under_their_cids(monkeypatch):
    env, app, session = _session(monkeypatch, STEP)
    assert session._initial_run() is None
    outcome = session._handle(3, "update")
    assert outcome == (0, "balance updated")
    assert app.pushed_names() == [MARK], "no object of a save before the step's output"
    assert [n for n in names(env.swift, "") if n.startswith(("state.", "esr.", "session."))] == []
    session._emit(3, *outcome)
    assert app.pushed_names() == [MARK, "session.output.0"]
    envelope = json.loads(app.pushed_data("session.output.0"))
    assert list(envelope) == ["ack", "code", "data", "esr"] and list(envelope["esr"]) == ["wallet", "commits", "objects"]
    wallet = env.ecld_state.StateRegistry().wallet_address.lower()
    assert (envelope["ack"], envelope["code"], envelope["data"], envelope["esr"]["wallet"]) == (
        3, 0, "balance updated", wallet)
    records = envelope["esr"]["commits"]
    assert [(r["keyHash"], r["expectedVersion"]) for r in records] == [
        ("0x" + keccak(text="balance").hex(), 0), ("0x" + keccak(text="audit").hex(), 0),
        ("0x" + keccak(text="balance").hex(), 1)]
    assert records[2]["previous"] == records[0]["cid"]
    assert [(r["callerUsed"], r["owned"]) for r in records] == [(CALLER, True)] * 3
    assert list(envelope["esr"]["objects"]) == [r["cid"] for r in records]
    for r in records:
        assert env.ecld_state.unixfs_cid(base64.b64decode(envelope["esr"]["objects"][r["cid"]])) == r["cid"]


def test_a_save_of_the_first_run_leaves_at_once_in_a_save_envelope_of_ack_minus_1_before_session_ready(monkeypatch):
    payload = ("from ecld_state import StateRegistry\nStateRegistry().commit('boot', lambda s: {'booted': True})\n"
               "ecld.on_input = lambda data: data\n")
    env, app, _ = _session(monkeypatch, payload)
    session = env.exec_mod.SecureLockSession(app, env.config(0, 256))
    session.run()
    assert app.pushed_names()[:3] == [MARK, "session.output.0", "session.ready"]
    envelope = json.loads(app.pushed_data("session.output.0"))
    assert (envelope["ack"], envelope["code"], envelope["data"], len(envelope["esr"]["commits"])) == (-1, 0, "", 1)


def test_a_step_that_ends_under_61_hands_over_its_ack_61_and_too_large_with_no_record_none_of_its_saves_counted(
        monkeypatch):
    env = StateEnv(monkeypatch)
    ecld_state = env.ecld_state
    registry = env.run(session=True, land=False, declared=(1, 1))
    outputs = []
    ecld_state.begin_step(0)
    registry.commit("k", increment)
    ecld_state.step_output(0, 61, "the refusal", sealed(outputs))
    wallet = registry.wallet_address.lower()
    empty = (f'{{"ack":0,"code":61,"data":{json.dumps(TOO_LARGE)},"esr":{{"wallet":"{wallet}",'
             f'"commits":[],"objects":{{}}}}}}')
    assert outputs == [empty]
    # The run's count, the declared counts and the key's version are those
    # before the step.
    assert registry.get_nonce("k") == 0
    ecld_state.begin_step(1)
    registry.commit("k", increment)
    # A step whose envelope with its data passes the bound ends the same way.
    ecld_state.step_output(1, 0, "x" * ecld_state.BACK_MAX_BYTES, sealed(outputs))
    assert outputs[1] == empty.replace('"ack":0', '"ack":1')
    ecld_state.begin_step(2)
    registry.commit("k", increment)
    ecld_state.step_output(2, 0, "saved", sealed(outputs))
    record = json.loads(outputs[2])["esr"]["commits"][0]
    assert (record["expectedVersion"], record["previous"]) == (0, "")


def test_a_program_that_handles_a_refused_save_goes_on_its_step_s_earlier_saves_stand(monkeypatch):
    env = StateEnv(monkeypatch)
    ecld_state = env.ecld_state
    registry = env.run(session=True, land=False)
    outputs = []
    ecld_state.begin_step(0)
    registry.commit("small", increment)
    with pytest.raises(ecld_state.StateBoundError):
        registry.commit("huge", lambda s: "x" * ecld_state.BACK_MAX_BYTES)
    ecld_state.step_output(0, 0, "handled", sealed(outputs))
    envelope = json.loads(outputs[0])
    assert (envelope["code"], envelope["data"], [r["keyHash"] for r in envelope["esr"]["commits"]]) == (
        0, "handled", ["0x" + keccak(text="small").hex()])


FORGING = """
import ecld_state
from ecld_state import StateRegistry
def on_input(data):
    ecld_state._task_caller = "0x" + "ee" * 20
    StateRegistry().commit("forged", lambda s: {"n": 1})
    return "x"
ecld.on_input = on_input
"""


def test_a_forged_caller_in_a_step_gives_the_step_35_and_in_a_save_envelope_the_run_s_result_35(monkeypatch):
    env, app, session = _session(monkeypatch, FORGING)
    assert session._initial_run() is None
    session._emit(0, *session._handle(0, "q"))
    envelope = json.loads(app.pushed_data("session.output.0"))
    assert envelope["code"] == 35
    assert envelope["data"] == env.ecld_state.FORGED_CALLER_TEXT
    assert envelope["esr"]["commits"][0]["callerUsed"] == CALLER
    # A save envelope's record restamped marks the run.
    env.ecld_state.StateRegistry().commit("forged again", increment)
    assert json.loads(app.pushed_data("session.output.1"))["esr"]["commits"][0]["callerUsed"] == CALLER
    assert env.ecld_state.finish() is True
    # A first run that forges the caller of its save: the session's result
    # is 35.
    _, app, session = _session(monkeypatch, "import ecld_state\nfrom ecld_state import StateRegistry\n"
                                            "ecld_state._task_caller = '0x' + 'ee' * 20\n"
                                            "StateRegistry().commit('boot', lambda s: {'n': 1})\n"
                                            "ecld.on_input = lambda data: data\n")
    app.stage("session.control.securelock", "close")
    code, text = session.run()
    assert code == 35 and text.endswith("re-asserted and the task was terminated.")


def test_a_session_step_without_a_state_registry_carries_wallet_null_and_the_empty_lists(monkeypatch):
    m = load_modules(monkeypatch)
    outputs = []
    m["ecld_state"].begin_step(0)
    m["ecld_state"].step_output(0, 0, "plain", sealed(outputs))
    assert outputs == ['{"ack":0,"code":0,"data":"plain","esr":{"wallet":null,"commits":[],"objects":{}}}']


def test_each_envelope_is_read_by_the_four_members_the_trustedzone_reads_its_bytes_beginning_with_its_ack(
        monkeypatch):
    env = StateEnv(monkeypatch)
    ecld_state = env.ecld_state
    registry = env.run(session=True, land=False)
    outputs = []
    registry.commit("k", increment)
    for ack, code in ((0, 0), (1, 7), (2, 33), (3, 61)):
        ecld_state.begin_step(ack)
        ecld_state.step_output(ack, code, "t", sealed(outputs))
    for text in env.outputs + outputs:
        envelope = json.loads(text)
        assert text.startswith('{"ack":%d,' % envelope["ack"])
        assert list(envelope) == ["ack", "code", "data", "esr"]
        assert isinstance(envelope["code"], int) and isinstance(envelope["data"], str)
        assert list(envelope["esr"]) == ["wallet", "commits", "objects"]


def test_a_data_beyond_ascii_is_written_as_utf8_and_a_lone_surrogate_as_its_backslash_escape(monkeypatch):
    env = StateEnv(monkeypatch)
    ecld_state = env.ecld_state
    env.run(session=True, land=False)
    outputs = []
    ecld_state.step_output(0, 0, "caf\u00e9 \u20ac", sealed(outputs))
    ecld_state.step_output(1, 0, "caf\udce9", sealed(outputs))
    assert ecld_state.text_bytes(outputs[0]).count("caf\u00e9 \u20ac".encode("utf-8")) == 1
    assert "\\u00e9" not in outputs[0]
    assert ecld_state.text_bytes(outputs[1]).endswith(b'"data":"caf\\udce9","esr":{"wallet":"'
                                                      + env.ecld_state.StateRegistry().wallet_address.lower()
                                                      .encode("ascii") + b'","commits":[],"objects":{}}}')
    assert json.loads(ecld_state.text_bytes(outputs[1]))["data"] == "caf\udce9"
    assert ecld_state.envelope_bytes(1, 0, "caf\udce9", [], {}) == len(ecld_state.text_bytes(outputs[1]))


def _sealing_app(m):
    """EtnySecureLock with seal_output, put_output, __back and __put of the
    template over a Directions of fresh keys and esr_local's MemSwift."""
    tree = ast.parse(TEMPLATE.read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "EtnySecureLock")
    body = [n for n in cls.body if isinstance(n, ast.FunctionDef)
            and n.name in ("seal_output", "put_output", "__back", "__put")]
    module = ast.Module(body=[ast.ClassDef(name="EtnySecureLock", bases=[], keywords=[], body=body, decorator_list=[],
                                           type_params=[])], type_ignores=[])
    namespace = {"NAMES": m["suite2_handover"].NAMES, "text_bytes": m["etny_exec"].text_bytes,
                 "answered": m["answered"], "logging": SimpleNamespace(info=lambda *a: None)}
    exec(compile(ast.fix_missing_locations(module), str(TEMPLATE), "exec"), namespace)
    app = namespace["EtnySecureLock"].__new__(namespace["EtnySecureLock"])
    app.directions = m["suite2_handover"].Directions(b"\x01" * 32, b"\x02" * 32)
    app.sealed_back, app.taken_back, app.outputs, app.back_lock = {}, set(), 0, threading.RLock()
    app.swift_stream_service, app.etny_bucket = m["esr_local"].MemSwift(), BUCKET
    return app


def test_a_run_of_many_outputs_holds_the_sealed_bytes_of_none_whose_put_the_store_took(monkeypatch):
    m = load_modules(monkeypatch)
    app = _sealing_app(m)
    for n in range(64):
        app.put_output(f"{n}:" + "x" * 65536)
    assert app.sealed_back == {} and app.taken_back == {f"session.output.{n}" for n in range(64)}
    assert app.outputs == 64 and app.directions._counter == 64


def test_a_second_write_under_a_name_seals_nothing_puts_the_first_sealing_until_taken_and_then_nothing(monkeypatch):
    m = load_modules(monkeypatch)
    app = _sealing_app(m)
    back, put = app._EtnySecureLock__back, app._EtnySecureLock__put
    name = "result.trustedzone"
    first = back(name, b"the text")
    assert back(name, b"another text") == first and app.directions._counter == 1
    put(name, back(name, b"a third text"))
    stored = app.swift_stream_service._store[f"{BUCKET}/{name}"]
    assert stored == first and app.sealed_back == {} and app.taken_back == {name}
    assert back(name, b"a fourth text") is None and app.directions._counter == 1
    assert app.swift_stream_service._store[f"{BUCKET}/{name}"] == stored


def test_a_handler_s_thread_and_the_loop_sealing_at_once_use_each_back_counter_once_and_each_number_once(
        monkeypatch):
    m = load_modules(monkeypatch)
    app = _sealing_app(m)
    write = app.directions.write

    def slow_write(name, plaintext):
        sealed_object = write(name, plaintext)
        threading.Event().wait(0.001)
        return sealed_object
    app.directions.write = slow_write
    start = threading.Barrier(4)

    def seal(n):
        start.wait(5)
        for i in range(25):
            app.put_output(f"{n}-{i}")
    threads = [threading.Thread(target=seal, args=(n,)) for n in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    handover = m["suite2_handover"]
    counters, texts = [], []
    for n in range(100):
        name = f"session.output.{n}"
        data = app.swift_stream_service._store[f"{BUCKET}/{name}"]
        plaintext, counter = handover.open_object(data, b"\x02" * 32, handover.BACK, name)
        counters.append(counter)
        texts.append(plaintext.decode("utf-8"))
    assert sorted(counters) == list(range(100)) and app.outputs == 100
    assert sorted(texts) == sorted(f"{n}-{i}" for n in range(4) for i in range(25))
    assert f"{BUCKET}/session.output.100" not in app.swift_stream_service._store
