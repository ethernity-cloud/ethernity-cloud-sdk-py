"""A run's end at the securelock (pox-smart-contract-litvm spec
session-commits.json saves, envelope.rules, handover.json
objects.plaintexts.result, at SOURCE_COMMIT): nothing is held at a run's
end, since a save with no step in hand left at once; before a result the
saves in their turn end, the registry closes and every save envelope is
taken by the store (ecld_state.finish), a save asked after it refused and
not signed; on a plain task every session.output.<n> is taken before
result.trustedzone is put and result_code.trustedzone is the last; the
result carries the binding and the program's own text of states and no
record. The template runs as its __main__ block over one order
(tests/securelock_main.py) on a start that names a state registry, its
saves made by a function of a staged backend that the payload calls; the
session executor over FakeApp."""
import json
import threading

import pytest

from tests.f_session_support import StateEnv, session_env
from tests.litvm_checkout import not_held, spec_json
from tests.securelock_main import CHALLENGE, ORDER_ID, run_main

FIXTURE = spec_json("session-commits.json")
if FIXTURE is None:
    pytest.skip(not_held(), allow_module_level=True)
CASES = {case["name"]: case for case in FIXTURE["saves"]["cases"]}
# The state registry the template is given (ESR_CONTRACT_ADDRESS), and its
# getState of a key never saved.
ESR = "0x" + "e5" * 20
NEVER_SAVED = {ESR: {"getState": lambda enclave, key_hash: [0, bytes(32), 0, 0]}}
# The backend whose functions make the saves.
BACKEND = ('from ecld_state import StateRegistry\n\n\n'
           'def save_two():\n'
           '    StateRegistry().commit("a", lambda s: {"n": 1})\n'
           '    StateRegistry().commit("b", lambda s: {"n": 1})\n'
           '    return "done"\n\n\n'
           'def save_last():\n'
           '    StateRegistry().commit("last", lambda s: {"n": 0})\n'
           '    return "done"\n')
SAVING = "ecld.result(save_two())"


def _with_state(monkeypatch, capsys, tmp_path, payload, **options):
    return run_main(monkeypatch, capsys, tmp_path, payload, "", chain=NEVER_SAVED,
                    environment={"ESR_CONTRACT_ADDRESS": ESR}, declared=(4, 4), backend=BACKEND, **options)


def _taken(run):
    """The names of the puts the store took, in order, each once."""
    seen = []
    for name, _, taken in run.store.puts:
        if taken and name not in seen:
            seen.append(name)
    return seen


def test_a_save_after_a_save_on_a_plain_task_two_envelopes_in_their_numbers_taken_before_the_result(
        monkeypatch, capsys, tmp_path):
    assert CASES["a-save-after-a-save-in-one-tick"]["mode"] == "task"
    run = _with_state(monkeypatch, capsys, tmp_path, SAVING)
    assert run.code == "0"
    taken = _taken(run)
    outputs = [name for name in taken if name.startswith("session.output.")]
    assert outputs == ["session.output.0", "session.output.1"]
    assert taken.index("session.output.1") < taken.index("result.trustedzone")
    assert [name for name in taken if not name.startswith("securelock.")][-1] == "result_code.trustedzone"
    envelopes = [json.loads(run.opened(name)) for name in outputs]
    assert [(e["ack"], e["code"], e["data"], len(e["esr"]["commits"])) for e in envelopes] == [(0, 0, "", 1)] * 2
    assert [run.back(name)[1] for name in outputs] == [1, 2], "the mark at 0, then each envelope's number in order"


def test_a_save_found_with_the_result_its_envelope_taken_before_the_result_s_put_begins(monkeypatch, capsys,
                                                                                         tmp_path):
    assert CASES["a-save-found-with-the-result"]["mode"] == "task"
    run = _with_state(monkeypatch, capsys, tmp_path, "ecld.result(save_last())")
    puts = [name for name, _, _ in run.store.puts]
    first_result = puts.index("result.trustedzone")
    assert "session.output.0" in puts[:first_result]
    assert all(name != "session.output.0" for name in puts[first_result:])
    assert [name for name in puts if name.startswith(("result", "session.output"))][-1] == "result_code.trustedzone"


def test_the_result_of_a_task_that_saved_carries_the_binding_and_the_program_s_states_and_no_record(
        monkeypatch, capsys, tmp_path):
    run = _with_state(monkeypatch, capsys, tmp_path, SAVING)
    result = json.loads(run.result)
    assert (result["order_id"], result["challenge"]) == (ORDER_ID, CHALLENGE)
    assert list(result["esr"]) == ["wallet", "entries"]
    assert [(e["key"], e["version"], e["state"]) for e in result["esr"]["entries"]] == [("a", 1, {"n": 1}),
                                                                                       ("b", 1, {"n": 1})]
    assert "commits" not in json.dumps(result)


def test_a_session_s_first_run_whose_payload_saves_and_fails_ends_5_with_no_ready_and_no_output(
        monkeypatch, capsys, tmp_path):
    session = {"order_id": ORDER_ID, "close_after_seconds": 5, "max_messages": 8}
    payload = ('from ecld_state import StateRegistry\n'
               'StateRegistry().commit("boot", lambda s: {"n": 1})\n'
               'raise ValueError("setup")\n')
    run = _with_state(monkeypatch, capsys, tmp_path, payload, session=session)
    assert (run.code, run.result) == ("5", "PAYLOAD_NOT_DEFINED: the payload is not one call of a backend function "
                                           "with literal arguments")
    taken = _taken(run)
    assert "session.ready" not in taken and not [name for name in taken if name.startswith("session.output.")]
    assert taken.index("run.started") < taken.index("result.trustedzone") < taken.index("result_code.trustedzone")


AGAIN = """
import threading
from ecld_state import StateRegistry
def on_input(data):
    StateRegistry().commit("answered", lambda s: {"n": 0})
    def later():
        ANSWERED.wait(5)
        StateRegistry().commit("after", lambda s: {"n": 0})
        SAVED.set()
    threading.Thread(target=later).start()
    return "done"
ecld.on_input = on_input
"""


def test_a_session_whose_handler_saves_again_after_its_answer_the_answer_s_envelope_then_one_of_ack_minus_1(
        monkeypatch):
    assert CASES["a-session-whose-handler-saves-again-after-its-answer"]["mode"] == "session"
    env = session_env(monkeypatch)
    app = env.app(payload=AGAIN)
    session = env.exec_mod.SecureLockSession(app, env.config(60, 256))
    assert session._initial_run() is None
    answered, saved = threading.Event(), threading.Event()
    session.globals.update(ANSWERED=answered, SAVED=saved)
    session._emit(0, *session._handle(0, "q"))
    answered.set()
    assert saved.wait(5)
    texts = app.output_texts()
    assert [(json.loads(t)["ack"], json.loads(t)["code"], json.loads(t)["data"]) for t in texts] == [
        (0, 0, "done"), (-1, 0, "")]
    assert [len(json.loads(t)["esr"]["commits"]) for t in texts] == [1, 1]


def test_a_save_asked_after_the_result_is_sealed_is_refused_and_none_is_signed(monkeypatch):
    env = StateEnv(monkeypatch)
    ecld_state = env.ecld_state
    registry = env.run(land=False)
    registry.commit("k", lambda s: {"n": 1})
    assert ecld_state.finish() is False
    with pytest.raises(ecld_state.StatePermissionError) as refused:
        registry.commit("k", lambda s: {"n": 2})
    assert str(refused.value) == ecld_state.CLOSED_TEXT
    assert len(env.outputs) == 1


def test_a_failing_first_run_that_saved_its_save_left_before_the_end(monkeypatch):
    env = session_env(monkeypatch)
    app = env.app(payload='from ecld_state import StateRegistry\n'
                          'StateRegistry().commit("boot", lambda s: {"n": 1})\n'
                          'raise KeyError("setup")\n')
    code, text = env.exec_mod.SecureLockSession(app, env.config(60, 256)).run()
    assert (code, text) == (2, "setup")
    assert app.pushed_names()[1:] == ["session.output.0"]
    envelope = json.loads(app.pushed_data("session.output.0"))
    assert (envelope["ack"], envelope["code"], envelope["data"]) == (-1, 0, "")
    with pytest.raises(env.ecld_state.StatePermissionError):
        env.ecld_state.StateRegistry().commit("late", lambda s: {"n": 1})
