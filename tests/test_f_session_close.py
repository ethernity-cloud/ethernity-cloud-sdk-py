"""A session's end and the outputs the securelock writes on its own, against
pox-smart-contract-litvm spec at SOURCE_COMMIT (handover.json
objects.plaintexts.control and texts.notAnswered; tests/litvm_checkout.py,
the module skips where neither a local copy nor a checkout holds the
commit): after `close` every input the store holds is served and the session
ends at the first one it answers absent or that does not open; at the close
point the step in hand and each input object left get an output of code 33
over texts.notAnswered, the step's with the records it signed, the registry
closed to every save not signed yet; an input object that does not open is
read again before `close` and ends the walk after it; a control is the
plaintext `close` or `transfer` alone; every output is taken before the
session's result; the summary's six keys. The session executor runs over
FakeApp and esr_local (tests/f_session_support.py), with its tick shortened;
a session through the template's __main__ block (tests/securelock_main.py)
for the store's order of its outputs and its result."""
import hashlib
import json
import logging
import threading

import pytest
from eth_utils import keccak

from tests.f_session_support import CLOCK, session_env, wait_for
from tests.litvm_checkout import not_held, spec_json
from tests.securelock_main import ORDER_ID, run_main

HANDOVER = spec_json("handover.json")
if HANDOVER is None:
    pytest.skip(not_held(), allow_module_level=True)
NOT_ANSWERED = HANDOVER["texts"]["notAnswered"]
SUMMARY_KEYS = ["session", "reason", "seen", "processed", "emitted", "unprocessed"]
# A handler that saves once per input and holds its step for SLOW seconds on
# 'slow' and until HANG is set on 'hang'; each call is listed in CALLS.
PAYLOAD = """
import time
from ecld_state import StateRegistry
def on_input(data):
    CALLS.append(data)
    StateRegistry().commit('counter', lambda s: {'n': (s or {}).get('n', 0) + 1})
    if data == 'slow':
        time.sleep(SLOW)
    if data == 'hang':
        HANG.wait()
    return 'done ' + data
ecld.on_input = on_input
"""


class Session:
    """A session over FakeApp: `inputs` staged before it starts, its
    globals CALLS, SLOW and HANG; start() runs it on a thread of its own,
    result() joins it."""

    def __init__(self, monkeypatch, close_after=60, max_messages=256, inputs=(), payload=PAYLOAD, slow=0.4):
        self.env = session_env(monkeypatch)
        self.app = self.env.app(payload=payload)
        for n, data in enumerate(inputs):
            self.app.stage(f"session.input.{n}.securelock", data)
        self.session = self.env.exec_mod.SecureLockSession(self.app, self.env.config(close_after, max_messages))
        self.calls, self.hang = [], threading.Event()
        self.session.globals.update(CALLS=self.calls, SLOW=slow, HANG=self.hang)
        self.box = []
        self.thread = None

    def start(self):
        self.thread = threading.Thread(target=lambda: self.box.append(self.session.run()), daemon=True)
        self.thread.start()
        return self

    def result(self, seconds=10):
        self.thread.join(seconds)
        assert not self.thread.is_alive(), "the session ended"
        return self.box[0]

    def outputs(self):
        texts = self.app.output_texts()
        return [(text, json.loads(text)) for text in texts]


@pytest.fixture
def sessions(monkeypatch):
    made = []

    def make(**kwargs):
        made.append(Session(monkeypatch, **kwargs))
        return made[-1]
    yield make
    for s in made:
        s.hang.set()


def summary_of(result):
    code, text = result
    assert code == 0
    summary = json.loads(text)
    assert list(summary) == SUMMARY_KEYS and summary["session"] == "v1"
    return summary


def assert_own(output, ack, code, data):
    """An output the securelock wrote on its own: its envelope's form with
    ack first, the four members the trustedzone reads."""
    text, envelope = output
    assert text.startswith('{"ack":%d,' % ack), text[:40]
    assert list(envelope) == ["ack", "code", "data", "esr"] and list(envelope["esr"]) == ["wallet", "commits",
                                                                                          "objects"]
    assert (envelope["ack"], envelope["code"], envelope["data"]) == (ack, code, data)


def test_33_is_the_code_of_texts_not_answered_and_the_executor_s_text_is_its_text_of_its_sha256(monkeypatch):
    env = session_env(monkeypatch)
    exec_mod = env.exec_mod
    assert exec_mod.NOT_ANSWERED_CODE == NOT_ANSWERED["code"] == 33
    assert exec_mod.NOT_ANSWERED_TEXT == NOT_ANSWERED["text"]
    assert hashlib.sha256(exec_mod.NOT_ANSWERED_TEXT.encode("utf-8")).hexdigest() == NOT_ANSWERED["sha256"]
    assert NOT_ANSWERED["sha256"] == "a04c1600a98c44333caad6342200dfb55f7ec566183161a0eb91c0297ed71a13"
    assert 33 not in [v for k, v in vars(env.m["etny_exec"].TaskStatus).items() if k.isupper()]


def test_three_inputs_in_the_store_and_close_read_during_the_first_three_outputs_then_the_summary_closed(sessions):
    s = sessions(inputs=["slow", "b", "c"]).start()
    wait_for(lambda: s.calls == ["slow"])
    s.app.stage("session.control.securelock", "close")
    summary = summary_of(s.result())
    assert summary == {"session": "v1", "reason": "CLOSED", "seen": 3, "processed": 3, "emitted": 3,
                       "unprocessed": []}
    assert s.calls == ["slow", "b", "c"]
    assert [(e["ack"], e["code"], e["data"], len(e["esr"]["commits"])) for _, e in s.outputs()] == [
        (0, 0, "done slow", 1), (1, 0, "done b", 1), (2, 0, "done c", 1)]


def test_a_step_that_never_ends_with_two_inputs_behind_it_three_outputs_of_code_33_then_running_period_complete(
        sessions):
    s = sessions(close_after=0.6, inputs=["hang", "b", "c"]).start()
    summary = summary_of(s.result())
    assert summary == {"session": "v1", "reason": "RUNNING_PERIOD_COMPLETE", "seen": 3, "processed": 0,
                       "emitted": 3, "unprocessed": [0, 1, 2]}
    assert s.calls == ["hang"], "the inputs left are answered with no call of the handler"
    outputs = s.outputs()
    assert len(outputs) == 3
    for n, output in enumerate(outputs):
        assert_own(output, n, NOT_ANSWERED["code"], NOT_ANSWERED["text"])
    record = outputs[0][1]["esr"]["commits"][0]
    assert (record["keyHash"], record["expectedVersion"]) == ("0x" + keccak(text="counter").hex(), 0)
    assert list(outputs[0][1]["esr"]["objects"]) == [record["cid"]]
    assert [(e["esr"]["commits"], e["esr"]["objects"]) for _, e in outputs[1:]] == [([], {}), ([], {})]


def test_the_close_point_while_the_serving_after_close_runs_the_step_in_hand_and_the_input_left_answered_under_33(
        sessions):
    s = sessions(close_after=0.9, inputs=["slow", "slow", "c"], slow=0.5)
    s.app.stage("session.control.securelock", "close")
    summary = summary_of(s.start().result())
    assert summary == {"session": "v1", "reason": "RUNNING_PERIOD_COMPLETE", "seen": 3, "processed": 1,
                       "emitted": 3, "unprocessed": [1, 2]}
    assert s.calls == ["slow", "slow"]
    assert [(e["ack"], e["code"], len(e["esr"]["commits"])) for _, e in s.outputs()] == [(0, 0, 1), (1, 33, 1),
                                                                                         (2, 33, 0)]


def test_a_config_whose_close_after_seconds_is_0_each_input_answered_under_33_with_no_call_of_the_handler(sessions):
    s = sessions(close_after=0, inputs=["a", "b"])
    summary = summary_of(s.start().result())
    assert summary == {"session": "v1", "reason": "RUNNING_PERIOD_COMPLETE", "seen": 2, "processed": 0,
                       "emitted": 2, "unprocessed": [0, 1]}
    assert s.calls == []
    assert "session.ready" in s.app.pushed_names()
    for n, output in enumerate(s.outputs()):
        assert_own(output, n, 33, NOT_ANSWERED["text"])


def test_a_control_whose_plaintext_is_close_and_a_line_end_is_no_control(sessions, caplog):
    s = sessions(max_messages=1, inputs=["a"])
    s.app.stage("session.control.securelock", "close\n")
    with caplog.at_level(logging.INFO):
        summary = summary_of(s.start().result())
    assert summary["reason"] == "MESSAGE_CAP"
    assert "session: a control that is neither close nor transfer is no control" in caplog.text


def test_after_close_a_presence_check_the_store_does_not_answer_twice_is_no_end_the_input_is_served(sessions):
    s = sessions(inputs=["a", "b"])
    s.app.stage("session.control.securelock", "close")
    swift = s.env.swift
    present = swift.is_object_in_bucket
    failures = [2]

    def is_object_in_bucket(bucket, name):
        if name == "session.input.1.securelock" and failures[0] > 0:
            failures[0] -= 1
            raise ConnectionResetError("the store did not answer")
        return present(bucket, name)
    swift.is_object_in_bucket = is_object_in_bucket
    summary = summary_of(s.start().result())
    assert failures == [0]
    assert summary == {"session": "v1", "reason": "CLOSED", "seen": 2, "processed": 2, "emitted": 2,
                       "unprocessed": []}
    assert s.calls == ["a", "b"]


def test_an_input_object_that_does_not_open_is_read_again_before_close_and_after_close_ends_the_walk(sessions):
    s = sessions()
    s.app.stage("session.input.0.securelock", "a", refused=True)
    s.start()
    wait_for(lambda: s.app.log.count(("read", "session.input.0.securelock")) >= 3)
    assert s.calls == [], "an object that does not open is not served"
    s.app.stage("session.input.0.securelock", "a")
    wait_for(lambda: s.calls == ["a"])
    wait_for(lambda: "session.output.0" in s.app.pushed_names())
    s.app.stage("session.input.1.securelock", "b", refused=True)
    s.app.stage("session.input.2.securelock", "c")
    s.app.stage("session.control.securelock", "close")
    summary = summary_of(s.result())
    assert summary == {"session": "v1", "reason": "CLOSED", "seen": 1, "processed": 1, "emitted": 1,
                       "unprocessed": []}
    assert [e["ack"] for _, e in s.outputs()] == [0]


def test_an_input_object_that_does_not_open_at_the_close_point_ends_the_walk(sessions):
    s = sessions(close_after=0.5, inputs=["hang"])
    s.app.stage("session.input.1.securelock", "b", refused=True)
    s.app.stage("session.input.2.securelock", "c")
    summary = summary_of(s.start().result())
    assert summary == {"session": "v1", "reason": "RUNNING_PERIOD_COMPLETE", "seen": 1, "processed": 0,
                       "emitted": 1, "unprocessed": [0]}
    assert [(e["ack"], e["code"]) for _, e in s.outputs()] == [(0, 33)]


STUCK = """
import threading
from ecld_state import StateRegistry, StatePermissionError
def on_input(data):
    registry = StateRegistry()
    registry.commit('signed', lambda s: {'n': 1})
    entered = threading.Event()
    def stuck_mutate(state):
        entered.set()
        HANG.wait()
        return {'n': 2}
    def stuck_save():
        try:
            registry.commit('stuck', stuck_mutate)
        except StatePermissionError:
            pass
    stuck = threading.Thread(target=stuck_save)
    stuck.start()
    entered.wait(5)
    def queued():
        try:
            registry.commit('queued', lambda s: {'n': 3})
        except StatePermissionError as refused:
            REFUSALS.append((type(refused).__name__, str(refused)))
    threading.Thread(target=queued).start()
    stuck.join()
    return 'never'
ecld.on_input = on_input
"""


def test_a_handler_that_never_returns_from_inside_a_mutate_at_the_close_point_its_33_the_inputs_behind_theirs_a_save_behind_it_refused(  # noqa: E501
        sessions):
    s = sessions(close_after=0.8, inputs=["x", "y"], payload=STUCK)
    refusals = []
    s.session.globals["REFUSALS"] = refusals
    summary = summary_of(s.start().result())
    assert summary == {"session": "v1", "reason": "RUNNING_PERIOD_COMPLETE", "seen": 2, "processed": 0,
                       "emitted": 2, "unprocessed": [0, 1]}
    assert [(e["ack"], e["code"], [r["keyHash"] for r in e["esr"]["commits"]]) for _, e in s.outputs()] == [
        (0, 33, ["0x" + keccak(text="signed").hex()]), (1, 33, [])]
    wait_for(lambda: refusals)
    assert refusals == [("StatePermissionError", "the run ended; the state registry signs no further save")]
    ecld_state = s.env.ecld_state
    with pytest.raises(ecld_state.StatePermissionError):
        ecld_state.StateRegistry().commit("after", lambda st: {})


LATE = """
from ecld_state import StateRegistry, StatePermissionError
def on_input(data):
    HANG.wait()
    try:
        StateRegistry().commit('late', lambda s: {'n': 1})
    except StatePermissionError as refused:
        REFUSALS.append(str(refused))
    return 'late'
ecld.on_input = on_input
"""


def test_a_handler_that_asks_a_save_after_its_step_was_answered_with_33_is_refused_and_none_is_signed(sessions):
    s = sessions(close_after=0.4, inputs=["q"], payload=LATE)
    refusals = []
    s.session.globals["REFUSALS"] = refusals
    summary = summary_of(s.start().result())
    assert summary["unprocessed"] == [0]
    count = len(s.app.output_texts())
    s.hang.set()
    wait_for(lambda: refusals)
    assert refusals == ["the run ended; the state registry signs no further save"]
    assert len(s.app.output_texts()) == count == 1


BETWEEN = """
import threading
import time
from ecld_state import StateRegistry
ecld.on_input = lambda data: 'done ' + data
def later():
    time.sleep(0.1)
    StateRegistry().commit('between', lambda s: {'n': 1})
threading.Thread(target=later).start()
"""


def test_every_output_is_taken_before_the_session_s_result_a_save_envelope_on_its_way_at_the_end_is_waited_for(
        sessions):
    s = sessions(payload=BETWEEN)
    seal = s.app.seal_output
    held, release = [], threading.Event()

    def held_seal(text):
        put = seal(text)

        def later():
            held.append(text)
            release.wait(10)
            put()
        return later
    s.app.seal_output = held_seal
    s.start()
    wait_for(lambda: held)
    s.app.stage("session.control.securelock", "close")
    s.thread.join(0.3)
    assert s.thread.is_alive(), "the session waits for its put"
    release.set()
    summary = summary_of(s.result())
    assert summary == {"session": "v1", "reason": "CLOSED", "seen": 0, "processed": 0, "emitted": 0,
                       "unprocessed": []}
    assert [(e["ack"], len(e["esr"]["commits"])) for _, e in s.outputs()] == [(-1, 1)]


def test_a_session_through_the_template_every_output_taken_before_result_trustedzone_result_code_last(
        monkeypatch, capsys, tmp_path):
    session = {"order_id": ORDER_ID, "close_after_seconds": 30, "max_messages": 8}
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.on_input = lambda data: 'done ' + data\n", "",
                   session=session, inputs=["a", "b"], self_signing=True,
                   later={"session.output.1": [("session.control.securelock", "close")]})
    summary = json.loads(run.result)
    assert (run.code, summary["reason"], summary["emitted"]) == ("0", "CLOSED", 2)
    taken = []
    for name, _, put in run.store.puts:
        if put and name not in taken:
            taken.append(name)
    back = [name for name in taken if not name.startswith("securelock.")]
    assert back.index("session.output.1") < back.index("result.trustedzone")
    assert back[-1] == "result_code.trustedzone"
    for n in (0, 1):
        assert json.loads(run.opened(f"session.output.{n}"))["data"] == "done " + "ab"[n]
    assert CLOCK in [name for name, _ in run.store.sealed]
