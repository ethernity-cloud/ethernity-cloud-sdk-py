"""The transfer control and the close of a session at the securelock
(spec handover.json objects.plaintexts.control) in etny_session_exec over
esr_local: a transfer during a step, between two steps and while a save
envelope is being put ends the session at once with no output of the session
and no result, the step's records dropped and the registry closed, the put
not waited for; a save the cut handler asks after it is refused and nothing
more is put; the beats stay busy (the handler thread cannot be stopped)
until the probe's stop() writes the idle tail with busy 0 and phase E; a
close after a finished step serves the input behind it and ends at the
first absence, each step's record in its output's envelope; a handler hung
past the close point has its input answered under 33 with the record its
step signed, and a save it asks then is refused; a control that does not
open is ignored; a first run that saved and failed, and a session the
executor fails after the first run, have the first run's save left in its
save envelope of ack -1 before the end."""
import json
import threading
from types import SimpleNamespace

import pytest

from tests.f_session_support import CHALLENGE, ORDER_ID, decode_beat, recording_swift, session_env, wait_for

PAYLOAD = """
from ecld_state import StateRegistry, StatePermissionError
def on_input(data):
    StateRegistry().commit("counter", lambda s: {**(s or {}), "n": (s or {}).get("n", 0) + 1})
    if data == "block":
        GATE.wait()
        try:
            StateRegistry().commit("after", lambda s: {"n": 1})
        except StatePermissionError as refused:
            REFUSED.append(str(refused))
    return "done"
ecld.on_input = on_input
"""
BOOT_PAYLOAD = """
from ecld_state import StateRegistry
StateRegistry().commit("boot", lambda s: {"booted": True})
""" + PAYLOAD


@pytest.fixture
def env(monkeypatch):
    base = session_env(monkeypatch)
    gate = threading.Event()
    runs = []

    def start(payload=PAYLOAD, close_after=5):
        app = base.app(payload=payload)
        app.swift_stream_service = recording_swift(base.m["esr_local"].MemSwift)
        app.probe = base.probe_mod.SecurelockProbe(app, CHALLENGE, ORDER_ID)
        app.probe.start()
        session = base.exec_mod.SecureLockSession(app, base.config(close_after, 256))
        refused = []
        session.globals.update(GATE=gate, REFUSED=refused)
        box = []
        thread = threading.Thread(target=lambda: box.append(session.run()), daemon=True)
        runs.append(SimpleNamespace(app=app, session=session, box=box, thread=thread, refused=refused))
        return runs[-1]

    yield SimpleNamespace(ecld_state=base.ecld_state, exec_mod=base.exec_mod, gate=gate, start=start, base=base)
    # No thread of a test outlives it: the handler's gate is opened, each
    # probe's beat thread ended and joined (stop() returns at once where the
    # test stopped it) and each session's thread joined.
    gate.set()
    for run in runs:
        run.app.probe.stop()
        if run.thread.ident is not None:
            run.thread.join(5)
        assert not run.thread.is_alive()


def _run(run, after_setup=None):
    """Runs the session on its thread; `after_setup` stages the inputs and
    the control once the payload context exists; returns run()'s result."""
    run.thread.start()
    wait_for(lambda: "on_input" in run.session.globals or run.box)
    if after_setup:
        after_setup()
    run.thread.join(5)
    assert not run.thread.is_alive()
    return run.box[0]


def _outputs(run):
    return [name for name in run.app.pushed_names() if name.startswith("session.output.")]


def test_a_transfer_during_a_step_stops_it_no_output_no_result_its_records_dropped_the_registry_closed(env):
    run = env.start()

    def transfer_once_the_step_saved():
        run.app.stage("session.input.0.securelock", "block")
        wait_for(lambda: env.ecld_state._run.step is not None and env.ecld_state._run.step.records)
        run.app.stage("session.control.securelock", "transfer")

    assert _run(run, transfer_once_the_step_saved) is None and run.session.reason == "TRANSFERRED"
    assert _outputs(run) == [] and "result.trustedzone" not in run.app.pushed_names()
    st = env.ecld_state._run
    assert st.step is None and st.made == 0 and st.closed
    assert run.app.probe.state()[1:3] == (1, 2)
    # The abandoned handler keeps the beats busy until the tail: stop() beats
    # busy 0 and phase E, the trustedzone deciding 41 or 42 from its outputs.
    swift = run.app.swift_stream_service
    before = len(swift.beats)
    run.app.probe.stop()
    tail = [decode_beat(b, run.app.probe._key, run.app.probe._aad) for b in swift.beats[before:]]
    assert len(tail) == 2 and all((b["busy"], b["runs"], b["phase"]) == (0, 2, "E") for b in tail)
    # A save the cut handler asks after the transfer is refused; nothing
    # more is put.
    env.gate.set()
    wait_for(lambda: run.refused)
    assert run.refused == ["the run ended; the state registry signs no further save"]
    assert _outputs(run) == []


def test_the_step_is_dropped_and_the_registry_closed_under_one_hold_so_a_save_waiting_for_it_is_refused(
        env, monkeypatch):
    """A save of the cut handler that takes the state module's lock once the
    transfer dropped the step finds the registry closed. The handler's save is
    let in at the first call the session makes of close_commits, before that
    call closes anything, and once the transfer returned where it makes
    none."""
    run = env.start()
    close_commits = env.ecld_state.close_commits

    def save_let_in_first():
        env.gate.set()
        wait_for(lambda: run.refused or _outputs(run))
        close_commits()
    monkeypatch.setattr(env.ecld_state, "close_commits", save_let_in_first)

    def transfer_once_the_step_saved():
        run.app.stage("session.input.0.securelock", "block")
        wait_for(lambda: env.ecld_state._run.step is not None and env.ecld_state._run.step.records)
        run.app.stage("session.control.securelock", "transfer")

    assert _run(run, transfer_once_the_step_saved) is None
    env.gate.set()
    wait_for(lambda: run.refused or _outputs(run))
    assert run.refused == ["the run ended; the state registry signs no further save"]
    assert _outputs(run) == [] and env.ecld_state._run.made == 0


def test_a_transfer_between_two_steps_ends_the_session_the_same_way(env):
    run = env.start(BOOT_PAYLOAD)

    def answer_then_transfer():
        run.app.stage("session.input.0.securelock", "go")
        wait_for(lambda: "session.output.1" in run.app.pushed_names())
        run.app.stage("session.control.securelock", "transfer")

    assert _run(run, answer_then_transfer) is None
    # The first run's save envelope and the step's output, nothing after.
    assert _outputs(run) == ["session.output.0", "session.output.1"]
    assert "result.trustedzone" not in run.app.pushed_names() and env.ecld_state._run.closed
    assert run.app.probe.state()[1:3] == (0, 2)


LATER_SAVE = """
import threading
import time
from ecld_state import StateRegistry
ecld.on_input = lambda data: 'done ' + data
def later():
    time.sleep(0.1)
    StateRegistry().commit('between', lambda s: {'n': 1})
threading.Thread(target=later).start()
"""


def test_a_transfer_while_a_save_envelope_is_being_put_ends_the_session_at_once_the_put_not_waited_for(env):
    run = env.start(LATER_SAVE)
    seal = run.app.seal_output
    release = threading.Event()
    putting = threading.Event()

    def held_seal(text):
        put = seal(text)

        def later():
            putting.set()
            release.wait(10)
            put()
        return later
    run.app.seal_output = held_seal
    run.thread.start()
    try:
        assert putting.wait(5), "a save envelope on its way"
        run.app.stage("session.control.securelock", "transfer")
        run.thread.join(5)
        assert not run.thread.is_alive() and run.box == [None], "the session ended with the put in flight"
        assert _outputs(run) == [] and "result.trustedzone" not in run.app.pushed_names()
    finally:
        release.set()


def test_a_close_after_a_finished_step_serves_the_input_behind_it_and_ends_at_the_first_absence(env):
    run = env.start()

    def two_inputs_then_close():
        run.app.stage("session.input.0.securelock", "go")
        wait_for(lambda: "session.output.0" in run.app.pushed_names())
        run.app.stage("session.input.1.securelock", "again")
        run.app.stage("session.control.securelock", "close")

    code, result = _run(run, two_inputs_then_close)
    summary = json.loads(result)
    assert (code, summary["reason"], summary["seen"], summary["emitted"], summary["processed"]) == (
        0, "CLOSED", 2, 2, 2)
    envelopes = [json.loads(run.app.pushed_data(n)) for n in ("session.output.0", "session.output.1")]
    assert [(e["ack"], len(e["esr"]["commits"])) for e in envelopes] == [(0, 1), (1, 1)]
    assert envelopes[1]["esr"]["commits"][0]["previous"] == envelopes[0]["esr"]["commits"][0]["cid"]
    wallet = env.ecld_state.StateRegistry().wallet_address.lower()
    assert all(e["esr"]["wallet"] == wallet for e in envelopes)
    assert env.ecld_state._run.closed
    assert run.app.probe.state()[1:3] == (0, 3)


def test_a_handler_hung_past_the_close_point_its_input_answered_under_33_with_the_record_its_step_signed(env):
    run = env.start(close_after=0.3)
    code, result = _run(run, lambda: run.app.stage("session.input.0.securelock", "block"))
    summary = json.loads(result)
    assert (code, summary["reason"], summary["unprocessed"], summary["emitted"]) == (0, "RUNNING_PERIOD_COMPLETE",
                                                                                   [0], 1)
    envelope = json.loads(run.app.pushed_data("session.output.0"))
    assert (envelope["code"], len(envelope["esr"]["commits"])) == (33, 1)
    env.gate.set()
    wait_for(lambda: run.refused)
    assert run.refused == ["the run ended; the state registry signs no further save"]
    assert _outputs(run) == ["session.output.0"]


def test_a_control_that_does_not_open_is_ignored(env):
    run = env.start(close_after=0.5)
    run.app.stage("session.control.securelock", "transfer", refused=True)
    code, result = _run(run, lambda: run.app.stage("session.input.0.securelock", "go"))
    assert (code, json.loads(result)["reason"]) == (0, "RUNNING_PERIOD_COMPLETE")
    assert "session.output.0" in run.app.pushed_names()


def test_a_failing_first_run_that_saved_its_save_left_in_a_save_envelope_of_ack_minus_1(env):
    run = env.start("from ecld_state import StateRegistry\n"
                    "StateRegistry().commit('boot', lambda s: {'n': 1})\n"
                    "raise ValueError('setup')\n")
    run.thread.start()
    run.thread.join(5)
    code, text = run.box[0]
    assert code == 4 and text.startswith("BASE_EXCEPTION: ValueError('setup')")
    envelope = json.loads(run.app.pushed_data("session.output.0"))
    assert (envelope["ack"], envelope["code"], envelope["data"], len(envelope["esr"]["commits"])) == (-1, 0, "", 1)
    assert "session.ready" not in run.app.pushed_names()


def test_a_session_the_executor_fails_after_the_first_run_has_the_first_run_s_save_left_before_the_end(env,
                                                                                                    monkeypatch):
    run = env.start(BOOT_PAYLOAD)
    monkeypatch.setattr(run.session, "_control_requested", lambda: (_ for _ in ()).throw(RuntimeError("broken")))
    run.thread.start()
    run.thread.join(5)
    code, text = run.box[0]
    assert code == 1 and text == "SESSION EXECUTOR ERROR: broken"
    assert json.loads(run.app.pushed_data("session.output.0"))["ack"] == -1
    assert env.ecld_state._run.closed
