"""A session's step at the securelock against pox-smart-contract-litvm
spec/handover.json (clock.later, clock.reads, securelock[5]),
spec/heartbeat.json (record.rules) and spec/suite2-envelope.json
(binding.ends.texts) at SOURCE_COMMIT: the newest clock object taken before
each input is given to the handler, its block the floor of the state
registry's reads, one under a counter not above the last taken not taken
and no fault; the beat of a payload run's start put and waited for before
the program starts (SecurelockProbe.busy_start), a put in flight ended
first, a store that takes no put passed over once the bound passed, for a
step, a session's first run and a plain task's run; an input whose bytes
are no UTF-8 answered under 7 with no record, the handler not called. The
session executor runs over FakeApp and esr_local, the template's take_clock
over a Directions of its own, a plain task through the template's __main__
block (tests/securelock_main.py)."""
import ast
import json
import logging
import threading
import time
from pathlib import Path

import pytest

from tests.f_session_support import (BUCKET, CHALLENGE, CLOCK, ORDER_ID, content, decode_beat, in_pieces,
                                     load_modules, recording_swift, session_env, wait_for)
from tests.litvm_checkout import not_held, spec_json
from tests.securelock_main import run_main

HANDOVER = spec_json("handover.json")
S2 = spec_json("suite2-envelope.json")
HB = spec_json("heartbeat.json")
if HANDOVER is None or S2 is None or HB is None:
    pytest.skip(not_held(), allow_module_level=True)
TEMPLATE = (Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py/commands/pynithy/build/securelock/src"
            / "securelock.py.tmpl")


def clock_text(block, order_id=ORDER_ID):
    return json.dumps({"order_id": order_id, "block": block, "hash": "cd" * 32}, separators=(",", ":"))


def _run_in_thread(session):
    box = []
    thread = threading.Thread(target=lambda: box.append(session.run()), daemon=True)
    thread.start()
    return thread, box


def test_a_clock_before_each_of_three_inputs_each_handler_reads_the_registry_at_no_block_below_its_clock(
        monkeypatch):
    assert "before each session input" in HANDOVER["clock"]["later"]
    assert "not below the newest clock's" in HANDOVER["clock"]["reads"]
    env = session_env(monkeypatch)
    asked = []
    callable_class = env.m["esr_local"]._Callable
    monkeypatch.setattr(callable_class, "call", lambda self, *a, **k: asked.append(k.get("block_identifier"))
                        or self._value)
    app = env.app(payload="from ecld_state import StateRegistry\n"
                          "ecld.on_input = lambda data: str(StateRegistry().get('k'))\n")
    session = env.exec_mod.SecureLockSession(app, env.config(60, 256))
    thread, box = _run_in_thread(session)
    blocks = []
    for n, block in enumerate((30001200, 30001300, 30001400)):
        app.stage(CLOCK, clock_text(block))
        before = len(asked)
        app.stage(f"session.input.{n}.securelock", f"input {n}")
        wait_for(lambda: f"session.output.{n}" in app.pushed_names())
        blocks.append(asked[before:])
    app.stage("session.control.securelock", "close")
    thread.join(5)
    assert box and box[0][0] == 0
    for clock, read in zip((30001200, 30001300, 30001400), blocks):
        assert read and all(block >= clock for block in read), (clock, read)
    takes = [i for i, entry in enumerate(app.log) if entry == ("take_clock",)]
    assert len(takes) == 3


def _clock_taker(m, kf):
    """EtnySecureLock with take_clock and forward_bytes of the template over
    esr_local's MemSwift, read in pieces (in_pieces), and a Directions of
    `kf`."""
    tree = ast.parse(TEMPLATE.read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "EtnySecureLock")
    body = [n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name in ("take_clock", "forward_bytes")]
    module = ast.Module(body=[ast.ClassDef(name="EtnySecureLock", bases=[], keywords=[], body=body, decorator_list=[],
                                           type_params=[])], type_ignores=[])
    namespace = {"NAMES": m["suite2_handover"].NAMES, "suite2_handover": m["suite2_handover"],
                 "answered": m["answered"], "logging": logging,
                 "error_class": lambda error: type(error).__name__}
    exec(compile(ast.fix_missing_locations(module), str(TEMPLATE), "exec"), namespace)
    app = namespace["EtnySecureLock"].__new__(namespace["EtnySecureLock"])
    app.swift_stream_service, app.etny_bucket = in_pieces(m["esr_local"].MemSwift()), BUCKET
    app.directions = m["suite2_handover"].Directions(kf, b"\x02" * 32)
    app.order_id, app.clock_block = ORDER_ID, None
    return app


def test_the_newest_clock_that_passes_is_taken_one_under_a_counter_not_above_the_last_taken_is_not_and_is_no_fault(
        monkeypatch):
    m = load_modules(monkeypatch)
    kf = b"\x01" * 32
    app = _clock_taker(m, kf)
    handover = m["suite2_handover"]

    def stored(counter, text):
        app.swift_stream_service._store[f"{BUCKET}/{CLOCK}"] = handover.seal_object(
            kf, handover.FORWARD, CLOCK, counter, text.encode("ascii"))
    app.take_clock()
    assert app.clock_block is None, "no clock in the store: none taken"
    stored(5, clock_text(100))
    app.take_clock()
    assert app.clock_block == 100
    for counter, text in ((5, clock_text(200)), (3, clock_text(300)), (6, clock_text(400, ORDER_ID + 1)),
                          (7, "not a clock")):
        stored(counter, text)
        app.take_clock()
        assert app.clock_block == 100, (counter, text)
    stored(9, clock_text(500))
    app.take_clock()
    assert app.clock_block == 500


def test_a_clock_that_is_not_taken_is_no_fault_and_the_input_is_served(monkeypatch):
    env = session_env(monkeypatch)
    app = env.app(payload="ecld.on_input = lambda data: 'got ' + data\n")
    session = env.exec_mod.SecureLockSession(app, env.config(60, 256))
    thread, box = _run_in_thread(session)
    app.stage(CLOCK, clock_text(5), refused=True)
    app.stage("session.input.0.securelock", "q")
    wait_for(lambda: "session.output.0" in app.pushed_names())
    app.stage("session.control.securelock", "close")
    thread.join(5)
    assert json.loads(app.pushed_data("session.output.0"))["data"] == "got q"
    assert app.clock_block is None


STEP_BEATS = """
import sys
import time
def on_input(data):
    FIRST.append(STORED())
    held = sys.getswitchinterval()
    sys.setswitchinterval(30)
    try:
        started = time.monotonic()
        while time.monotonic() - started < 3:
            pass
    finally:
        sys.setswitchinterval(held)
    AFTER.append(STORED())
    return "done"
ecld.on_input = on_input
"""


def _probed(env, app):
    probe = env.probe_mod.SecurelockProbe(app, CHALLENGE, ORDER_ID)
    app.probe = probe
    probe.start()
    return probe


def test_at_a_handler_s_first_statement_the_store_holds_the_beat_of_busy_1_with_the_step_s_runs_and_still_after_3_s(
        monkeypatch):
    env = session_env(monkeypatch, period=10)
    app = env.app(payload=STEP_BEATS)
    probe = _probed(env, app)
    stored = lambda: decode_beat(content(env.swift, "securelock.heartbeat").decode("ascii"), probe._key, probe._aad)
    session = env.exec_mod.SecureLockSession(app, env.config(60, 256))
    first, after = [], []
    session.globals.update(FIRST=first, AFTER=after, STORED=stored)
    try:
        assert session._initial_run() is None
        assert session._handle(0, "q") == (0, "done")
    finally:
        probe.stop()
    assert (first[0]["busy"], first[0]["runs"], first[0]["phase"]) == (1, 2, "S")
    assert after[0] == first[0], "the beat of busy 1 stands while the handler lets no other thread run"


def test_a_put_in_flight_when_a_step_starts_the_store_s_last_object_is_the_step_s_beat(monkeypatch):
    env = session_env(monkeypatch, period=0.02)
    slow = recording_swift(env.m["esr_local"].MemSwift, put_delay=0.25)
    app = env.app(payload="ecld.on_input = lambda data: STORED()\n")
    app.swift_stream_service = slow
    probe = _probed(env, app)
    wait_for(lambda: len(slow.beats) >= 1)
    session = env.exec_mod.SecureLockSession(app, env.config(60, 256))
    session.globals["STORED"] = lambda: decode_beat(content(slow, "securelock.heartbeat").decode("ascii"),
                                                    probe._key, probe._aad)
    try:
        assert session._initial_run() is None
        code, out = session._handle(0, "q")
    finally:
        probe.stop()
    beat = json.loads(out)
    assert code == 0 and (beat["busy"], beat["runs"], beat["phase"]) == (1, 2, "S")


def _hung_store(env):
    """A store that answers no put of the heartbeat until released."""
    release = threading.Event()
    swift = env.m["esr_local"].MemSwift()
    put = swift.put_file_content

    def put_file_content(bucket, name, prefix, io_obj):
        if name == "securelock.heartbeat":
            release.wait(30)
        return put(bucket, name, prefix, io_obj)
    swift.put_file_content = put_file_content
    return swift, release


def test_a_store_that_takes_no_beat_a_session_s_first_run_and_its_step_each_start_once_the_bound_passed(
        monkeypatch, caplog):
    env = session_env(monkeypatch, period=0.02)
    monkeypatch.setattr(env.probe_mod, "BUSY_BEAT_WAIT_SECONDS", 0.2)
    swift, release = _hung_store(env)
    app = env.app(payload="ecld.on_input = lambda data: 'answered'\n")
    app.swift_stream_service = swift
    probe = _probed(env, app)
    session = env.exec_mod.SecureLockSession(app, env.config(60, 256))
    try:
        with caplog.at_level(logging.ERROR):
            started = time.monotonic()
            assert session._initial_run() is None
            first = time.monotonic() - started
            started = time.monotonic()
            assert session._handle(0, "q") == (0, "answered")
            step = time.monotonic() - started
    finally:
        release.set()
        probe.stop()
    assert 0.2 <= first < 3 and 0.2 <= step < 3
    assert caplog.text.count("the beat of the run's start was not answered within 0.2 s; the program starts") == 2


def test_a_plain_task_s_program_starts_once_the_bound_passed_where_the_store_takes_no_beat(monkeypatch, capsys,
                                                                                          tmp_path):
    started = time.monotonic()
    run = run_main(monkeypatch, capsys, tmp_path, "record_program_start()\necld.result('done')\n", "",
                   hold_beats=True, busy_wait=0.2, self_signing=True)
    assert run.code == "0" and len(run.program_starts) == 1
    assert "the beat of the run's start was not answered within 0.2 s; the program starts" in run.text
    assert time.monotonic() - started >= 0.2


def test_an_input_of_bytes_that_are_no_utf8_one_output_of_code_7_no_record_the_handler_not_called_the_next_served(
        monkeypatch):
    text = S2["binding"]["ends"]["texts"]["inputNotText"]
    assert "a session input that is no UTF-8" in " ".join(HANDOVER["securelock"])
    env = session_env(monkeypatch)
    app = env.app(payload="from ecld_state import StateRegistry\n"
                          "def on_input(data):\n"
                          "    CALLS.append(data)\n"
                          "    StateRegistry().commit('k', lambda s: {'n': 1})\n"
                          "    return 'served ' + data\n"
                          "ecld.on_input = on_input\n")
    assert app.INPUT_NOT_TEXT == text
    session = env.exec_mod.SecureLockSession(app, env.config(60, 256))
    calls = []
    session.globals["CALLS"] = calls
    thread, box = _run_in_thread(session)
    app.stage("session.input.0.securelock", b"\xff\xfe not text")
    app.stage("session.input.1.securelock", "ok")
    wait_for(lambda: "session.output.1" in app.pushed_names())
    app.stage("session.control.securelock", "close")
    thread.join(5)
    first, second = (json.loads(app.pushed_data(f"session.output.{n}")) for n in (0, 1))
    assert (first["ack"], first["code"], first["data"], first["esr"]["commits"], first["esr"]["objects"]) == (
        0, 7, text, [], {})
    assert (second["ack"], second["code"], second["data"], len(second["esr"]["commits"])) == (1, 0, "served ok", 1)
    assert calls == ["ok"]
    assert json.loads(box[0][1])["seen"] == 2


def test_the_template_s_plain_task_and_the_session_s_runs_put_their_start_s_beat_with_busy_start(monkeypatch):
    m = load_modules(monkeypatch)
    source = TEMPLATE.read_text(encoding="utf-8")
    assert "self.probe.busy_start(securelock_probe.PHASE_TASK)" in source and "probe.busy(" not in source
    session_source = Path(m["etny_session_exec"].__file__).read_text(encoding="utf-8")
    assert "self.probe.busy_start(securelock_probe.PHASE_SESSION)" in session_source
    assert not hasattr(m["securelock_probe"].SecurelockProbe, "busy")
