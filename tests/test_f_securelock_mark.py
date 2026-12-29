"""The mark of the program's start at the securelock (pox-smart-contract-litvm
spec/handover.json at SOURCE_COMMIT: clock, started, securelock; vectors
sequence), through the template's securelock run as its __main__ block over
one order (tests/securelock_main.py), a build that signs its own certificate
whose payload is a script, and the session executor over FakeApp
(tests/f_session_support.py): no program code runs before the store took
the mark, a put the store refuses made again with the same bytes; the mark
the clock's bytes under Kb at counter 0, the result at 1 and its code at 2;
of the mark only the block's number logged; a clock absent, not opening or
outside its form ends the task under code 20 over INVALID CLOCK SIGNATURE
with no mark and nothing run, its result at counter 0 and its code at 1, on
a plain task and on a session (no session.ready); a session's config
absent, not opening or outside its form (three members, compact) the same
under INVALID CONFIG SIGNATURE, and a plain task, which the request's input
string tells, reading no config; every other end before
the program with the same counters and no mark; a program that does not
load, raises, cannot set up its session or ends its session, after the
mark, its result at counter 1 or above; the objects of the file's
three runs (a plain task, a session, a reserved successor) at their
counters by this stack's names; a session's mark once, before its first
run and before session.ready; the names of the clock and the mark;
ecld-test's run writes no mark."""
import builtins
import hashlib
import json
import re

import pytest

from tests.f_session_support import CLOCK, CLOCK_END, CLOCK_TEXT, MARK, load_modules, session_env
from tests.litvm_checkout import suite2_spec
from tests.securelock_main import CLOCK as MAIN_CLOCK, CLOCK_BLOCK, CLOCK_HASH, ORDER_ID, checksum, run_main

RECORDING = "record_program_start()\necld.result('done')\n"
HANDLER = "record_program_start()\necld.on_input = lambda data: 'answer:' + data\n"
INPUT = "the input"
SESSION = {"order_id": ORDER_ID, "close_after_seconds": 5, "max_messages": 8}
CONTROL = "session.control.securelock"
# A request digest key task.securelock does not carry.
OTHER_KEY = bytes(range(32))
# The objects the securelock writes that are none of the hand-over's ECH2
# objects.
NOT_BACK = {"cert.pem", "securelock.ready", "securelock.heartbeat"}


def sha(data):
    return hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else data).hexdigest()


def _run(monkeypatch, capsys, tmp_path, payload=RECORDING, input_data=INPUT, **options):
    """run_main of `payload`, a script, on a build that signs its own
    certificate, where a payload runs as a script."""
    return run_main(monkeypatch, capsys, tmp_path, payload, input_data, self_signing=True, **options)


def _puts(run, name):
    return [(data, taken) for put, data, taken in run.store.puts if put == name]


def _ended_before_the_program(run, code, text):
    """The end of a run whose program never started: the code and the text,
    the result at counter 0 and its code at 1, no mark and no session.ready
    put."""
    assert (run.code, run.result) == (code, text)
    assert run.back("result.trustedzone")[1] == 0 and run.back("result_code.trustedzone")[1] == 1
    assert _puts(run, MARK) == [] and _puts(run, "session.ready") == []
    assert run.program_starts == []


def test_no_program_code_runs_before_the_store_took_the_mark(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, refuse={MARK: 2})
    marks = _puts(run, MARK)
    assert [taken for _, taken in marks] == [False, False, True]
    assert len({data for data, _ in marks}) == 1
    assert len(run.program_starts) == 1
    taken_at_start = run.program_starts[0]
    assert taken_at_start.count(MARK) == 1 and "result.trustedzone" not in taken_at_start
    assert run.back(MARK) == (MAIN_CLOCK, 0)
    assert run.back("result.trustedzone")[1] == 1 and run.back("result_code.trustedzone") == ("0", 2)
    assert json.loads(run.result)["data"] == "done"


def test_nothing_of_the_mark_is_logged_beyond_the_block_s_number(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path)
    assert f"the program starts at block {CLOCK_BLOCK}" in run.messages
    assert CLOCK_HASH not in run.text and MAIN_CLOCK not in run.text


# The clocks the securelock refuses, as the run's options.
CLOCK_ENDS = {
    "absent": dict(clock=None),
    "one bit changed": dict(flip=("task.clock.securelock",)),
    "another order's": dict(clock=MAIN_CLOCK.replace(f'"order_id":{ORDER_ID}', f'"order_id":{ORDER_ID + 1}')),
    "with white space": dict(clock=MAIN_CLOCK.replace('"block":', '"block": ')),
    "with an upper-case hash": dict(clock=MAIN_CLOCK.replace(CLOCK_HASH, CLOCK_HASH.upper())),
}


@pytest.mark.parametrize("case", sorted(CLOCK_ENDS))
@pytest.mark.parametrize("session", [None, SESSION], ids=["plain task", "session"])
def test_a_clock_the_securelock_refuses_ends_the_task_under_code_20_with_no_mark(monkeypatch, capsys, tmp_path,
                                                                                 case, session):
    run = _run(monkeypatch, capsys, tmp_path, payload=HANDLER if session else RECORDING, session=session,
               **CLOCK_ENDS[case])
    _ended_before_the_program(run, "20", "INVALID CLOCK SIGNATURE")


# The ends before any program: (the run's options, code, text).
ENDS = {
    "the payload does not open": (dict(flip=("payload.securelock",)), "20", "INVALID PAYLOAD SIGNATURE"),
    "the input does not open": (dict(flip=("input.securelock",)), "20", "INVALID INPUT SIGNATURE"),
    "the payload's checksum": (dict(checksums=(checksum("payload", "another payload"), checksum("input", INPUT))),
                               "6", "PAYLOAD CHECKSUM DOESN'T MATCH"),
    "the input's checksum": (dict(checksums=(checksum("payload", RECORDING), checksum("input", "another input"))),
                             "7", "INPUT CHECKSUM DOESN'T MATCH"),
    "the payload's SHA-256": (dict(checksums=(sha(RECORDING), checksum("input", INPUT))), "6",
                              "PAYLOAD CHECKSUM DOESN'T MATCH"),
    "the input's SHA-256": (dict(checksums=(checksum("payload", RECORDING), sha(INPUT))), "7",
                            "INPUT CHECKSUM DOESN'T MATCH"),
    "digests made under another key": (dict(checksums=(checksum("payload", RECORDING, OTHER_KEY),
                                                       checksum("input", INPUT, OTHER_KEY))), "6",
                                       "PAYLOAD CHECKSUM DOESN'T MATCH"),
    "the input's digest made under another key": (dict(checksums=(checksum("payload", RECORDING),
                                                                  checksum("input", INPUT, OTHER_KEY))), "7",
                                                  "INPUT CHECKSUM DOESN'T MATCH"),
    "the payload's digest under the input's label": (dict(checksums=(checksum("input", RECORDING),
                                                                     checksum("input", INPUT))), "6",
                                                     "PAYLOAD CHECKSUM DOESN'T MATCH"),
    "a payload that is no UTF-8": (dict(payload=b"\xff"), "6", "PAYLOAD DOES NOT DECRYPT TO UTF-8 TEXT"),
    "an input that is no UTF-8": (dict(input_data=b"\xc3\x28"), "7", "INPUT DOES NOT DECRYPT TO UTF-8 TEXT"),
    "session.config does not open": (dict(payload=HANDLER, session=SESSION, flip=("session.config.securelock",)),
                                     "20", "INVALID CONFIG SIGNATURE"),
}


@pytest.mark.parametrize("case", sorted(ENDS))
def test_an_end_before_the_program_holds_counter_0_and_writes_no_mark(monkeypatch, capsys, tmp_path, case):
    options, code, text = ENDS[case]
    run = _run(monkeypatch, capsys, tmp_path, **options)
    _ended_before_the_program(run, code, text)


# The ends of a program that starts, each after the mark: (the run's
# options, code).
AFTER_THE_MARK = {
    "a payload that does not load": (dict(payload="record_program_start(\n"), "4"),
    "a payload that raises": (dict(payload="record_program_start()\nraise ValueError('refused')\n"), "4"),
    "a session whose program cannot set up": (
        dict(payload="record_program_start()\nraise ValueError('no setup')\n", session=SESSION), "4"),
    "a session that ends": (dict(payload=HANDLER, session=dict(SESSION, close_after_seconds=0)), "0"),
}


@pytest.mark.parametrize("case", sorted(AFTER_THE_MARK))
def test_an_end_of_a_program_that_started_comes_after_the_mark(monkeypatch, capsys, tmp_path, case):
    options, code = AFTER_THE_MARK[case]
    run = _run(monkeypatch, capsys, tmp_path, **options)
    assert run.code == code and run.back(MARK) == (MAIN_CLOCK, 0)
    assert run.back("result.trustedzone")[1] >= 1
    assert run.back("result_code.trustedzone")[1] == run.back("result.trustedzone")[1] + 1


def _pynithy(names, node_name):
    """This stack's store name of an object of the file's runs, given by its
    Node stack's name."""
    fixed = {
        "task.clock.securelock": names.clock, "payload.etny.securelock": names.payload,
        "input.txt.securelock": names.input, "session.config.securelock": names.session_config,
        "session.control.securelock": names.session_control,
        "run.started.securelock": names.started, "session.ready.securelock": names.session_ready,
        "result.txt.securelock": names.result, "result_code.txt.securelock": names.result_code,
    }
    if node_name in fixed:
        return fixed[node_name]
    kind, number = re.fullmatch(r"session\.(input|output)\.([0-9]+)\.securelock", node_name).groups()
    return (names.session_input if kind == "input" else names.session_output).format(int(number))


CLOSE_AFTER_TWO = {"session.output.1": [(CONTROL, "close")]}
# The run of each of the file's runs over the stand-ins, as its options: a
# reserved successor's run is a session's at the securelock.
RUNS = {
    "plain-task": dict(),
    "session": dict(payload=HANDLER, session=SESSION, inputs=["a", "b"], later=CLOSE_AFTER_TWO),
    "reserved-successor": dict(payload=HANDLER, session=SESSION, inputs=["a", "b"], later=CLOSE_AFTER_TWO),
}


@pytest.mark.parametrize("name", sorted(RUNS))
def test_the_securelock_s_objects_of_each_run_of_the_file_are_at_its_counters(monkeypatch, capsys, tmp_path, name):
    sequence = suite2_spec("handover.json")["vectors"]["sequence"]
    assert sorted(run["name"] for run in sequence["runs"]) == sorted(RUNS)
    expected = next(run for run in sequence["runs"] if run["name"] == name)["objects"]
    run = _run(monkeypatch, capsys, tmp_path, **RUNS[name])
    names = load_modules(monkeypatch)["suite2_handover"].NAMES
    forward = [(sealed, 1, counter) for sealed, counter in run.store.sealed]
    back_names = {put for put, _, taken in run.store.puts if taken} - NOT_BACK
    back = sorted(((put, 2, run.back(put)[1]) for put in back_names), key=lambda entry: entry[2])
    assert forward + back == [(_pynithy(names, o["name"]), o["direction"], o["counter"]) for o in expected]
    # The securelock read every object the trustedzone sealed.
    assert {sealed for sealed, _ in run.store.sealed} <= set(run.store.gets)
    assert run.code == "0"


# The configs the securelock refuses, as the run's options (spec handover.json
# objects.plaintexts.config: compact JSON of three members in their order).
CONFIG_ENDS = {
    "absent": dict(request_session=True),
    "with a fourth member": dict(config_text=f'{{"order_id":{ORDER_ID},"close_after_seconds":5,'
                                             f'"input_cutoff_seconds":5,"max_messages":8}}'),
    "with white space": dict(config_text=json.dumps(SESSION)),
    "another order's": dict(session=dict(SESSION, order_id=ORDER_ID + 1)),
    "the members in another order": dict(config_text=f'{{"close_after_seconds":5,"order_id":{ORDER_ID},'
                                                     f'"max_messages":8}}'),
    "seconds that are no whole number": dict(session=dict(SESSION, close_after_seconds=0.5)),
    "a number as a string": dict(session=dict(SESSION, max_messages="8")),
    "five members and white space": dict(config_text=json.dumps(dict(
        order_id=ORDER_ID, close_after_seconds=5, input_cutoff_seconds=5, max_messages=8, reserved=True))),
}


@pytest.mark.parametrize("case", sorted(CONFIG_ENDS))
def test_a_config_the_securelock_refuses_ends_the_session_under_code_20_with_no_mark(monkeypatch, capsys, tmp_path,
                                                                                    case):
    run = _run(monkeypatch, capsys, tmp_path, payload=HANDLER, **CONFIG_ENDS[case])
    _ended_before_the_program(run, "20", "INVALID CONFIG SIGNATURE")


def test_a_plain_task_reads_no_config_its_store_holds(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, session=SESSION, request_session=False)
    assert run.code == "0" and json.loads(run.result)["data"] == "done"
    assert "session.config.securelock" not in run.store.gets and _puts(run, "session.ready") == []
    assert run.back(MARK) == (MAIN_CLOCK, 0)


def test_a_session_marks_its_start_once_before_its_first_run_and_before_session_ready(monkeypatch):
    env = session_env(monkeypatch)
    app = env.app(payload=HANDLER)
    app.stage("session.input.0.securelock", "a")
    app.stage("session.input.1.securelock", "b")
    monkeypatch.setattr(builtins, "record_program_start", lambda: app.log.append(("program",)), raising=False)
    code, result = env.exec_mod.SecureLockSession(app, env.config(5, 2)).run()
    assert (int(code), json.loads(result)["processed"]) == (0, 2)
    log = app.log
    assert log.count(("push", MARK)) == 1 and log.count(("program",)) == 1
    assert (log.index(("read", CLOCK)) < log.index(("push", MARK)) < log.index(("program",))
            < log.index(("push", "session.ready")))
    assert app.pushed_data(MARK) == CLOCK_TEXT


@pytest.mark.parametrize("refused", [False, True], ids=["absent", "not opening"])
def test_a_session_whose_clock_fails_ends_before_any_run_and_before_session_ready(monkeypatch, refused):
    env = session_env(monkeypatch)
    app = env.app(payload=HANDLER, clock=False)
    if refused:
        app.stage(CLOCK, CLOCK_TEXT, refused=True)
    monkeypatch.setattr(builtins, "record_program_start", lambda: app.log.append(("program",)), raising=False)
    assert env.exec_mod.SecureLockSession(app, env.config()).run() == CLOCK_END
    assert app.pushed == [] and ("program",) not in app.log


def test_the_clock_and_the_mark_are_named_as_the_file_names_them(monkeypatch):
    handover = suite2_spec("handover.json")
    names = load_modules(monkeypatch)["suite2_handover"].NAMES
    assert (names.clock, names.started) == (handover["clock"]["names"]["pynithy"],
                                            handover["started"]["names"]["pynithy"])
    assert (CLOCK, MARK) == (names.clock, names.started)
    assert handover["objects"]["names"]["forward"][-1] == handover["clock"]["names"]["nodenithy"]
    assert handover["objects"]["names"]["back"][-1] == handover["started"]["names"]["nodenithy"]


COMMITTING = ('from ecld_state import StateRegistry\nStateRegistry().commit("k", lambda s: {"v": 1})\n'
              'ecld.result("done")\n')


def test_an_ecld_test_run_calls_the_program_without_a_mark(monkeypatch):
    local_api = load_modules(monkeypatch, scripts=True)["local_api"]
    caller = "0x" + "11" * 20
    assert local_api._install_esr(default_caller=caller, persist=False)
    response = local_api.run_task(COMMITTING, None, caller=caller)
    assert response["task_code"] == 0
    stored = list(local_api._ESR["handles"]["swift"]._store)
    assert any(name.endswith(".enc") and "/state." in name for name in stored)
    assert [name for name in stored if name.endswith(("/" + MARK, "/" + CLOCK))] == []
