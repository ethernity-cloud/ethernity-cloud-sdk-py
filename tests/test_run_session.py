"""ecld-run's session: a run of mode session sends its request through the
runner's run_session(), gives the handle the inputs --send gives, each after
the answer to the one before, prints every output once in its row's order,
and ends the session by its close row, or with --terminate by a
termination, on every way out but an interrupt. What needs no chain is
checked before a key is asked for: the flags, the inputs against the rows
the request buys and the most the schema gives session.expectedInputs, the
payload's form on a dApp that keeps saved state, and the calls of the runner
the command loaded. A run that ends before the runner answered a handle
names the request or the order it left, and an interrupt names what it
leaves. The runner's lines are printed through a handler of the command's
own on the runner's logger, taken off on every way out. No chain and no
network: the runner, its session module and the handle are the stand-ins of
tests/test_run_task.py."""
import json
import logging
import sys

import pytest

from ethernity_cloud_sdk_py.commands import execution, run
from tests.litvm_checkout import not_held, spec_json
from tests.test_run_task import (IPFS, KEY, QUOTE, STATUS, SUMMARY, _Refused, _Runner, _Session, _output,
                                 _session_module, ecld_run)

TRUSTEDZONE = "etny-pynithy-testnet-pox20"


@pytest.fixture
def session_run(ecld_run, monkeypatch):
    """run(*argv, sends, plan) is ecld-run of mode session on the stand-ins,
    with an --expected-inputs the inputs take unless `rows` is false, the
    keys asked recorded in `keys`, _Session.plan set to `plan` and the
    stand-in's quote to `quote`."""
    keys = []
    monkeypatch.setattr(run, "_resolve_private_key", lambda cfg: keys.append(cfg) or KEY)

    def session_run(*argv, sends=("a", "b"), plan=None, mode=("--mode", "session"), rows=True, quote=QUOTE):
        _Runner.calls = []
        _Runner.quote = quote
        _Session.plan = dict(plan or {})
        keys.clear()
        expected = ["--expected-inputs", str(min(256, max(1, len(sends))))] if rows else []
        return run.main(["--network", "BLOXBERG_TESTNET", "--securelock", "demo", "--ipfs", IPFS, *mode, *expected,
                         *[f"--send={text}" for text in sends], *argv, "f()"])
    session_run.keys = keys
    return session_run


def _names():
    return [call[0] for call in _Runner.calls]


def _named(name):
    return [call for call in _Runner.calls if call[0] == name]


def _no_handler_left():
    return [h for h in _Runner.last.logger.handlers if isinstance(h, run._RunnerLines)] == []


# ------------------------------------------------------------------ the texts

def test_the_lines_of_a_session_s_run_stand_letter_for_letter():
    assert run.SESSION_FORM == (
        "this dApp keeps saved state: a session's payload names its input handler, a function of "
        "src/serverless/backend.py: ecld.on_input = handler. Nothing was sent.")
    assert run.ROWS_BOUGHT == (
        "the inputs given and the place kept for the close row need more input rows than this request buys: "
        "{k} + 1 against {r} x {h} = {n} in each direction. Raise --relays-per-hour or, where it is not given, "
        "--expected-inputs. Nothing was sent.")
    assert run.MESSAGES_MOST == "a session takes {m} inputs at the most, and {k} were given. Nothing was sent."
    assert run.RUNNER_LACKS == (
        "the runner this command loaded holds no {call}(): a session through ecld-run needs a newer "
        "ethernity-cloud-runner-py. Nothing was sent.")
    assert run.NO_ANSWER == "input {i} (row {p}) has no answer after {t} s of chain time: no further input is sent."
    assert run.ORDER_NOTE == (
        "session order {o} is open, and while it runs it is paid by its hours: the runner's attach_session({o}) "
        "takes it up from another run.")
    assert run.SESSION_LEFT == (
        "this run leaves session order {o} as it stands, and a session that runs is paid by its hours: the "
        "runner's attach_session({o}) gives its handle, whose close() and terminate() end it.")
    assert run.REQUEST_LEFT == (
        "where request {id} of this run still stands on the chain it holds its escrow, which the runner's "
        "cancel_request({id}) returns while the request has no running order; its list_requests() names the "
        "order a node placed on it, and its attach_session(<order id>) takes that order up: one that waits for "
        "its approval it approves, which then runs and is paid by its hours, or, where its end lies too near to "
        "run, rejects, cancelling the request.")
    assert run.ORDER_LEFT == (
        "the runner read order {o} as placed on request {id} of this run, and no handle of it was made; where the "
        "request still stands on the chain it holds its escrow, which the runner's cancel_request({id}) returns "
        "while the request has no running order; its attach_session({o}) takes the order up: one that waits for "
        "its approval it approves, which then runs and is paid by its hours, or, where its end lies too near to "
        "run, rejects, cancelling the request.")
    assert run.INTERRUPTED_SESSION == (
        "if this run had handed over its request, it may be on the chain with its escrow: the runner's "
        "list_requests() names this wallet's requests, and its cancel_request(<id>) returns the escrow of one "
        "that has no running order.")
    assert run.HANDED_OVER == "if this run had handed over a transaction, it may still be mined; "
    assert run.DATASET_FLAGS == ("--input and --input-text give a task's input dataset: a session takes its "
                                 "inputs with --send")
    assert run.NO_SEND == "a session through ecld-run sends the inputs --send gives: give one at least"
    assert run.SESSION_FLAGS == "--send and --terminate belong to a run of mode session"
    assert run.SESSION_GROUP == ("a session's run: its inputs and its end. What an end bills is the runner's to "
                                 "say: its lines are printed as the run goes")


# ------------------------------------------------------------------ a session of two inputs

def test_a_session_of_two_inputs_makes_its_calls_in_order_and_prints_each_line(session_run, capsys):
    assert session_run(sends=("a", "b")) == 0
    assert _names() == ["init", "log", "key", "ipfs", "connect", "quote", "run_session",
                        "send_input", "remaining_seconds", "wait_output", "poll_outputs",
                        "send_input", "remaining_seconds", "wait_output", "poll_outputs",
                        "close", "poll_outputs", "get_status"]
    quote = _named("quote")[0]
    assert quote[1]["execution"]["mode"] == "session" and "max_price_per_cu_hour_wei" not in quote[1]
    _, resources, securelock, version, code, node, trustedzone = _named("run_session")[0]
    assert resources["max_price_per_cu_hour_wei"] == QUOTE["bid_wei"] and resources["execution"]["mode"] == "session"
    assert (securelock, version, code, node, trustedzone) == ("demo", "v3", "f()", "", TRUSTEDZONE)
    assert [call[1] for call in _named("send_input")] == ["a", "b"]
    assert _named("close") == [("close", True)] and _named("run") == [] and _named("terminate") == []
    out, err = capsys.readouterr()
    assert "inputs    : 2\n" in out and "input     : <empty>" not in out
    assert "order     : 7 (DO request 9)" in out
    assert f"ecld-run: {run.ORDER_NOTE.format(o=7)}" in err
    assert "input     : 1 of 2 is input row 10" in out and "input     : 2 of 2 is input row 11" in out
    assert "output    : row 20, answering input row 10, status ok\nanswer 1\n" in out
    assert "output    : row 21, answering input row 11, status ok\nanswer 2\n" in out
    assert "rows      : 2 output rows of the session on the chain; this run printed 2 outputs" in out
    assert out.rstrip().endswith("result    :\nsession done")
    assert out.index("sending   : input 1 of 2") < out.index("input     : 1 of 2") < out.index("output    : row 20")
    assert out.index("output    : row 21") < out.index("ending    : close()") < out.index("rows      :")


# ------------------------------------------------------------------ before anything is read or sent

@pytest.mark.parametrize("argv, sends, mode, text", [
    (("--input", "data.csv"), ("a",), ("--mode", "session"), run.DATASET_FLAGS),
    (("--input-text", "x"), ("a",), ("--mode", "session"), run.DATASET_FLAGS),
    ((), (), ("--mode", "session"), run.NO_SEND),
    ((), ("a",), ("--mode", "task"), run.SESSION_FLAGS),
    (("--terminate",), (), ("--mode", "task"), run.SESSION_FLAGS),
], ids=["--input", "--input-text", "no --send", "--send in a task", "--terminate in a task"])
def test_a_flag_a_session_does_not_take_is_a_usage_error_before_anything_is_read(session_run, capsys, tmp_path,
                                                                                 argv, sends, mode, text):
    (tmp_path / "data.csv").write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit) as raised:
        session_run(*argv, sends=sends, mode=mode)
    assert raised.value.code == 2
    out, err = capsys.readouterr()
    assert err.rstrip().endswith(f"ecld-run: error: {text}") and out == ""
    assert _Runner.calls == [] and session_run.keys == []


def _refused(session_run, capsys, argv, count):
    """The status and the error output of a session of `count` inputs, and
    whether anything was read or a key asked."""
    status = session_run(*argv, sends=[f"i{n}" for n in range(count)])
    out, err = capsys.readouterr()
    return status, err, bool(_Runner.calls or session_run.keys or out)


def test_inputs_the_rows_do_not_take_and_more_than_a_session_takes_end_2_over_their_lines(session_run, capsys):
    status, err, touched = _refused(session_run, capsys, ("--expected-inputs", "1"), 2)
    assert (status, touched) == (2, False)
    assert err == f"ecld-run: {run.ROWS_BOUGHT.format(k=2, r=2, h=1, n=2)}\n"
    status, err, touched = _refused(session_run, capsys, ("--relays-per-hour", "300"), 257)
    assert (status, touched) == (2, False)
    assert err == f"ecld-run: {run.MESSAGES_MOST.format(m=256, k=257)}\n"
    status, err, touched = _refused(session_run, capsys, ("--relays-per-hour", "1"), 257)
    assert (status, touched) == (2, False) and err == f"ecld-run: {run.MESSAGES_MOST.format(m=256, k=257)}\n"


def test_the_most_inputs_is_the_schema_s_most_of_expected_inputs():
    row = next(row for row in execution.SCHEMA if row["key"] == "session.expectedInputs")
    assert run._most_inputs() == row["max"]
    spec = spec_json("execution-spec.json")
    if spec is None:
        pytest.skip(not_held())
    assert run._most_inputs() == next(row for row in spec["schema"] if row["key"] == "session.expectedInputs")["max"]


def test_the_close_vector_one_input_passes_and_two_are_refused(session_run, capsys):
    rows = spec_json("session-rows.json")
    if rows is None:
        pytest.skip(not_held())
    admitted = rows["bounds"]["closeVector"]["admitted"]
    assert session_run("--relays-per-hour", str(admitted), sends=["x"] * (admitted - 1)) == 0
    capsys.readouterr()
    status, err, touched = _refused(session_run, capsys, ("--relays-per-hour", str(admitted)), admitted)
    assert (status, touched) == (2, False)
    assert err == f"ecld-run: {run.ROWS_BOUGHT.format(k=admitted, r=admitted, h=1, n=admitted)}\n"


def _session_cases():
    spec = spec_json("execution-spec.json")
    return [] if spec is None else [case for case in spec["relays"]["cases"] if case["mode"] == "session"]


@pytest.mark.parametrize("index", [0, 1, 2])
def test_the_session_cases_of_the_relays_pass_their_rows_less_one_and_refuse_one_more(session_run, capsys, index):
    cases = _session_cases()
    if not cases:
        pytest.skip(not_held())
    case = cases[index]
    argv = ("--expected-inputs", str(case["expectedInputs"]), "--expected-commits", str(case["expectedCommits"]),
            "--duration-hours", str(case["durationHours"]))
    relays, hours = case["relaysPerHour"], case["durationHours"]
    passing = min(relays * hours - 1, run._most_inputs())
    assert session_run(*argv, sends=[f"i{n}" for n in range(passing)], rows=False) == 0
    out, _ = capsys.readouterr()
    assert f"relays/h  : {relays}" in out and len(_named("send_input")) == passing
    status = session_run(*argv, sends=[f"i{n}" for n in range(passing + 1)], rows=False)
    _, err = capsys.readouterr()
    assert status == 2 and _Runner.calls == []
    if passing + 1 > run._most_inputs():
        assert err == f"ecld-run: {run.MESSAGES_MOST.format(m=run._most_inputs(), k=passing + 1)}\n"
    else:
        assert err == f"ecld-run: {run.ROWS_BOUGHT.format(k=passing + 1, r=relays, h=hours, n=relays * hours)}\n"


def test_a_relays_per_hour_given_is_the_figure_counted(session_run, capsys):
    assert session_run("--relays-per-hour", "4", "--duration-hours", "2", sends=["x"] * 7) == 0
    capsys.readouterr()
    status, err, touched = _refused(session_run, capsys, ("--relays-per-hour", "4", "--duration-hours", "2"), 8)
    assert (status, touched) == (2, False) and err == f"ecld-run: {run.ROWS_BOUGHT.format(k=8, r=4, h=2, n=8)}\n"


def test_two_prefixes_name_more_than_one_flag_and_are_the_parser_s_usage_errors(capsys):
    for prefix in ("--se",):
        with pytest.raises(SystemExit) as raised:
            run.build_parser().parse_args([prefix, "x", "f()"])
        assert raised.value.code == 2 and "ambiguous option" in capsys.readouterr().err


# ------------------------------------------------------------------ the form on a dApp with saved state

@pytest.fixture
def saved_state_session(session_run, tmp_path, monkeypatch):
    """ecld-run of mode session in a project named demo whose backend
    defines hello and whose .config.json keeps saved state (`enabled`)."""
    (tmp_path / "src" / "serverless").mkdir(parents=True)
    (tmp_path / "src" / "serverless" / "backend.py").write_text('def hello(msg="World"):\n    return "Hello " + msg\n',
                                                                encoding="utf-8")

    def ecld_run_over(payload, *argv, enabled=True, mode="session"):
        (tmp_path / ".config.json").write_text(json.dumps({
            "PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "ESR": {"enabled": enabled}}),
            encoding="utf-8")
        _Runner.calls = []
        _Session.plan = {}
        session_run.keys.clear()
        sends = ["--send", "x"] if mode == "session" else []
        return run.main(["--network", "BLOXBERG_TESTNET", "--ipfs", IPFS, "--mode", mode, *sends, *argv, payload])
    ecld_run_over.keys = session_run.keys
    return ecld_run_over


@pytest.mark.parametrize("payload", ["ecld.on_input = hello", "___etny_on_input___ = hello"])
def test_a_session_s_assignment_of_a_backend_function_is_sent(saved_state_session, payload):
    assert saved_state_session(payload) == 0
    assert _named("run_session")[0][4] == payload and len(saved_state_session.keys) == 1


@pytest.mark.parametrize("payload", ['hello("x")', "ecld.on_input = lambda d: d", "ecld.on_input = esr_fetch",
                                     "ecld.onInput = hello", "def h(d):\n    return d\necld.on_input = h",
                                     "ecld.on_input = missing"])
def test_a_session_s_payload_outside_its_form_ends_2_before_a_key_and_the_runner(saved_state_session, capsys,
                                                                               payload):
    assert saved_state_session(payload) == 2
    out, err = capsys.readouterr()
    assert err == f"ecld-run: {run.SESSION_FORM}\n" and out == ""
    assert _Runner.calls == [] and saved_state_session.keys == []


def test_in_mode_task_a_session_s_assignment_ends_over_the_task_s_form(saved_state_session, capsys):
    assert saved_state_session("ecld.on_input = hello", mode="task") == 2
    assert capsys.readouterr().err == f"ecld-run: {run.NOT_ONE_CALL}\n" and _Runner.calls == []


def test_without_saved_state_with_another_securelock_or_without_a_config_a_script_is_sent(saved_state_session,
                                                                                         tmp_path):
    script = "import os\nhello('x')\n"
    assert saved_state_session(script, enabled=False) == 0 and _named("run_session")[0][4] == script
    assert saved_state_session(script, "--securelock", "other") == 0 and _named("run_session")[0][2] == "other"
    (tmp_path / ".config.json").unlink()
    _Runner.calls = []
    assert run.main(["--network", "BLOXBERG_TESTNET", "--securelock", "demo", "--ipfs", IPFS, "--mode", "session",
                     "--send", "x", script]) == 0
    assert _named("run_session")[0][4] == script


# ------------------------------------------------------------------ the runner the command loaded

def _without(name):
    """The stand-in handle's class without the call `name`."""
    return type("Handle", (), {key: value for key, value in vars(_Session).items() if key != name})


@pytest.mark.parametrize("call", list(run.HANDLE_CALLS))
def test_a_handle_s_class_without_a_call_ends_a_session_with_status_2_naming_it(session_run, capsys, monkeypatch,
                                                                              call):
    monkeypatch.setitem(sys.modules, "ethernity_cloud_runner_py.session", _session_module(_without(call)))
    assert session_run() == 2
    out, err = capsys.readouterr()
    assert err == f"ecld-run: {run.RUNNER_LACKS.format(call=call)}\n" and out == ""
    assert _Runner.calls == [] and session_run.keys == []


@pytest.mark.parametrize("call", list(run.RUNNER_SESSION_CALLS))
def test_a_runner_s_class_without_a_call_ends_a_session_with_status_2_naming_it(session_run, capsys, monkeypatch,
                                                                              call):
    monkeypatch.setattr("ethernity_cloud_runner_py.runner.EthernityCloudRunner",
                        type("Runner", (_Runner,), {call: None}))
    assert session_run() == 2
    assert capsys.readouterr().err == f"ecld-run: {run.RUNNER_LACKS.format(call=call)}\n"
    assert _Runner.calls == [] and session_run.keys == []


def test_a_session_module_without_the_handle_s_class_names_the_class(session_run, capsys, monkeypatch):
    module = _session_module()
    del module.EthernityCloudSession
    monkeypatch.setitem(sys.modules, "ethernity_cloud_runner_py.session", module)
    assert session_run() == 2
    assert capsys.readouterr().err == f"ecld-run: {run.RUNNER_LACKS.format(call='EthernityCloudSession')}\n"
    assert _Runner.calls == [] and session_run.keys == []


@pytest.mark.parametrize("module", ["ethernity_cloud_runner_py.runner", "ethernity_cloud_runner_py.session"])
def test_a_runner_s_module_that_does_not_import_ends_a_session_with_status_1(session_run, capsys, monkeypatch,
                                                                           module):
    monkeypatch.setitem(sys.modules, module, None)
    assert session_run() == 1
    err = capsys.readouterr().err
    assert err.startswith(f"ecld-run: {run.NO_RUNNER}: ") and err.count("\n") == 1
    assert _Runner.calls == [] and session_run.keys == []


def test_a_task_s_run_with_a_handle_s_class_without_terminate_goes_as_it_does(ecld_run, monkeypatch):
    monkeypatch.setitem(sys.modules, "ethernity_cloud_runner_py.session", _session_module(_without("terminate")))
    assert ecld_run() == 0 and _named("run") == [("run",)]


# ------------------------------------------------------------------ the quote

def test_without_a_bid_the_quote_of_a_session_is_asked_once_before_run_session(session_run):
    assert session_run() == 0
    assert _names().count("quote") == 1 and _names().index("quote") < _names().index("run_session")


def test_a_quote_that_fails_sends_no_request_and_says_once_that_nothing_was_sent(session_run, capsys):
    assert session_run(quote=RuntimeError("the read failed")) == 1
    assert _named("run_session") == []
    assert capsys.readouterr().err == "ecld-run: the quote failed: the read failed. Nothing was sent.\n"


def test_with_a_bid_no_quote_is_asked(session_run):
    assert session_run("--bid-wei", "7") == 0
    assert _named("quote") == [] and _named("run_session")[0][1]["max_price_per_cu_hour_wei"] == 7


# ------------------------------------------------------------------ a run_session that raises

@pytest.mark.parametrize("ids, tail", [
    ((-1, -1), ""),
    ((-1, 12), f"ecld-run: {run.REQUEST_LEFT.format(id=12)}\n"),
    ((7, 12), f"ecld-run: {run.ORDER_LEFT.format(o=7, id=12)}\n"),
], ids=["no id read", "the request's id read", "the order read"])
def test_a_run_session_that_raises_names_what_the_runner_read_of_the_request(session_run, capsys, ids, tail):
    plan = {"ids": ids, "raise": {"run_session": RuntimeError("no node took request 12")}}
    assert session_run(plan=plan) == 1
    err = capsys.readouterr().err
    assert err == "ecld-run: run failed: no node took request 12\n" + tail
    assert _names()[-1] == "run_session" and _no_handler_left()


# ------------------------------------------------------------------ every way out after the handle

WAYS_OUT = [
    ({"raise": {"send_input": _Refused("Session 7: the rows of this purchase are used; nothing was sent.",
                                       "rows-used")}}, "Session 7: the rows of this purchase are used"),
    ({"raise": {"send_input": RuntimeError("the API refused the object")}}, "the API refused the object"),
    ({"raise": {"wait_output": _Refused("The program of order 7 ended before its session opened",
                                        "program-ended")}}, "The program of order 7 ended before its session opened"),
    ({"answers": [None]}, run.NO_ANSWER.format(i=1, p=10, t=4000)),
    ({"raise": {"remaining_seconds": RuntimeError("the read failed")}}, "the read failed"),
    ({"raise": {"poll_outputs": [RuntimeError("the poll failed")]}}, "the poll failed"),
]


@pytest.mark.parametrize("terminate", [False, True], ids=["the close row", "--terminate"])
@pytest.mark.parametrize("plan, line", WAYS_OUT, ids=["rows used", "a send that raises", "program ended",
                                                      "no answer", "remaining seconds", "a poll"])
def test_every_way_out_after_the_handle_goes_through_the_end(session_run, capsys, plan, line, terminate):
    argv = ("--terminate",) if terminate else ()
    assert session_run(*argv, plan=plan) == 1
    out, err = capsys.readouterr()
    assert f"ecld-run: {line}" in err
    assert len(_named("send_input")) == 1
    end, other = ("terminate", "close") if terminate else ("close", "terminate")
    assert _named(end) == [(end, True)] and _named(other) == []
    assert "result    :\nsession done" in out and run.SESSION_LEFT.format(o=7) not in err


# ------------------------------------------------------------------ an end that raises, an error after it

def test_an_end_that_raises_prints_its_error_and_the_line_of_a_session_left(session_run, capsys):
    assert session_run(plan={"raise": {"close": RuntimeError("the close row was refused")}}) == 1
    out, err = capsys.readouterr()
    assert err.endswith(f"ecld-run: the close row was refused\necld-run: {run.SESSION_LEFT.format(o=7)}\n")
    assert "result    :" not in out and _names()[-1] == "close"


def test_an_error_after_the_end_answered_prints_the_summary_and_makes_no_second_end(session_run, capsys):
    plan = {"raise": {"poll_outputs": [None, None, RuntimeError("the poll failed")]}}
    assert session_run(plan=plan) == 1
    out, err = capsys.readouterr()
    assert "ecld-run: the poll failed" in err and "result    :\nsession done" in out
    assert _named("close") == [("close", True)] and _named("terminate") == []


# ------------------------------------------------------------------ an interrupt

@pytest.mark.parametrize("call", ["wait_output", "close"])
def test_an_interrupt_after_the_handle_names_the_session_it_leaves_and_makes_no_end(session_run, capsys, call):
    assert session_run(plan={"raise": {call: KeyboardInterrupt()}}) == 130
    err = capsys.readouterr().err
    assert err.endswith(f"\necld-run: interrupted; {run.HANDED_OVER}{run.SESSION_LEFT.format(o=7)}\n")
    assert _names()[-1] == call and _names().count("close") == (1 if call == "close" else 0)
    assert _no_handler_left()


@pytest.mark.parametrize("ids, text", [
    ((7, 12), run.HANDED_OVER + run.ORDER_LEFT.format(o=7, id=12)),
    ((-1, 12), run.HANDED_OVER + run.REQUEST_LEFT.format(id=12)),
    ((-1, -1), run.INTERRUPTED_SESSION),
], ids=["the order read", "the request's id read", "no id read"])
def test_an_interrupt_inside_run_session_names_what_the_runner_read(session_run, capsys, ids, text):
    assert session_run(plan={"ids": ids, "raise": {"run_session": KeyboardInterrupt()}}) == 130
    assert capsys.readouterr().err == f"\necld-run: interrupted; {text}\n"
    assert _no_handler_left()


def test_an_interrupted_task_prints_its_line(ecld_run, capsys, monkeypatch):
    def interrupted(self):
        raise KeyboardInterrupt
    monkeypatch.setattr(_Runner, "is_running", interrupted)
    assert ecld_run() == 130
    assert capsys.readouterr().err == "\necld-run: interrupted; the order may still be processing on-chain.\n"


# ------------------------------------------------------------------ the wait

@pytest.mark.parametrize("argv, waited", [((), 4000), (("--timeout", "60"), 60), (("--timeout", "9000"), 4000)])
def test_the_wait_for_an_answer_is_the_order_s_seconds_left_and_timeout_s_fewer(session_run, argv, waited):
    assert session_run(*argv, sends=("a",), plan={"remaining": 4000}) == 0
    assert [call[2] for call in _named("wait_output")] == [waited]


# ------------------------------------------------------------------ each output once

def test_each_output_is_printed_once_in_its_row_s_order(session_run, capsys):
    error_row = _output(23, 11, "SESSION_ERROR", status="error", code=33,
                        name="not answered before the session ended")
    not_served = _output(22, -1, None, why="pointer", cid=None)
    no_input = _output(24, -1, "notice")
    plan = {"polls": {0: [no_input, error_row, not_served, no_input], 1: [error_row]}}
    assert session_run(sends=("a",), plan=plan) == 0
    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if line.startswith("output    :")]
    assert lines == ["output    : row 20, answering input row 10, status ok",
                     "output    : row 22, answering no input, status ok, why pointer",
                     "output    : row 23, answering input row 11, status error, code 33 "
                     "(not answered before the session ended)",
                     "output    : row 24, answering no input, status ok"]
    assert "status error, code 33 (not answered before the session ended)\nSESSION_ERROR\n" in out
    assert "why pointer\noutput    : row 23" in out


# ------------------------------------------------------------------ --json

def test_with_json_the_standard_output_is_one_document_and_every_other_line_the_error_output(session_run, capsys):
    plan = {"log": {"run_session": [(logging.WARNING, "the runner's line")]}}
    assert session_run("--json", plan=plan) == 0
    out, err = capsys.readouterr()
    document = json.loads(out)
    assert list(document) == ["order_id", "do_request_id", "inputs", "outputs", "summary", "status"]
    assert (document["order_id"], document["do_request_id"]) == (7, 9)
    assert document["inputs"] == [{"order_id": 7, "position": 10}, {"order_id": 7, "position": 11}]
    assert [output["position"] for output in document["outputs"]] == [20, 21]
    assert document["summary"] == SUMMARY and document["status"] == STATUS
    assert "the runner's line\n" in err and "order     : 7 (DO request 9)" in err and "network   :" in err


def test_a_run_with_no_handle_and_an_interrupted_one_write_no_document(session_run, capsys):
    assert session_run("--json", plan={"raise": {"run_session": RuntimeError("refused")}}) == 1
    assert capsys.readouterr().out == ""
    assert session_run("--json", plan={"raise": {"wait_output": KeyboardInterrupt()}}) == 130
    assert capsys.readouterr().out == ""


# ------------------------------------------------------------------ the runner's lines

RECORDS = {"run_session": [(logging.INFO, "info in run_session"), (logging.WARNING, "warning in run_session"),
                           (logging.DEBUG, "debug in run_session")],
           "close": [(logging.INFO, "info in close"), (logging.WARNING, "warning in close"),
                     (logging.DEBUG, "debug in close")]}


@pytest.mark.parametrize("levels", [None, "ecl", "logging"], ids=["no level set", "the runner's figures",
                                                                  "logging's levels"])
@pytest.mark.parametrize("debug", [False, True], ids=["default", "--log-level DEBUG"])
def test_the_runner_s_lines_of_info_and_above_stand_once_on_the_output(session_run, capsys, levels, debug):
    _Runner.levels = levels
    argv = ("--log-level", "DEBUG") if debug else ()
    assert session_run(*argv, plan={"log": RECORDS}) == 0
    out = capsys.readouterr().out
    for call in ("run_session", "close"):
        assert out.count(f"info in {call}\n") == 1 and out.count(f"warning in {call}\n") == 1
        assert out.count(f"debug in {call}\n") == (1 if debug else 0)
    assert _named("log") == [("log", "DEBUG" if debug else "INFO")]
    assert out.index("warning in run_session") < out.index("order     :") < out.index("info in close")
    assert _no_handler_left()


def test_the_runner_s_lines_stand_on_the_error_output_with_json(session_run, capsys):
    assert session_run("--json", plan={"log": RECORDS}) == 0
    out, err = capsys.readouterr()
    assert "info in close\n" in err and "info in close" not in out


@pytest.mark.parametrize("plan", [
    {"raise": {"run_session": RuntimeError("refused")}},
    {"raise": {"send_input": RuntimeError("refused")}},
    {"raise": {"close": RuntimeError("refused")}},
    {"raise": {"wait_output": KeyboardInterrupt()}},
    {},
], ids=["run_session", "a send", "the end", "an interrupt", "an end that answers"])
def test_the_logger_holds_no_handler_of_the_command_after_the_run(session_run, plan):
    session_run(plan=plan)
    assert _no_handler_left()


def test_a_task_s_run_adds_no_handler_and_gives_the_runner_warning_or_the_word_given(ecld_run):
    assert ecld_run() == 0
    assert _named("log") == [("log", "WARNING")] and _Runner.handlers_at_run == []
    assert ecld_run("--log-level", "INFO") == 0
    assert _named("log") == [("log", "INFO")] and _Runner.handlers_at_run == []
    assert run.build_parser().parse_args(["f()"]).log_level == "WARNING"


# ------------------------------------------------------------------ the exit status

@pytest.mark.parametrize("plan, argv, status", [
    ({}, (), 0),
    ({"answers": [{"status": "error", "code": 4, "name": "BASE_EXCEPTION"}]}, (), 1),
    ({"answers": [{"why": "pointer", "data": None}]}, (), 1),
    ({"answers": [None]}, (), 1),
    ({"summary": dict(SUMMARY, success=False)}, (), 1),
    ({"summary": None}, (), 1),
    ({"summary": dict(SUMMARY, success=False)}, ("--terminate",), 0),
    ({"summary": None}, ("--terminate",), 1),
], ids=["two answers and a success", "an error row", "an object not served", "no answer", "no success",
        "no summary", "a termination's summary", "a termination's no summary"])
def test_the_exit_status(session_run, plan, argv, status):
    assert session_run(*argv, plan=plan) == status


# ------------------------------------------------------------------ the count's line

@pytest.mark.parametrize("given", [2, 5])
def test_the_count_s_line_shows_the_output_rows_and_the_outputs_this_run_printed(session_run, capsys, given):
    assert session_run(plan={"status": dict(STATUS, outputs=3, outputs_given=given)}) == 0
    out = capsys.readouterr().out
    assert "rows      : 3 output rows of the session on the chain; this run printed 2 outputs" in out


def test_a_summary_s_task_code_and_unanswered_rows_are_printed(session_run, capsys):
    summary = dict(SUMMARY, success=False, result_task_code="TASK_TIMEOUT", result_task_code_int=7,
                   unanswered=[{"order_id": 7, "position": 11}])
    assert session_run(plan={"summary": summary}) == 1
    out = capsys.readouterr().out
    assert "task code : 7 (TASK_TIMEOUT)\nresult    :\nsession done\n" in out
    assert "unanswered: input rows 11, which no output answers" in out
