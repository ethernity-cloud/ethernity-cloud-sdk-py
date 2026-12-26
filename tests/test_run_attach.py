"""ecld-run --attach, --sessions and the rule of a run's end. A run's end is
the handle's call it makes after its sends: --terminate a termination,
--close the close row whatever session.keepOpen says, a keepOpen of the
flag, of EXEC_SESSION_KEEP_OPEN or of the block none; with none of them a
run that opened the session makes the close row, and a run of --attach the
close row where a send of it answered a handle and none where none did. A
run that makes no end prints the line of a session left as it stands; after
an error whose reason says the session takes no input it makes the close
row. Two of --close, --terminate and --keep-open are a usage error before a
file is opened. --attach takes a session order up, reads its inputs so far,
its outputs and its state, and asks for no payload and no securelock; a run
given --send asks attach_session to approve the order, and every other run
of --attach, one given --close or --terminate among them, asks it to approve
nothing. --sessions lists the runner's entries. No chain and no network: the
runner, its session module and the handle are the stand-ins of
tests/test_run_task.py."""
import json
import logging
import sys

import pytest

from ethernity_cloud_sdk_py.commands import run
from tests.test_run_task import (IPFS, KEY, QUOTE, SUMMARY, _Refused, _Runner, _Session, _output, _session_module,
                                 ecld_run)

FIRST_NINE = ["init", "log", "key", "ipfs", "connect", "attach_session", "handles", "poll_outputs", "get_status"]
HELD = [_output(4, 3, "an answer held")]
NO_INPUT = ("terminated", "closed", "program-ended")


@pytest.fixture
def runs(ecld_run, monkeypatch, tmp_path):
    """attach(*argv, plan) is ecld-run --attach 7 and session(*argv, plan)
    ecld-run of mode session, each on the stand-ins with the keys asked
    recorded in `keys`; block(keep_open, mode) writes a .config.json with
    that EXECUTION block."""
    keys = []
    monkeypatch.setattr(run, "_resolve_private_key", lambda cfg: keys.append(cfg) or KEY)
    monkeypatch.delenv("EXEC_SESSION_KEEP_OPEN", raising=False)

    def reset(plan):
        _Runner.calls = []
        _Runner.quote = QUOTE
        _Session.plan = dict(plan or {})
        keys.clear()

    class Runs:
        def attach(self, *argv, plan=None, order="7", ipfs=True):
            reset(plan)
            storage = ["--ipfs", IPFS] if ipfs else []
            return run.main(["--network", "BLOXBERG_TESTNET", "--attach", order, *storage, *argv])

        def session(self, *argv, plan=None):
            reset(plan)
            return run.main(["--network", "BLOXBERG_TESTNET", "--securelock", "demo", "--ipfs", IPFS, "--mode",
                             "session", "--expected-inputs", "2", *argv, "f()"])

        def task(self, *argv):
            reset(None)
            return run.main(["--network", "BLOXBERG_TESTNET", "--securelock", "demo", "--ipfs", IPFS, "--mode",
                             "task", *argv, "f()"])

        def sessions(self, *argv, plan=None):
            reset(plan)
            return run.main(["--network", "BLOXBERG_TESTNET", "--sessions", *argv])

        def block(self, keep_open=True, mode="session"):
            (tmp_path / ".config.json").write_text(json.dumps({"EXECUTION": {
                "mode": mode, "session": {"keepOpen": keep_open}}}), encoding="utf-8")

    runs = Runs()
    runs.keys = keys
    return runs


def _names():
    return [call[0] for call in _Runner.calls]


def _named(name):
    return [call for call in _Runner.calls if call[0] == name]


def _left(order=7):
    return f"ecld-run: {run.SESSION_LEFT.format(o=order)}\n"


def _no_handler_left():
    return [h for h in _Runner.last.logger.handlers if isinstance(h, run._RunnerLines)] == []


# ------------------------------------------------------------------ the texts

def test_the_texts_of_a_session_s_ends_stand_letter_for_letter():
    a = ("ecld-run --attach {o} reads the session and sends it no input and no close row; without --send it approves "
         "no order, and of an order that still waits for its approval --close and --terminate send nothing. With "
         "--send it approves the order where it still waits for its approval, which then runs and is paid by its "
         "hours, or rejects it where its end lies too near to run, and the runner says what became of its request.")
    b = ("While the session takes inputs, --attach {o} --send <text> gives it inputs and the run then ends it by "
         "its close row, unless --keep-open or the execution's session.keepOpen has the run leave it open; "
         "--attach {o} --close ends it by its close row; --attach {o} --terminate by a termination. Of a session "
         "whose inputs are closed, --attach {o} --close prints the summary and sends no close row.")
    assert (run.ATTACH_DOES, run.WAYS_ON) == (a, b)
    assert run.ORDER_NOTE == "session order {o} is open, and while it runs it is paid by its hours. " + a + " " + b
    assert run.SESSION_LEFT == ("this run leaves order {o} as it stands, and a session that runs is paid by its "
                                "hours. " + a + " " + b)
    assert run.REQUEST_LEFT == (
        "where request {id} of this run still stands on the chain it holds its escrow, which the runner's "
        "cancel_request({id}) returns while the request has no running order; the runner's list_requests() names "
        "the order a node placed on it. " + a.replace("{o}", "<order id>"))
    assert run.ORDER_LEFT == (
        "the runner read order {o} as placed on request {id} of this run, and no handle of it was made; where the "
        "request still stands on the chain it holds its escrow, which the runner's cancel_request({id}) returns "
        "while the request has no running order. " + a)
    assert run.NO_SEND == ("a run of mode session that ends its session gives one --send at least; with --keep-open "
                           "and no --send it opens the session and leaves it open")
    assert run.SESSION_FLAGS == "--send, --close and --terminate belong to a session: a run of mode session, or --attach"
    assert run.TWO_ENDS == ("--close, --terminate and --keep-open each say how the run leaves the session: give one "
                            "of them at the most")
    assert run.READING == "reading order {o}: the runner's attach_session is asked to approve nothing."
    assert run.TAKING_UP == (
        "taking up order {o}: the runner's attach_session approves the order where it still waits for its approval, "
        "which then runs and is paid by its hours, or rejects it where its end lies too near to run.")
    assert run.OTHER_ORDER == ("the runner gave a handle of order {h} where this run named order {o}: this run sends "
                               "that order nothing and makes no end of it.")
    assert run.CLOSE_HELP == (
        "end the session by its close row after the inputs --send gives, whatever session.keepOpen says: the "
        "session takes no further input, the inputs sent before it are served and the summary, which names the "
        "input rows no output answered, is printed. No close row is sent to a session whose inputs are closed; "
        "where the rows bought leave no place for it the runner terminates the order in its place and says so")
    assert run.TERMINATE_HELP == ("end the session by a termination after the inputs --send gives: the session stops "
                                  "at once, an input not answered yet gets no answer, and the summary is printed")
    assert run.KEEP_OPEN_HELP == (
        "session.keepOpen: where neither --close nor --terminate is given a run of a session leaves the session as "
        "it stands at its end, and a run of mode session with no --send opens the session and leaves it open; "
        "--no-keep-open turns a keepOpen of .config.json or of EXEC_SESSION_KEEP_OPEN off for the run")
    assert run.ATTACH_HELP == (
        "take up session order ORDER_ID of this wallet in the place of opening one, with no payload and no "
        "securelock; the run prints the order, the session's outputs and its state. " + a.replace("{o}", "ORDER_ID")
        + " The runner terminates an order whose program ended before its session opened, at the read that gives its "
        "notice")


def _helps():
    return [action.help or "" for action in run.build_parser()._actions] + [run.build_parser().description]


def test_every_line_that_names_attach_holds_what_it_does_and_two_hold_the_ways_on():
    lines = [run.ORDER_NOTE, run.SESSION_LEFT, run.REQUEST_LEFT, run.ORDER_LEFT]
    for line in lines:
        assert "--attach" in line
        assert run.ATTACH_DOES.format(o=7) in line.format(o=7, id=12) or \
            run.ATTACH_DOES.replace("{o}", "<order id>") in line
    for line in (run.ORDER_NOTE, run.SESSION_LEFT):
        assert run.WAYS_ON.format(o=7) in line.format(o=7)
    assert run.ATTACH_DOES.format(o="ORDER_ID") in run.ATTACH_HELP
    named = [value for name, value in vars(run).items() if name.isupper() and isinstance(value, str)
             and "--attach" in value and value not in (run.ATTACH_DOES, run.WAYS_ON)]
    usage_errors = [run.SESSION_FLAGS, run.ATTACH_PAYLOAD, run.ATTACH_IPFS, run.SESSIONS_ALONE]
    assert sorted(named) == sorted(lines + [run.ATTACH_HELP] + usage_errors), \
        "the usage errors alone name --attach without what a run of it does"


@pytest.mark.parametrize("words", ["hours served", "billed", "paid for its", "paid up to", "whole hours"])
def test_no_text_and_no_help_states_what_an_end_bills(words):
    texts = [value for name, value in vars(run).items() if name.isupper() and isinstance(value, str)] + _helps()
    assert [text for text in texts if words in text] == []


def test_the_prefix_c_names_more_than_one_flag(capsys):
    with pytest.raises(SystemExit) as raised:
        run.build_parser().parse_args(["--c", "1", "f()"])
    assert raised.value.code == 2 and "ambiguous option" in capsys.readouterr().err


# ------------------------------------------------------------------ --attach with none of the flags

def _attach_reads_and_sends_nothing(runs, capsys, *argv):
    assert runs.attach("--json", *argv, plan={"polls": {0: HELD}}) == 0
    assert _names() == FIRST_NINE and _named("attach_session") == [("attach_session", 7, False)]
    out, err = capsys.readouterr()
    document = json.loads(out)
    assert document["summary"] is None and document["status"]["session_status"] == 3
    assert err.endswith(_left()) and f"ecld-run: {run.READING.format(o=7)}\n" in err
    assert run.TAKING_UP.format(o=7) not in err
    for flag in ("--send", "--close", "--terminate"):
        assert f"--attach 7 {flag}" in err.splitlines()[-1]
    assert run.ORDER_NOTE.format(o=7) not in err and "result    :" not in err
    assert "order     : 7 (DO request 9)" in err and "output    : row 4, answering input row 3, status ok" in err
    assert ("state     : running False, session_status 3, terminated False, remaining_seconds 0, input rows 3, "
            "output rows 2, unanswered input rows []; this run printed 1 outputs") in err


def test_a_run_of_attach_with_none_of_the_flags_reads_and_sends_nothing(runs, capsys):
    _attach_reads_and_sends_nothing(runs, capsys)


def test_the_same_under_keep_open_and_under_a_keep_open_block_with_or_without_no_keep_open(runs, capsys):
    _attach_reads_and_sends_nothing(runs, capsys, "--keep-open")
    runs.block(True)
    _attach_reads_and_sends_nothing(runs, capsys, "--no-keep-open")
    _attach_reads_and_sends_nothing(runs, capsys)


def test_a_run_of_attach_with_none_of_the_flags_prints_the_session_s_lines_on_the_standard_output(runs, capsys):
    assert runs.attach(plan={"polls": {0: HELD}}) == 0
    out, err = capsys.readouterr()
    assert out.splitlines()[-1].startswith("state     : ") and "an answer held\n" in out
    assert err.splitlines()[-1] == _left().rstrip("\n")


# ------------------------------------------------------------------ --attach with --send

@pytest.mark.parametrize("text", ["x", ""], ids=["a text", "the empty text"])
def test_attach_send_approves_the_order_and_ends_the_session_by_its_close_row_after_the_answer(runs, capsys, text):
    assert runs.attach("--send", text) == 0
    assert _named("attach_session") == [("attach_session", 7, True)] and _named("send_input") == [("send_input", text)]
    assert _names() == FIRST_NINE + ["send_input", "remaining_seconds", "wait_output", "poll_outputs", "close",
                                     "poll_outputs", "get_status"]
    assert _named("close") == [("close", True)] and _named("terminate") == []
    out, err = capsys.readouterr()
    assert err == f"ecld-run: {run.TAKING_UP.format(o=7)}\n" and "result    :\nsession done" in out


@pytest.mark.parametrize("keep", ["--keep-open", "block", "variable"])
def test_attach_send_under_a_keep_open_leaves_the_session_as_it_stands(runs, capsys, monkeypatch, keep):
    argv = ["--json", "--send", "x"]
    if keep == "--keep-open":
        argv.append("--keep-open")
    elif keep == "block":
        runs.block(True)
    else:
        monkeypatch.setenv("EXEC_SESSION_KEEP_OPEN", "true")
    assert runs.attach(*argv) == 0
    assert _named("attach_session") == [("attach_session", 7, True)]
    assert _named("send_input") == [("send_input", "x")] and _named("close") == [] and _named("terminate") == []
    out, err = capsys.readouterr()
    document = json.loads(out)
    assert document["summary"] is None and [o["data"] for o in document["outputs"]] == ["answer 1"]
    assert err.endswith(_left())


def test_attach_send_with_no_keep_open_over_a_keep_open_block_closes(runs):
    runs.block(True)
    assert runs.attach("--send", "x", "--no-keep-open") == 0
    assert _named("close") == [("close", True)]


# ------------------------------------------------------------------ --attach with an end and no --send

# The line before the end's call, by the call.
ENDINGS = {
    "close": "ending    : close(); once this run's sends have ended the runner sends the close row to a session that "
             "takes inputs, waiting until the order's start deadline for a session that has not started yet, then "
             "waits for the order's end and reads the summary",
    "terminate": "ending    : terminate(); once this run's sends have ended the runner terminates the order where it "
                 "runs, then waits for the order's end and reads the summary"}


@pytest.mark.parametrize("flag, end, other", [("--close", "close", "terminate"), ("--terminate", "terminate", "close")])
def test_attach_with_an_end_and_no_send_approves_nothing_and_makes_that_end(runs, capsys, flag, end, other):
    assert runs.attach(flag) == 0
    assert _named("attach_session") == [("attach_session", 7, False)]
    assert _names() == FIRST_NINE + [end, "poll_outputs", "get_status"]
    assert _named(end) == [(end, True)] and _named(other) == [] and _named("send_input") == []
    out, err = capsys.readouterr()
    assert err == f"ecld-run: {run.READING.format(o=7)}\n"
    lines = out.splitlines()
    state = next(number for number, line in enumerate(lines) if line.startswith("state     : "))
    assert lines[state + 1] == ENDINGS[end]
    assert "result    :\nsession done" in out


# What the end of an order that waits for its approval raises, of close() and
# of terminate().
UNAPPROVED = {"close": "Order 7 waits for its approval: nothing was sent. attach_session(7) approves it.",
              "terminate": "Order 7 is not running (status 0): nothing was sent."}
WAITS = {"order_id": 7, "running": False, "session_status": 0, "terminated": False, "remaining_seconds": 3000,
         "admitted": 6, "inputs": 0, "outputs": 0, "unanswered": [], "outputs_given": 0}


@pytest.mark.parametrize("as_json", [False, True], ids=["lines", "--json"])
@pytest.mark.parametrize("flag, end, other", [("--close", "close", "terminate"), ("--terminate", "terminate", "close")])
def test_an_end_on_an_order_that_waits_for_its_approval_sends_nothing_and_leaves_it_as_it_stands(runs, capsys, flag,
                                                                                                end, other, as_json):
    plan = {"raise": {end: _Refused(UNAPPROVED[end])}, "status": WAITS}
    assert runs.attach(flag, *(["--json"] if as_json else []), plan=plan) == 1
    assert _named("attach_session") == [("attach_session", 7, False)]
    assert _names() == FIRST_NINE + [end] and _named(other) == [] and _named("send_input") == []
    out, err = capsys.readouterr()
    assert err.endswith(f"ecld-run: {UNAPPROVED[end]}\n" + _left()) and "result    :" not in out + err
    assert "session_status 0" in (err if as_json else out) and ENDINGS[end] in (err if as_json else out)
    if as_json:
        document = json.loads(out)
        assert document["summary"] is None and document["status"] == WAITS


# ------------------------------------------------------------------ an end over a keepOpen

@pytest.mark.parametrize("keep", ["block", "variable"])
@pytest.mark.parametrize("flag, end, other", [("--close", "close", "terminate"), ("--terminate", "terminate", "close")])
def test_close_and_terminate_win_over_a_keep_open_of_the_block_and_of_the_environment(runs, monkeypatch, keep, flag,
                                                                                      end, other):
    if keep == "block":
        runs.block(True)
    else:
        monkeypatch.setenv("EXEC_SESSION_KEEP_OPEN", "true")
    assert runs.session("--send", "x", flag) == 0
    assert _named(end) == [(end, True)] and _named(other) == []
    assert runs.attach("--send", "x", flag) == 0
    assert _named(end) == [(end, True)] and _named(other) == []


# ------------------------------------------------------------------ two of the three flags

PAIRS = [("--close", "--terminate"), ("--close", "--keep-open"), ("--terminate", "--keep-open")]


@pytest.mark.parametrize("pair", PAIRS, ids=[" ".join(pair) for pair in PAIRS])
@pytest.mark.parametrize("road", ["session", "attach", "task", "a file that is not there"])
def test_two_of_the_three_flags_are_a_usage_error_before_anything_is_read(runs, capsys, monkeypatch, pair, road):
    opened = []
    monkeypatch.setattr("builtins.open", lambda *args, **kwargs: opened.append(args) or (_ for _ in ()).throw(
        AssertionError("a file was opened")))
    with pytest.raises(SystemExit) as raised:
        if road == "session":
            runs.session("--send", "x", *pair)
        elif road == "attach":
            runs.attach(*pair)
        elif road == "task":
            runs.task(*pair)
        else:
            runs.session("--file", "not-there.py", *pair)
    assert raised.value.code == 2
    out, err = capsys.readouterr()
    assert err.rstrip().endswith(f"ecld-run: error: {run.TWO_ENDS}") and out == ""
    assert _Runner.calls == [] and runs.keys == [] and opened == []


@pytest.mark.parametrize("flag, end", [("--close", "close"), ("--terminate", "terminate")])
def test_no_keep_open_is_none_of_the_three(runs, flag, end):
    assert runs.session("--send", "x", "--no-keep-open", flag) == 0
    assert _named(end) == [(end, True)]


# ------------------------------------------------------------------ a run of mode session and keepOpen

@pytest.mark.parametrize("keep", ["--keep-open", "block", "variable"])
def test_a_run_of_mode_session_under_a_keep_open_makes_no_end(runs, capsys, monkeypatch, keep):
    argv = ["--json", "--send", "a", "--send", "b"]
    if keep == "--keep-open":
        argv.append("--keep-open")
    elif keep == "block":
        runs.block(True)
    else:
        monkeypatch.setenv("EXEC_SESSION_KEEP_OPEN", "true")
    assert runs.session(*argv) == 0
    assert _named("close") == [] and _named("terminate") == [] and len(_named("send_input")) == 2
    out, err = capsys.readouterr()
    assert json.loads(out)["summary"] is None and err.endswith(_left())


def test_keep_open_and_no_send_opens_the_session_and_leaves_it_open(runs, capsys):
    assert runs.session("--keep-open") == 0
    assert _names() == ["init", "log", "key", "ipfs", "connect", "quote", "run_session"]
    out, err = capsys.readouterr()
    assert "order     : 7 (DO request 9)" in out and f"ecld-run: {run.ORDER_NOTE.format(o=7)}" in err
    assert err.endswith(_left())


@pytest.mark.parametrize("argv, keep_open", [((), False), (("--close",), False), (("--terminate",), False),
                                             (("--close",), True), (("--terminate",), True)])
def test_no_send_without_a_keep_open_that_leaves_the_session_open_is_the_usage_error(runs, capsys, argv, keep_open):
    if keep_open:
        runs.block(True)
    with pytest.raises(SystemExit) as raised:
        runs.session(*argv)
    assert raised.value.code == 2
    assert capsys.readouterr().err.rstrip().endswith(f"ecld-run: error: {run.NO_SEND}")
    assert _Runner.calls == [] and runs.keys == []


# ------------------------------------------------------------------ outside a session

@pytest.mark.parametrize("argv", [("--send", "x"), ("--close",), ("--terminate",)])
def test_send_close_and_terminate_in_a_run_of_mode_task_are_the_usage_error(runs, capsys, argv):
    with pytest.raises(SystemExit) as raised:
        runs.task(*argv)
    assert raised.value.code == 2
    assert capsys.readouterr().err.rstrip().endswith(f"ecld-run: error: {run.SESSION_FLAGS}")
    assert _Runner.calls == [] and runs.keys == []


def test_close_with_sessions_is_a_usage_error(runs, capsys):
    with pytest.raises(SystemExit) as raised:
        runs.sessions("--close")
    assert raised.value.code == 2 and capsys.readouterr().err.rstrip().endswith(run.SESSIONS_ALONE)
    assert _Runner.calls == [] and runs.keys == []


# ------------------------------------------------------------------ what --attach takes

@pytest.mark.parametrize("argv, ipfs, text", [
    (("f()",), True, run.ATTACH_PAYLOAD),
    (("--file", "not-there.py"), True, run.ATTACH_PAYLOAD),
    (("--input", "not-there.json"), True, run.DATASET_FLAGS),
    (("--input-text", "x"), True, run.DATASET_FLAGS),
    ((), False, run.ATTACH_IPFS),
], ids=["a payload", "--file", "--input", "--input-text", "no --ipfs"])
def test_attach_s_usage_errors_read_nothing(runs, capsys, argv, ipfs, text):
    with pytest.raises(SystemExit) as raised:
        runs.attach(*argv, ipfs=ipfs)
    assert raised.value.code == 2
    assert capsys.readouterr().err.rstrip().endswith(f"ecld-run: error: {text}")
    assert _Runner.calls == [] and runs.keys == []


def test_attach_reads_no_ecld_test_code_and_attaches_on_a_task_s_block_and_without_a_config(runs, capsys,
                                                                                            monkeypatch, tmp_path):
    monkeypatch.setenv("ECLD_TEST_CODE", "hello()")
    assert runs.attach() == 0 and _names() == FIRST_NINE
    out, err = capsys.readouterr()
    assert "payload   :" not in out + err and "securelock:" not in out + err
    runs.block(False, mode="task")
    assert runs.attach() == 0 and _names() == FIRST_NINE
    (tmp_path / ".config.json").unlink()
    assert runs.attach() == 0 and _names() == FIRST_NINE


def test_an_execution_outside_the_schema_is_attach_s_usage_error(runs, capsys, tmp_path):
    (tmp_path / ".config.json").write_text(json.dumps({"EXECUTION": {"maxCu": 1}}), encoding="utf-8")
    with pytest.raises(SystemExit) as raised:
        runs.attach()
    assert raised.value.code == 2 and 'execution has an unknown key "maxCu"' in capsys.readouterr().err
    assert _Runner.calls == []


# ------------------------------------------------------------------ an attach_session that raises

@pytest.mark.parametrize("argv, line, error", [
    ((), run.READING, ValueError("Order 7 is not of this wallet (0x1111111111111111111111111111111111111111).")),
    ((), run.READING, RuntimeError("The keys of request 9 are not in the key store: its result could not be opened. "
                                   "Attach where they are, or cancel_request(9).")),
    ((), run.READING, RuntimeError("execution reverted: no such order")),
    (("--send", "x"), run.TAKING_UP, RuntimeError(
        "Order 7 ends too near to run: it is rejected, and request 9 was cancelled; its escrow is in your balance "
        "inside the PoX.")),
], ids=["another wallet", "keys not held", "no such order", "rejected for its end"])
def test_an_attach_session_that_raises_prints_its_error_and_no_line_after_it(runs, capsys, argv, line, error):
    assert runs.attach(*argv, plan={"raise": {"attach_session": error}}) == 1
    assert capsys.readouterr().err == f"ecld-run: {line.format(o=7)}\necld-run: {error}\n"
    assert _names()[-1] == "attach_session" and _no_handler_left()


@pytest.mark.parametrize("argv, line", [((), run.READING), (("--send", "x"), run.TAKING_UP)],
                         ids=["none of the flags", "--send"])
def test_a_runner_whose_attach_session_takes_no_approve_ends_attach_over_the_type_error_with_no_call_of_a_handle(
        runs, capsys, monkeypatch, argv, line):
    def attach_session(self, order_id):
        _Runner.calls.append(("attach_session", order_id))
        return _Session(order_id=order_id)
    monkeypatch.setattr("ethernity_cloud_runner_py.runner.EthernityCloudRunner",
                        type("Runner", (_Runner,), {"attach_session": attach_session}))
    assert runs.attach(*argv) == 1
    lines = capsys.readouterr().err.splitlines()
    assert lines[0] == f"ecld-run: {line.format(o=7)}" and len(lines) == 2
    assert lines[1].startswith("ecld-run: ") and lines[1].endswith("got an unexpected keyword argument 'approve'")
    assert _names() == ["init", "log", "key", "ipfs", "connect"] and _no_handler_left()


@pytest.mark.parametrize("as_json", [False, True], ids=["lines", "--json"])
@pytest.mark.parametrize("argv", [(), ("--send", "x"), ("--close",), ("--terminate",)],
                         ids=["none of the flags", "--send", "--close", "--terminate"])
def test_a_handle_of_another_order_ends_attach_with_no_call_of_the_handle_and_no_end(runs, capsys, argv, as_json):
    assert runs.attach(*argv, *(["--json"] if as_json else []), plan={"order": 9}) == 1
    assert _names()[-1] == "attach_session" and _no_handler_left()
    out, err = capsys.readouterr()
    assert err.endswith("\necld-run: the runner gave a handle of order 9 where this run named order 7: this run sends "
                        "that order nothing and makes no end of it.\n")
    assert "this run leaves order" not in err and "ending    :" not in out + err
    assert out == ("" if as_json else "network   : BLOXBERG_TESTNET\n")


@pytest.mark.parametrize("missing", ["attach_session", "handles"])
def test_a_runner_without_attach_session_or_a_handle_without_handles_ends_attach_with_status_2(runs, capsys,
                                                                                            monkeypatch, missing):
    if missing == "attach_session":
        monkeypatch.setattr("ethernity_cloud_runner_py.runner.EthernityCloudRunner",
                            type("Runner", (_Runner,), {"attach_session": None}))
    else:
        handle = type("Handle", (), {k: v for k, v in vars(_Session).items() if k != "handles"})
        monkeypatch.setitem(sys.modules, "ethernity_cloud_runner_py.session", _session_module(handle))
    assert runs.attach() == 2
    assert capsys.readouterr().err == f"ecld-run: {run.RUNNER_LACKS.format(call=missing)}\n"
    assert _Runner.calls == [] and runs.keys == []


def test_an_interrupt_inside_attach_session_names_the_order_the_run_named(runs, capsys):
    assert runs.attach(plan={"raise": {"attach_session": KeyboardInterrupt()}}) == 130
    err = capsys.readouterr().err
    assert err.endswith(f"\necld-run: interrupted; {run.HANDED_OVER}{run.SESSION_LEFT.format(o=7)}\n")
    assert _no_handler_left()


# ------------------------------------------------------------------ the runner's lines of attach_session

@pytest.mark.parametrize("argv, line, level, told", [
    (("--send", "x"), run.TAKING_UP, logging.INFO, "Order 7 is approved."),
    ((), run.READING, logging.WARNING, "Order 7 waits for its approval and was not approved: its handle sends nothing "
                                       "until the order is approved, which attach_session(7) does."),
], ids=["--send", "none of the flags"])
def test_the_attach_s_line_stands_before_the_call_and_the_runner_s_line_once(runs, capsys, argv, line, level, told):
    plan = {"log": {"attach_session": [(level, told)]}}
    assert runs.attach("--json", *argv, plan=plan) == 0
    out, err = capsys.readouterr()
    assert err.count(f"{told}\n") == 1 and told not in out
    assert err.index(line.format(o=7)) < err.index(told)
    assert runs.attach(*argv, plan=plan) == 0
    out, err = capsys.readouterr()
    assert out.count(f"{told}\n") == 1 and told not in err and err.startswith(f"ecld-run: {line.format(o=7)}\n")
    assert _no_handler_left()


# ------------------------------------------------------------------ an error on a run that makes no end

@pytest.mark.parametrize("call", ["handles", "poll_outputs", "get_status"])
def test_an_error_on_a_run_that_makes_no_end_prints_the_line_of_a_session_left(runs, capsys, call):
    assert runs.attach(plan={"raise": {call: RuntimeError(f"{call} failed")}}) == 1
    err = capsys.readouterr().err
    assert err.endswith(f"ecld-run: {call} failed\n" + _left())
    assert _named("close") == [] and _named("terminate") == []


# ------------------------------------------------------------------ a run of --attach whose send answers no handle

@pytest.mark.parametrize("error", [RuntimeError("the API refused the object"),
                                   _Refused("Session 7: the rows of this purchase are used", "rows-used")],
                         ids=["an error", "rows used"])
def test_attach_send_that_answers_no_handle_makes_no_end(runs, capsys, error):
    assert runs.attach("--send", "x", plan={"raise": {"send_input": error}}) == 1
    err = capsys.readouterr().err
    assert err.endswith(f"ecld-run: {error}\n" + _left())
    assert _named("close") == [] and _named("terminate") == []


@pytest.mark.parametrize("reason", NO_INPUT)
def test_attach_send_whose_error_says_the_session_takes_no_input_closes(runs, capsys, reason):
    assert runs.attach("--send", "x", plan={"raise": {"send_input": _Refused("no input is sent", reason)}}) == 1
    out, err = capsys.readouterr()
    assert _named("close") == [("close", True)] and "result    :\nsession done" in out
    assert run.SESSION_LEFT.format(o=7) not in err


def test_attach_whose_second_send_raises_closes_after_the_first(runs):
    assert runs.attach("--send", "x", "--send", "y",
                       plan={"raise": {"send_input": [None, RuntimeError("refused")]}}) == 1
    assert _named("close") == [("close", True)] and len(_named("send_input")) == 2


@pytest.mark.parametrize("flag, end", [("--close", "close"), ("--terminate", "terminate")])
def test_attach_with_an_end_makes_it_whatever_the_sends_did(runs, capsys, flag, end):
    assert runs.attach("--send", "x", flag, plan={"raise": {"send_input": RuntimeError("refused")}}) == 1
    assert _named("attach_session") == [("attach_session", 7, True)] and _named(end) == [(end, True)]
    err = capsys.readouterr().err
    assert err.startswith(f"ecld-run: {run.TAKING_UP.format(o=7)}\n") and run.READING.format(o=7) not in err


# ------------------------------------------------------------------ keepOpen and a session that takes no input

@pytest.mark.parametrize("reason", NO_INPUT)
def test_a_kept_open_session_that_takes_no_input_is_closed_and_its_summary_printed(runs, capsys, reason):
    plan = {"raise": {"wait_output": _Refused("this input gets no answer", reason)}}
    assert runs.session("--keep-open", "--send", "x", plan=plan) == 1
    out, err = capsys.readouterr()
    assert _named("close") == [("close", True)] and "result    :\nsession done" in out
    assert run.SESSION_LEFT.format(o=7) not in err


@pytest.mark.parametrize("error", [_Refused("Session 7: the rows of this purchase are used", "rows-used"),
                                   RuntimeError("the read failed")], ids=["rows used", "an error"])
def test_a_kept_open_session_whose_wait_raises_otherwise_makes_no_end(runs, capsys, error):
    assert runs.session("--keep-open", "--send", "x", plan={"raise": {"wait_output": error}}) == 1
    assert capsys.readouterr().err.endswith(f"ecld-run: {error}\n" + _left())
    assert _named("close") == []


def test_a_close_that_raises_after_a_session_took_no_input_prints_its_line_and_the_session_left(runs, capsys):
    plan = {"raise": {"wait_output": _Refused("closed", "closed"), "close": RuntimeError("no start")}}
    assert runs.session("--keep-open", "--send", "x", plan=plan) == 1
    assert capsys.readouterr().err.endswith("ecld-run: no start\n" + _left())


# ------------------------------------------------------------------ --sessions

ENTRIES = [{"do_request_id": 12, "status": 1, "escrow_wei": 900, "order_id": 7, "order_status": 1, "outcome": 0,
            "session": True, "keys_held": True},
           {"do_request_id": 14, "status": 1, "escrow_wei": 500, "order_id": 8, "order_status": 1, "outcome": 0,
            "session": True, "keys_held": False}]


def test_sessions_lists_the_runner_s_entries_one_line_each(runs, capsys, tmp_path):
    assert not (tmp_path / ".config.json").exists()
    assert runs.sessions(plan={"sessions": ENTRIES}) == 0
    assert _names() == ["init", "log", "key", "connect", "list_sessions"]
    out = capsys.readouterr().out
    assert ("session   : order 7 of DO request 12, escrow 900 wei, its keys held in the runner's key store\n"
            "session   : order 8 of DO request 14, escrow 500 wei, its keys not held in the runner's key store\n") in out


def test_sessions_without_an_entry_says_what_was_read(runs, capsys):
    assert runs.sessions() == 0
    assert ("sessions  : no session request of this wallet with a running order among the requests the RPC answered "
            "for the hours list_sessions reads") in capsys.readouterr().out


def test_sessions_with_json_writes_the_entries(runs, capsys):
    assert runs.sessions("--json", plan={"sessions": ENTRIES}) == 0
    out, err = capsys.readouterr()
    assert json.loads(out) == ENTRIES and "network   :" in err


@pytest.mark.parametrize("argv", [("f()",), ("--send", "x"), ("--attach", "7"), ("--terminate",)])
def test_sessions_with_a_payload_send_attach_or_terminate_is_a_usage_error(runs, capsys, argv):
    with pytest.raises(SystemExit) as raised:
        runs.sessions(*argv)
    assert raised.value.code == 2 and capsys.readouterr().err.rstrip().endswith(run.SESSIONS_ALONE)
    assert _Runner.calls == []


def test_sessions_asks_the_handle_s_class_for_terminate(runs, capsys, monkeypatch):
    handle = type("Handle", (), {k: v for k, v in vars(_Session).items() if k != "terminate"})
    monkeypatch.setitem(sys.modules, "ethernity_cloud_runner_py.session", _session_module(handle))
    assert runs.sessions() == 2
    assert capsys.readouterr().err == f"ecld-run: {run.RUNNER_LACKS.format(call='terminate')}\n"
    assert _Runner.calls == [] and runs.keys == []


def test_an_error_and_an_interrupt_of_sessions(runs, capsys):
    assert runs.sessions(plan={"raise": {"list_sessions": RuntimeError("the read failed")}}) == 1
    assert capsys.readouterr().err.endswith("ecld-run: the read failed\n")
    assert runs.sessions(plan={"raise": {"list_sessions": KeyboardInterrupt()}}) == 130
    assert capsys.readouterr().err.endswith("\necld-run: interrupted; nothing was sent: --sessions reads the chain "
                                            "alone.\n")
    assert _no_handler_left()


# ------------------------------------------------------------------ --json under --attach

def test_json_under_attach_holds_the_handles_read_then_those_sent(runs, capsys):
    plan = {"handles": [{"order_id": 7, "position": 1}, {"order_id": 7, "position": 3}]}
    assert runs.attach("--json", "--send", "x", plan=plan) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["inputs"] == [{"order_id": 7, "position": 1}, {"order_id": 7, "position": 3},
                                  {"order_id": 7, "position": 10}]
    assert list(document) == ["order_id", "do_request_id", "inputs", "outputs", "summary", "status"]
    assert document["summary"] == SUMMARY
