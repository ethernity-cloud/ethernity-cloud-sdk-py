"""What the pynithy securelock writes to its stdout and stderr, which the
node's container log keeps and the operator reads, and what it hands the
logging module. The data owner's payload, input and result reach this
enclave encrypted and leave it encrypted for the trustedzone and the data
owner; none of them, nothing of a session's inputs, outputs and summary,
no key and no challenge is written there. Each run below captures stdout and
stderr (capsys) and every record the logging module receives, at any level,
while the template's securelock runs as its __main__ block:

  - a plain task that succeeds;
  - a payload that raises an error quoting its input, a SystemExit, and a
    SystemError without and with a chained result;
  - a code of the program's own, a result whose str() raises, and one whose
    text UTF-8 does not encode;
  - a session's input, output and summary, a session input that does not
    decrypt as UTF-8, a session code of the program's own, a
    session.config the store takes from a session input, globals whose
    handle raises at the readiness handshake, and a handler that raises a
    BaseException on its thread;
  - on a start that names a state registry, a payload outside the form
    (logged without its text and the parser's message) and one with an
    escape Python does not know (no warning written);
  - the uncaught-exception hooks the template installs.

The template runs over one order through tests/securelock_main.py's
run_main, whose store plays the trustedzone of the hand-over of suite 2; a
run whose payload is a script on a build that signs its own certificate
(_run), the identity key it derives held to the rule as the session's is. No
key of the hand-over (the seed, the PSK, Kf, Kb, the request digest key) is
written either, nor a digest of the payload, of the input or of the result,
of which one line tells the code and the length, and of the mark of the
program's start nothing but its block's number. The last tests read the
template and its modules: they write to stdout and stderr
only through the logging module and print() at the places KNOWN_PRINTS
names, and no comment holds a print or logging call."""
import ast
import hashlib
import json
import re
import sys
import threading
import tokenize
import warnings

import pytest

from tests.f_session_support import SRC
from tests.securelock_main import (CHALLENGE, CLOCK_BLOCK, CLOCK_HASH, KEY_TEXT, ORDER_ID, REQUEST_KEY, SL_SEED, captured,
                                   run_main)

PAYLOAD_MARK = "zq9PAYLOADsecret"
INPUT = "zq9INPUTsecret"
RESULT = "zq9RESULTsecret"
CODE = "zq9CODEsecret"
SESSION_INPUT = "zq9SESSIONinput"
SESSION_OUTPUT = "zq9OUTPUTsecret"
SECRETS = (PAYLOAD_MARK, INPUT, RESULT, CODE, SESSION_INPUT, SESSION_OUTPUT, CHALLENGE)


def _assert_nothing_of(run, secrets, what):
    for secret in secrets:
        assert secret not in run.text, f"{what}: {secret} is written"
    derived = tuple(line for key in getattr(run, "derived", ()) for line in key.decode("ascii").splitlines()
                    if not line.startswith("-----"))
    for line in KEY_TEXT + derived:
        assert line not in run.text, f"{what}: the identity key is written"


SESSION_CONFIG = {"order_id": ORDER_ID, "close_after_seconds": 1, "max_messages": 8}


def _run(monkeypatch, capsys, tmp_path, payload, input_data=INPUT, session=None, inputs=(), config_text=None):
    """run_main over one order of `payload` and `input_data`, with
    `session` (a session.config, or `config_text` as its plain text) a
    session whose inputs are `inputs`, on a build that signs its own
    certificate, where a payload runs as a script; the identity key it
    derives is recorded (run.derived)."""
    return run_main(monkeypatch, capsys, tmp_path, payload, input_data, session=session, inputs=inputs,
                    config_text=config_text, self_signing=True, watch_key=True)


def _result_line(code, text):
    return f"TASK RESULT: code {code}, {len(text.encode('utf-8'))} bytes"


def _secrets_of(run):
    """SECRETS, the keys of the run's hand-over, the request digest key among
    them, the digests of its payload and input and the hash of its clock."""
    keys = [run.keys.psk.hex(), SL_SEED.hex(), REQUEST_KEY.hex()]
    keys += [key.hex() for key in (run.keys.kf, run.keys.kb) if key]
    return SECRETS + tuple(keys) + run.checksums + (CLOCK_HASH,)


def test_a_plain_task_that_succeeds_writes_its_code_and_length_alone(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, f"'{PAYLOAD_MARK}'\necld.result('{RESULT}:' + ecld.input)\n")
    _assert_nothing_of(run, _secrets_of(run), "a SUCCESS")
    assert run.exit_code is None and run.code == "0"
    envelope = json.loads(run.result)
    assert envelope["data"] == f"{RESULT}:{INPUT}"
    assert (envelope["order_id"], envelope["challenge"]) == (ORDER_ID, CHALLENGE)
    assert _result_line(0, run.result) in run.messages
    assert "Finished the execution" in run.messages
    # Of the mark, the block's number alone.
    assert f"the program starts at block {CLOCK_BLOCK}" in run.messages
    # The harvest's line gives out the public key of the seed, once.
    assert run.messages.count(run.harvest_line) == 1


def test_a_payload_error_quoting_its_input_is_logged_by_class_and_stays_in_the_result(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path,
               f"'{PAYLOAD_MARK}'\nraise ValueError('the input ' + ecld.input + ' is refused')\n")
    _assert_nothing_of(run, _secrets_of(run), "an error quoting the input")
    assert run.code == "4"
    assert run.result.startswith(f"BASE_EXCEPTION: ValueError('the input {INPUT} is refused')\nTraceback")
    assert "BaseException in payload execution: ValueError" in run.messages
    assert _result_line(4, run.result) in run.messages


def test_a_system_exit_is_logged_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, f"'{PAYLOAD_MARK}'\nquit([ecld.input])\n")
    _assert_nothing_of(run, _secrets_of(run), "a SystemExit")
    assert run.code == "1"
    assert run.result.startswith(f"SYSTEM_ERROR: SystemExit(['{INPUT}'])\nTraceback")
    assert "SystemExit in payload execution: SystemExit" in run.messages


def test_a_system_error_is_logged_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path,
               f"'{PAYLOAD_MARK}'\nraise SystemError('native fault over ' + ecld.input)\n")
    _assert_nothing_of(run, _secrets_of(run), "a SystemError")
    assert run.code == "1"
    assert run.result.startswith(f"SYSTEM_ERROR: SystemError('native fault over {INPUT}')\nTraceback")
    assert "SystemError in payload execution: SystemError" in run.messages


RECOVERED = """'{mark}'
try:
    ecld.result('{result}')
except BaseException:
    raise SystemError('native fault over ' + ecld.input)
"""


def test_a_system_error_over_a_chained_result_is_logged_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, RECOVERED.format(mark=PAYLOAD_MARK, result=RESULT))
    _assert_nothing_of(run, _secrets_of(run), "a SystemError over a chained result")
    assert run.code == "0" and json.loads(run.result)["data"] == RESULT
    assert ("SystemError raised during result unwind; recovered task result from the chained "
            "result. Native error: SystemError") in run.messages


def test_a_code_of_the_program_s_own_is_the_program_s_failure_logged_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, f"'{PAYLOAD_MARK}'\nquit(['{CODE}', '{RESULT}'])\n")
    _assert_nothing_of(run, _secrets_of(run), "a code of the program's own")
    assert run.exit_code is None and run.code == "1"
    assert run.result.startswith(f"SYSTEM_ERROR: SystemExit(['{CODE}', '{RESULT}'])\nTraceback")
    assert "SystemExit in payload execution: SystemExit" in run.messages


OPAQUE = """'{mark}'
class _Opaque:
    def __str__(self):
        raise ValueError('{result}')
ecld.result(_Opaque())
"""


def test_a_result_whose_str_raises_is_the_program_s_failure_logged_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, OPAQUE.format(mark=PAYLOAD_MARK, result=RESULT))
    _assert_nothing_of(run, _secrets_of(run), "a result whose str() raises")
    assert run.exit_code is None and run.code == "4"
    assert run.result.startswith(f"BASE_EXCEPTION: ValueError('{RESULT}')\nTraceback")
    assert "BaseException in payload execution: ValueError" in run.messages
    assert _result_line(4, run.result) in run.messages


SESSION_PAYLOAD = f"""'{PAYLOAD_MARK}'
def _reply(data):
    return 'reply to ' + data + ': {SESSION_OUTPUT}'
ecld.on_input = _reply
"""


def test_a_session_writes_neither_its_input_its_output_nor_its_summary(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, SESSION_PAYLOAD, session=SESSION_CONFIG, inputs=[SESSION_INPUT])
    _assert_nothing_of(run, _secrets_of(run), "a session")
    output = json.loads(run.opened("session.output.0"))
    assert (output["ack"], output["code"], output["data"]) == (0, 0, f"reply to {SESSION_INPUT}: {SESSION_OUTPUT}")
    summary = json.loads(run.result)
    assert summary == {"session": "v1", "reason": "RUNNING_PERIOD_COMPLETE",
                       "seen": 1, "processed": 1, "emitted": 1, "unprocessed": []}
    assert run.result not in run.text and str(summary) not in run.text
    assert "session: finalizing" in run.messages
    assert _result_line(0, run.result) in run.messages


def test_a_session_input_that_does_not_decrypt_as_utf8_is_answered_under_7_and_writes_nothing_of_it(
        monkeypatch, capsys, tmp_path):
    plaintext = SESSION_INPUT.encode("utf-8") + b"\xc3\x28"
    with pytest.raises(UnicodeDecodeError) as refused:
        plaintext.decode("utf-8")
    run = _run(monkeypatch, capsys, tmp_path, SESSION_PAYLOAD, session=SESSION_CONFIG, inputs=[plaintext])
    _assert_nothing_of(run, _secrets_of(run) + (str(refused.value),), "an input that is not UTF-8")
    output = json.loads(run.opened("session.output.0"))
    assert (output["ack"], output["code"], output["data"]) == (0, 7, "INPUT DOES NOT DECRYPT TO UTF-8 TEXT")
    assert json.loads(run.result)["seen"] == 1


def test_a_session_code_of_the_program_s_own_is_its_failure_logged_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, f"'{PAYLOAD_MARK}'\nquit(['{CODE}', 'x'])\n", session=SESSION_CONFIG)
    _assert_nothing_of(run, _secrets_of(run), "a session code of the program's own")
    assert run.code == "1"
    assert run.result.startswith(f"SYSTEM_ERROR: SystemExit(['{CODE}', 'x'])\nTraceback")
    assert "SystemExit in payload execution: SystemExit" in run.messages


def test_a_session_config_taken_from_a_session_input_is_refused_and_nothing_of_it_logged(monkeypatch, capsys,
                                                                                       tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, SESSION_PAYLOAD, config_text=json.dumps({"order_id": SESSION_INPUT}))
    _assert_nothing_of(run, _secrets_of(run), "a session input as the session.config")
    assert (run.code, run.result) == ("20", "INVALID CONFIG SIGNATURE")
    assert "the config is not of its form" in run.messages


# A result str() gives as a text no UTF-8 holds: the text a KeyError gives of
# its argument, a lone surrogate in it.
NOT_TEXT = f"'{PAYLOAD_MARK}'\nraise KeyError('{RESULT}\\udce9')\n"


def test_a_result_that_is_not_text_is_logged_as_its_code_and_not_text(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, NOT_TEXT)
    _assert_nothing_of(run, _secrets_of(run), "a result that is not text")
    assert (run.code, run.result) == ("2", f"{RESULT}\\udce9")
    assert [m for m in run.messages if m.startswith("TASK RESULT")] == ["TASK RESULT: code 2, not text"]


@pytest.mark.parametrize("payload, options, code", [
    (f"'{PAYLOAD_MARK}'\necld.result('{RESULT}:' + ecld.input)\n", {}, "0"),
    (f"'{PAYLOAD_MARK}'\nraise ValueError('{RESULT}')\n", {}, "4"), (NOT_TEXT, {}, "2"),
    (SESSION_PAYLOAD, dict(session=SESSION_CONFIG, inputs=[SESSION_INPUT]), "0")],
    ids=["a success", "a failure", "a result that is not text", "a session"])
def test_no_line_holds_the_sha256_of_the_result_of_the_payload_or_of_the_input(monkeypatch, capsys, tmp_path, payload,
                                                                              options, code):
    run = _run(monkeypatch, capsys, tmp_path, payload, **options)
    assert run.code == code
    texts = {"the result": run.result, "the payload": payload, "the input": INPUT}
    if options:
        texts.update({"a session's input": SESSION_INPUT, "a session's output": run.opened("session.output.0")})
    for name, text in texts.items():
        assert hashlib.sha256(text.encode("utf-8")).hexdigest() not in run.text.lower(), name
    assert not [m for m in run.messages if "sha256" in m.lower() or "sha-256" in m.lower()]


RAISING_HANDLE = f"""'{PAYLOAD_MARK}'
class _Handle:
    def __getattribute__(self, name):
        raise LookupError('the input ' + ___etny_data_set___ + ' is refused')
ecld = _Handle()
"""


def test_a_readiness_handshake_over_globals_that_raise_is_logged_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, RAISING_HANDLE, session=dict(SESSION_CONFIG, close_after_seconds=0))
    _assert_nothing_of(run, _secrets_of(run), "a readiness handshake that fails")
    assert "session: could not publish readiness: LookupError" in run.messages
    assert json.loads(run.result)["reason"] == "RUNNING_PERIOD_COMPLETE"


THREAD_REFUSAL = f"""'{PAYLOAD_MARK}'
class _Refusal(BaseException):
    pass
def _reply(data):
    raise _Refusal('refused ' + data)
ecld.on_input = _reply
"""


def test_a_handler_raising_a_base_exception_on_its_thread_is_logged_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, THREAD_REFUSAL, session=SESSION_CONFIG, inputs=[SESSION_INPUT])
    _assert_nothing_of(run, _secrets_of(run), "a handler's BaseException")
    assert "BaseException in payload execution: _Refusal" in run.messages
    output = json.loads(run.opened("session.output.0"))
    assert output["code"] == 4 and output["data"].startswith(f"BASE_EXCEPTION: _Refusal('refused {SESSION_INPUT}')")


# A start that names a state registry, and its backend.
STATE_REGISTRY = {"ESR_CONTRACT_ADDRESS": "0x" + "e5" * 20}
HELLO = 'def hello(msg="World"):\n    return "Hello " + msg\n'


def test_a_refused_payload_is_logged_without_its_text_and_without_the_parser_s_message(monkeypatch, capsys, tmp_path):
    unparsed = f'hello("{PAYLOAD_MARK}"'
    with pytest.raises(SyntaxError) as parser:
        compile(unparsed, "<payload>", "exec")
    run = run_main(monkeypatch, capsys, tmp_path, unparsed, INPUT, environment=STATE_REGISTRY, backend=HELLO)
    _assert_nothing_of(run, _secrets_of(run), "a refused payload")
    assert run.code == "5" and parser.value.msg not in run.text
    assert [m for m in run.messages if m.startswith("payload refused")] == [
        "payload refused: it is not of the form this securelock takes"]


def test_a_payload_with_an_escape_python_does_not_know_writes_no_line_and_raises_no_warning(monkeypatch, capsys,
                                                                                          tmp_path):
    with warnings.catch_warnings(record=True) as raised:
        warnings.simplefilter("always")
        run = run_main(monkeypatch, capsys, tmp_path, f"hello('\\d {PAYLOAD_MARK}')", INPUT,
                       environment=STATE_REGISTRY, backend=HELLO)
    _assert_nothing_of(run, _secrets_of(run), "an escape Python does not know")
    assert run.code == "0" and json.loads(run.result)["data"] == f"Hello \\d {PAYLOAD_MARK}"
    assert [str(w.message) for w in raised] == [] and "escape" not in run.text


def test_the_uncaught_exception_hooks_log_the_class_alone(monkeypatch, capsys, tmp_path):
    _run(monkeypatch, capsys, tmp_path, f"'{PAYLOAD_MARK}'\necld.result('{RESULT}')\n")

    def raised(error):
        try:
            raise error
        except BaseException as caught:
            return caught

    main_error = raised(ValueError(f"the input {INPUT} is refused"))
    thread_error = raised(KeyError(SESSION_INPUT))
    thread_exit = raised(SystemExit(RESULT))
    thread = threading.current_thread()
    with captured(capsys) as hooks:
        sys.excepthook(type(main_error), main_error, main_error.__traceback__)
        threading.excepthook(threading.ExceptHookArgs(
            (type(thread_error), thread_error, thread_error.__traceback__, thread)))
        threading.excepthook(threading.ExceptHookArgs(
            (type(thread_exit), thread_exit, thread_exit.__traceback__, thread)))
    _assert_nothing_of(hooks, SECRETS, "the uncaught-exception hooks")
    assert hooks.messages == ["uncaught exception: ValueError", "uncaught exception in a thread: KeyError"]


def test_error_class_and_result_length(monkeypatch):
    monkeypatch.syspath_prepend(str(SRC))
    monkeypatch.delitem(sys.modules, "log_text", raising=False)
    import log_text

    class StateFault(Exception):
        pass

    class _Named(type):
        @property
        def __name__(cls):
            raise ValueError(INPUT)

    class _Opaque(metaclass=_Named):
        pass

    class _Text:
        def __str__(self):
            raise ValueError(RESULT)

    assert log_text.error_class(StateFault(INPUT)) == "StateFault"
    assert log_text.error_class(INPUT) == "str"
    assert log_text.error_class(None) == "NoneType"
    assert log_text.error_class(_Opaque()) == "unknown class"
    assert log_text.result_length(RESULT) == f"{len(RESULT)} bytes"
    assert log_text.result_length(chr(0xe9)) == "2 bytes"
    assert log_text.result_length(7) == "1 bytes" and log_text.result_length("") == "0 bytes"
    assert log_text.result_length(_Text()) == "not text"
    assert log_text.result_length("\ud800") == "not text"
    assert not hasattr(log_text, "hashlib"), "log_text makes no digest"


def _sources():
    return sorted(p for p in SRC.iterdir() if p.is_file() and p.suffix in (".py", ".tmpl"))


# The print() calls of the template and its modules, by file, in source
# order: SwiftStreamService's bucket listing and delete error.
KNOWN_PRINTS = {
    "swift_stream_service.py": [
        "print(f'[Error] Error occurred when deleting file: {error}!')",
        "print(bucket.name, bucket.creation_date)",
        "print('-> ', obj.object_name, obj.owner_name)",
    ],
}

# Calls that write to stdout or stderr other than through print() and the
# logging module's records, or that hand the logging module a traceback.
DIRECT_WRITES = {
    ("sys", "stdout"), ("sys", "stderr"), ("sys", "__stdout__"), ("sys", "__stderr__"),
    ("os", "write"), ("traceback", "print_exc"), ("traceback", "print_exception"),
    ("traceback", "print_stack"), ("traceback", "print_tb"), ("traceback", "print_last"),
    ("pprint", "pprint"), ("warnings", "warn"), ("logging", "exception"),
}


def test_the_template_and_its_modules_write_to_stdout_and_stderr_only_through_logging_and_known_prints():
    for path in _sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        prints, direct = [], []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in ("print", "pprint", "breakpoint"):
                    prints.append((node.lineno, node.col_offset, ast.unparse(node)))
                if any(k.arg in ("exc_info", "stack_info") for k in node.keywords):
                    direct.append(ast.unparse(node))
            if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                    and (node.value.id, node.attr) in DIRECT_WRITES):
                direct.append(ast.unparse(node))
        assert direct == [], path.name
        assert [text for _, _, text in sorted(prints)] == KNOWN_PRINTS.get(path.name, []), path.name


def test_a_logged_error_is_named_by_its_class_alone():
    """In every handler of the template and its modules, a logging call names
    the error it caught by its class (error_class, type(), __class__) and
    never formats the error itself: its message can quote the order's
    data."""
    quoted = []
    for path in _sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for handler in [n for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler) and n.name]:
            for call in [n for n in ast.walk(handler) if isinstance(n, ast.Call)]:
                func = call.func
                if not (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                        and func.value.id in ("logging", "logger", "log")):
                    continue
                for value in [n for arg in call.args for n in ast.walk(arg) if isinstance(n, ast.FormattedValue)]:
                    if isinstance(value.value, ast.Name) and value.value.id == handler.name:
                        quoted.append((path.name, call.lineno, ast.unparse(call)))
                for arg in call.args[1:]:
                    if isinstance(arg, ast.Name) and arg.id == handler.name:
                        quoted.append((path.name, call.lineno, ast.unparse(call)))
    assert quoted == []


COMMENTED_CALL = re.compile(
    r"^(print|pprint|breakpoint|logging\.\w+|logger\.\w+|log\.\w+|sys\.std(out|err)\.write|traceback\.print_\w+)\s*\(")


def test_no_comment_of_the_template_and_its_modules_holds_a_print_or_logging_call():
    for path in _sources():
        with open(path, "rb") as source:
            comments = [tok.string.lstrip("#").strip() for tok in tokenize.tokenize(source.readline)
                        if tok.type == tokenize.COMMENT]
        assert [c for c in comments if COMMENTED_CALL.match(c)] == [], path.name
