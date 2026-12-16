"""What the pynithy securelock writes to its stdout and stderr, which the
node's container log keeps and the operator reads, and what it hands the
logging module. The data owner's payload, input and result reach this
enclave encrypted and leave it encrypted for the trustedzone and the data
owner; none of them, nothing of a session's inputs, outputs and summary,
no key and no challenge is written there. Each run below captures stdout and
stderr (capsys) and every record the logging module receives, at any level,
while the template's securelock runs as its __main__ block:

  - a plain task that succeeds;
  - a payload that raises an error quoting its input, a SystemExit without
    [code, data], and a SystemError without and with a chained SystemExit;
  - the top-level error handler: a payload's code that is not an integer,
    and a result str() refuses, whose failure report fails as well;
  - a session's input, output and summary, a session input that does not
    decrypt as UTF-8, a session code that is not an integer, a
    session.config the store takes from a session input, globals whose
    handle raises at the readiness handshake, and a handler that raises a
    BaseException on its thread;
  - the uncaught-exception hooks the template installs.

The template runs over one order through tests/securelock_main.py's
run_main, whose store plays the trustedzone of the hand-over of suite 2. No
key of the hand-over (the seed, the PSK, Kf, Kb) is written either, and of
the mark of the program's start nothing but its block's number. The last
tests read the template and its modules: they write to stdout and stderr
only through the logging module and print() at the places KNOWN_PRINTS
names, and no comment holds a print or logging call."""
import ast
import hashlib
import json
import re
import sys
import threading
import tokenize

import pytest

from tests.f_session_support import SRC
from tests.securelock_main import CHALLENGE, CLOCK_BLOCK, CLOCK_HASH, KEY_TEXT, ORDER_ID, SL_SEED, captured, run_main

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
    for line in KEY_TEXT:
        assert line not in run.text, f"{what}: the identity key is written"


SESSION_CONFIG = {"order_id": ORDER_ID, "close_after_seconds": 1.0, "input_cutoff_seconds": 1.0, "max_messages": 8}


def _run(monkeypatch, capsys, tmp_path, payload, input_data=INPUT, session=None, inputs=(), config_text=None):
    """run_main over one order of `payload` and `input_data`, with
    `session` (a session.config, or `config_text` as its plain text) a
    session whose inputs are `inputs`."""
    return run_main(monkeypatch, capsys, tmp_path, payload, input_data, session=session, inputs=inputs,
                    config_text=config_text)


def _result_line(code, text):
    data = text.encode("utf-8")
    return f"TASK RESULT: code {code}, {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}"


def _secrets_of(run):
    """SECRETS, the keys of the run's hand-over and the hash of its clock."""
    keys = [run.keys.psk.hex(), SL_SEED.hex()] + [key.hex() for key in (run.keys.kf, run.keys.kb) if key]
    return SECRETS + tuple(keys) + (CLOCK_HASH,)


def test_a_plain_task_that_succeeds_writes_its_code_length_and_sha256_alone(monkeypatch, capsys, tmp_path):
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


def test_a_system_exit_without_code_and_data_is_logged_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, f"'{PAYLOAD_MARK}'\nquit([ecld.input])\n")
    _assert_nothing_of(run, _secrets_of(run), "a SystemExit without [code, data]")
    assert run.code == "1"
    assert run.result.startswith(f"SYSTEM_ERROR: SystemExit(['{INPUT}'])\nTraceback")
    assert "SystemExit without a [code, data] result payload: SystemExit" in run.messages


def test_a_system_error_is_logged_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path,
               f"'{PAYLOAD_MARK}'\nraise SystemError('native fault over ' + ecld.input)\n")
    _assert_nothing_of(run, _secrets_of(run), "a SystemError")
    assert run.code == "1"
    assert run.result.startswith(f"SYSTEM_ERROR: SystemError('native fault over {INPUT}')\nTraceback")
    assert "SystemError in payload execution: SystemError" in run.messages


RECOVERED = """'{mark}'
try:
    quit([{code}, '{result}'])
except SystemExit:
    raise SystemError('native fault over ' + ecld.input)
"""


def test_a_system_error_over_a_chained_result_is_logged_by_class_without_the_code(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, RECOVERED.format(mark=PAYLOAD_MARK, code=0, result=RESULT))
    _assert_nothing_of(run, _secrets_of(run), "a SystemError over a chained SystemExit")
    assert (run.code, run.result) == ("0", RESULT)
    assert ("SystemError raised during result unwind; recovered task result from chained "
            "SystemExit. Native error: SystemError") in run.messages


def test_a_chained_code_that_is_not_an_integer_is_logged_neither_by_the_recovery_nor_by_the_top_level_handler(
        monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, RECOVERED.format(mark=PAYLOAD_MARK, code=f"'{CODE}'", result=RESULT))
    _assert_nothing_of(run, _secrets_of(run), "a chained code that is not an integer")
    assert run.exit_code == 1 and run.code == "1"
    assert run.result == f"ENCLAVE ERROR: invalid literal for int() with base 10: '{CODE}'"
    assert ("SystemError raised during result unwind; recovered task result from chained "
            "SystemExit. Native error: SystemError") in run.messages
    assert "Error: ValueError" in run.messages


def test_the_top_level_handler_logs_a_code_that_is_not_an_integer_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, f"'{PAYLOAD_MARK}'\nquit(['{CODE}', '{RESULT}'])\n")
    _assert_nothing_of(run, _secrets_of(run), "a code that is not an integer")
    assert run.exit_code == 1 and run.code == "1"
    assert run.result == f"ENCLAVE ERROR: invalid literal for int() with base 10: '{CODE}'"
    assert "Error: ValueError" in run.messages
    assert "failure reported (task_code=1)" in run.messages


OPAQUE = """'{mark}'
class _Opaque:
    def __str__(self):
        raise ValueError('{result}')
quit([0, _Opaque()])
"""


def test_a_result_str_refuses_is_logged_as_not_text_and_its_errors_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, OPAQUE.format(mark=PAYLOAD_MARK, result=RESULT))
    _assert_nothing_of(run, _secrets_of(run), "a result str() refuses")
    assert run.exit_code == 1 and run.result is None
    assert "TASK RESULT: code 0, not text" in run.messages
    assert "Error: ValueError" in run.messages
    assert "could not report the failure result: ValueError" in run.messages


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


def test_a_session_input_that_does_not_decrypt_as_utf8_is_logged_by_class(monkeypatch, capsys, tmp_path):
    plaintext = SESSION_INPUT.encode("utf-8") + b"\xc3\x28"
    with pytest.raises(UnicodeDecodeError) as refused:
        plaintext.decode("utf-8")
    config = dict(SESSION_CONFIG, close_after_seconds=0.3, input_cutoff_seconds=0.3)
    run = _run(monkeypatch, capsys, tmp_path, SESSION_PAYLOAD, session=config, inputs=[plaintext])
    _assert_nothing_of(run, _secrets_of(run) + (str(refused.value),), "an input that is not UTF-8")
    assert "session: input 0 failed verification: UnicodeDecodeError" in run.messages
    assert json.loads(run.result)["seen"] == 0


def test_a_session_code_that_is_not_an_integer_is_logged_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, f"'{PAYLOAD_MARK}'\nquit(['{CODE}', 'x'])\n", session=SESSION_CONFIG)
    _assert_nothing_of(run, _secrets_of(run), "a session code that is not an integer")
    assert run.code == "1"
    assert run.result == f"SESSION EXECUTOR ERROR: invalid literal for int() with base 10: '{CODE}'"
    assert "session executor failed: ValueError" in run.messages


def test_a_session_config_taken_from_a_session_input_is_logged_by_class(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, SESSION_PAYLOAD, config_text=json.dumps({"order_id": SESSION_INPUT}))
    _assert_nothing_of(run, _secrets_of(run), "a session input as the session.config")
    assert run.code == "1"
    assert run.result == f"SESSION EXECUTOR ERROR: invalid literal for int() with base 10: '{SESSION_INPUT}'"
    assert "session executor failed: ValueError" in run.messages


RAISING_HANDLE = f"""'{PAYLOAD_MARK}'
class _Handle:
    def __getattribute__(self, name):
        raise LookupError('the input ' + ___etny_data_set___ + ' is refused')
ecld = _Handle()
"""


def test_a_readiness_handshake_over_globals_that_raise_is_logged_by_class(monkeypatch, capsys, tmp_path):
    config = dict(SESSION_CONFIG, close_after_seconds=0.3, input_cutoff_seconds=0.3)
    run = _run(monkeypatch, capsys, tmp_path, RAISING_HANDLE, session=config)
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
    assert "uncaught exception in a thread: _Refusal" in run.messages
    assert json.loads(run.opened("session.output.0"))["data"] == "SESSION HANDLER LOST"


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


def test_error_class_and_result_digest(monkeypatch):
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
    sha = lambda data: hashlib.sha256(data).hexdigest()
    assert log_text.result_digest(RESULT) == f"{len(RESULT)} bytes, sha256 {sha(RESULT.encode())}"
    assert log_text.result_digest(chr(0xe9)) == f"2 bytes, sha256 {sha(chr(0xe9).encode('utf-8'))}"
    assert log_text.result_digest(7) == f"1 bytes, sha256 {sha(b'7')}"
    assert log_text.result_digest(_Text()) == "not text"
    assert log_text.result_digest("\ud800") == "not text"


def _sources():
    return sorted(p for p in SRC.iterdir() if p.is_file() and p.suffix in (".py", ".tmpl"))


# The print() calls of the template and its modules, by file, in source
# order: etny_exec's names of the payload's globals before the payload runs
# (the securelock's functions and the serverless backend's), the local test
# API of ecld-test (local_api, which the securelock does not import), and
# SwiftStreamService's bucket listing and delete error.
KNOWN_PRINTS = {
    "etny_exec.py": [
        "print('Globals keys:', list(globals.keys()))",
        "print('Locals keys:', list(locals.keys()))",
        "print('execve in globals:', 'execve' in globals)",
        "print('execve in locals:', 'execve' in locals)",
    ],
    "local_api.py": [
        "print(f'[local-api] ESR emulation unavailable: {e}')",
        "print(f'[local-api] {self.address_string()} {fmt % args}')",
        "print(f\"[local-api] backend functions: {(funcs if funcs else 'none (stock-enclave mode)')}\")",
        "print(f'[local-api] ESR emulation: ON (in-process, no chain)' + (f'  enclave wallet {wallet}' if wallet else ''))",
        "print(f'[local-api] task caller: {caller_note}')",
        "print('[local-api] ESR state persists in .ecld-esr-local.*.json')",
        "print(f'[local-api] listening on http://{host}:{port}  (POST /v1/task, GET /v1/health)')",
    ],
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


COMMENTED_CALL = re.compile(
    r"^(print|pprint|breakpoint|logging\.\w+|logger\.\w+|log\.\w+|sys\.std(out|err)\.write|traceback\.print_\w+)\s*\(")


def test_no_comment_of_the_template_and_its_modules_holds_a_print_or_logging_call():
    for path in _sources():
        with open(path, "rb") as source:
            comments = [tok.string.lstrip("#").strip() for tok in tokenize.tokenize(source.readline)
                        if tok.type == tokenize.COMMENT]
        assert [c for c in comments if COMMENTED_CALL.match(c)] == [], path.name
