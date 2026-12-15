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

securelock.py.tmpl is rendered for a mainnet network with no
ValidatorRegistry, so it loads the key, the certificate and its suite-2 seed
from the session paths, which the test maps to files of its own, reads the
trustedzone's key set on the -unsafe road (K1 to K5), and is executed as
__main__ with stand-ins for web3 (the PoX and Image Registry answers of one
order, the trustedzone's key set among them), swift_stream_service
(esr_local's MemSwift, which plays the trustedzone of the hand-over of suite
2: it holds task.securelock sealed to the securelock's key, opens the ready
object the securelock writes and then seals the payload, the input and the
session's objects under Kf), exit() and time.sleep (capped at 0.02 s). The
securelock modules are loaded anew from src/. No key of the hand-over (the
seed, the PSK, Kf, Kb) is written either. The last tests read the template
and its modules: they write to stdout and stderr only through the logging
module and print() at the places KNOWN_PRINTS names, and no comment holds a
print or logging call."""
import ast
import builtins
import hashlib
import io
import json
import logging
import os
import re
import sys
import threading
import time
import tokenize
import types
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tests.f_session_support import SRC, load_modules

TEMPLATE = SRC / "securelock.py.tmpl"
BUCKET = "etny-suite-v3"
ORDER_ID = 4101
CHALLENGE = "k7p2x9qv4m1zr8t3hw6n"
SESSION_NAME = "etny-suite-securelock"
POX = "0x00000000000000000000000000000000000000A1"
CHAIN_ID = 8995
REGISTRY = "0x00000000000000000000000000000000000000B2"
OWNER = "0x" + "11" * 20
NODE = "0x" + "22" * 20
RENDERED = {
    "__NETWORK_TYPE__": "mainnet",
    "__BUCKET_NAME__": BUCKET,
    "__SECURELOCK_SESSION__": SESSION_NAME,
    "__SMART_CONTRACT_ADDRESS__": POX,
    "__IMAGE_REGISTRY_ADDRESS__": REGISTRY,
    "__VALIDATOR_REGISTRY_ADDRESS__": "",
    "__CHAIN_ID__": "8995",
    "__RPC_URL__": "http://rpc.invalid",
}
KEY_FILE = f"/private/{SESSION_NAME}/key.pem"
CERT_FILE = f"/app/{SESSION_NAME}/cert.pem"
SEED_FILE = f"/private/{SESSION_NAME}/SUITE2_KEY"
SL_SEED = hashlib.sha256(b"log confidentiality securelock seed").digest()
TZ_SEED = hashlib.sha256(b"log confidentiality trustedzone seed").digest()

PAYLOAD_MARK = "zq9PAYLOADsecret"
INPUT = "zq9INPUTsecret"
RESULT = "zq9RESULTsecret"
CODE = "zq9CODEsecret"
SESSION_INPUT = "zq9SESSIONinput"
SESSION_OUTPUT = "zq9OUTPUTsecret"
SECRETS = (PAYLOAD_MARK, INPUT, RESULT, CODE, SESSION_INPUT, SESSION_OUTPUT, CHALLENGE)


def _key_and_cert(name):
    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return key_pem, cert.public_bytes(serialization.Encoding.PEM)


SL_KEY, SL_CERT = _key_and_cert("SecureLock Enclave")
TZ_CERT = _key_and_cert("Trustedzone Enclave")[1]
# The base64 lines of the securelock's private key.
KEY_TEXT = tuple(line for line in SL_KEY.decode("ascii").splitlines() if not line.startswith("-----"))


def _bytes(value):
    return value.encode("utf-8") if isinstance(value, str) else value


def _web3_modules(answers):
    """web3 and web3.middleware: Web3(...).eth.contract(address=, abi=)
    answers the calls of `answers[address]` through caller()."""
    class _Contract:
        def __init__(self, functions):
            self._functions = functions

        def caller(self):
            return SimpleNamespace(**self._functions)

    class Web3:
        class HTTPProvider:
            def __init__(self, url):
                self.url = url

        def __init__(self, provider):
            self.middleware_onion = SimpleNamespace(inject=lambda *a, **k: None)
            self.eth = SimpleNamespace(contract=lambda address, abi: _Contract(answers[address]))

    web3 = types.ModuleType("web3")
    middleware = types.ModuleType("web3.middleware")
    middleware.ExtraDataToPOAMiddleware = object()
    web3.Web3 = Web3
    web3.middleware = middleware
    return web3, middleware


class _Records(logging.Handler):
    """Every record the logging module hands the root logger: its message,
    and its formatted text with the record's msg and args."""

    def __init__(self):
        super().__init__(logging.DEBUG)
        self.messages = []
        self.texts = []

    def emit(self, record):
        self.messages.append(record.getMessage())
        self.texts.append(f"{logging.Formatter().format(record)} {record.msg!r} {record.args!r}")


@contextmanager
def _captured(capsys):
    """stdout, stderr and the logging module while the block runs, at any
    level; yields the namespace that holds them after the block."""
    capsys.readouterr()
    records = _Records()
    root = logging.getLogger()
    level = root.level
    root.addHandler(records)
    root.setLevel(logging.DEBUG)
    out = SimpleNamespace()
    try:
        yield out
    finally:
        root.removeHandler(records)
        root.setLevel(level)
        written = capsys.readouterr()
        out.messages = records.messages
        out.text = "\n".join([written.out, written.err, *records.texts])


def _assert_nothing_of(run, secrets, what):
    for secret in secrets:
        assert secret not in run.text, f"{what}: {secret} is written"
    for line in KEY_TEXT:
        assert line not in run.text, f"{what}: the identity key is written"


SESSION_CONFIG = {"order_id": ORDER_ID, "close_after_seconds": 1.0, "input_cutoff_seconds": 1.0, "max_messages": 8}


def _run(monkeypatch, capsys, tmp_path, payload, input_data=INPUT, session=None, inputs=(), config_text=None):
    """The template's securelock run as __main__ over one order: `payload`
    and `input_data` sealed under Kf as the trustedzone hands them over once
    the securelock's ready object opened, the order's metadata their
    checksums; with `session` (a session.config, or `config_text` as its
    plain text) a session whose inputs are `inputs` (text, or bytes sealed
    as they are). Returns what was written (text, and messages: the logging
    module's), the exit code, the keys of the hand-over, and the result and
    code as the trustedzone opens them under Kb."""
    mods = load_modules(monkeypatch)
    kem, handover, key_set = mods["suite2_kem"].KEM, mods["suite2_handover"], mods["suite2_key_set"]
    _, sl_public = kem.key_pair(SL_SEED)
    tz_private, tz_public = kem.key_pair(TZ_SEED)
    for name in ("models", "log_text"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.setattr(mods["etny_session_exec"], "TICK_SECONDS", 0.02)
    monkeypatch.setattr(mods["securelock_probe"], "HEARTBEAT_PERIOD_SECONDS", 0.02)
    monkeypatch.setattr(mods["securelock_probe"], "IDLE_TAIL_SECONDS", 0.04)
    real_sleep = time.sleep
    monkeypatch.setattr(time, "sleep", lambda seconds: real_sleep(min(seconds, 0.02)))
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)
    monkeypatch.setattr(threading, "excepthook", threading.excepthook)
    for name in ("ESR_CONTRACT_ADDRESS", "ECAS_CAS_QUOTE", "ECAS_ATTEST_SESSION", "ECAS_ENCLAVE_NONCE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ETNY_ORDER_ID", str(ORDER_ID))

    sha = lambda text: hashlib.sha256(_bytes(text)).hexdigest()
    task_text = json.dumps({"order_id": ORDER_ID, "challenge": CHALLENGE, "caller": OWNER, "handover": 3},
                           separators=(",", ":"))
    task, task_context = handover.seal_envelope(sl_public, handover.KIND_TASK, 1, ORDER_ID, task_text.encode("utf-8"),
                                                CHAIN_ID, POX)
    psk = mods["suite2_hpke"].export(task_context, handover.PSK_LABEL, handover.PSK_BYTES)
    psk_id = handover.HANDOVER_LABEL + hashlib.sha256(task).digest()
    keys = SimpleNamespace(kb=None, kf=None, psk=psk)
    forward = []
    if session is not None or config_text is not None:
        forward.append(("session.config.securelock", config_text if config_text is not None else json.dumps(session)))
    forward += [(f"session.input.{seq}.securelock", data) for seq, data in enumerate(inputs)]
    forward += [("payload.securelock", payload), ("input.securelock", input_data)]

    class _Trustedzone(mods["esr_local"].MemSwift):
        """The store, and the trustedzone's end of the hand-over: once the
        ready object is written it opens it and seals the forward objects
        under Kf."""

        def put_file_content(self, bucket, object_name, prefix, io_obj):
            answer = super().put_file_content(bucket, object_name, prefix, io_obj)
            if object_name == "securelock.ready":
                _, context = handover.open_envelope(io_obj.getvalue(), handover.KIND_READY, ORDER_ID, tz_private,
                                                    CHAIN_ID, POX, psk, psk_id)
                keys.kf = mods["suite2_hpke"].export(context, handover.FORWARD_LABEL, 32)
                keys.kb = mods["suite2_hpke"].export(context, handover.BACK_LABEL, 32)
                for counter, (name, plaintext) in enumerate(forward):
                    self._store[f"{BUCKET}/{name}"] = handover.seal_object(keys.kf, handover.FORWARD, name, counter,
                                                                           _bytes(plaintext))
            return answer

    store = _Trustedzone()
    store._store[f"{BUCKET}/.env"] = b"ETNY_ORDER_ID=%d\n" % ORDER_ID
    store._store[f"{BUCKET}/task.securelock"] = task

    answers = {
        POX: {
            "_getOrder": lambda order_id: [OWNER, NODE, 7, 9, 1],
            "_getDORequestMetadata": lambda do_req: [
                OWNER, "v3:QmSecurelock:etny-suite-trustedzone:0:0:0x42",
                f"v3:QmPayload:{sha(payload)}", f"v3:QmInput:{sha(input_data)}", NODE],
        },
        REGISTRY: {
            "getLatestTrustedZoneImageCertPublicKey":
                lambda name, version: ("QmTrustedzone", TZ_CERT.decode("ascii"), "QmCompose"),
            "trustedZoneImageKeySet": lambda image_hash, suite: key_set.build_value(tz_public, 1),
        },
    }
    web3, middleware = _web3_modules(answers)
    swift = types.ModuleType("swift_stream_service")
    swift.SwiftStreamService = lambda *args, **kwargs: store
    for name, module in (("web3", web3), ("web3.middleware", middleware), ("swift_stream_service", swift)):
        monkeypatch.setitem(sys.modules, name, module)

    files = {KEY_FILE: tmp_path / "key.pem", CERT_FILE: tmp_path / "cert.pem", SEED_FILE: tmp_path / "SUITE2_KEY"}
    files[KEY_FILE].write_bytes(SL_KEY)
    files[CERT_FILE].write_bytes(SL_CERT)
    files[SEED_FILE].write_bytes(SL_SEED.hex().encode("ascii"))
    real_exists = os.path.exists
    monkeypatch.setattr(os.path, "exists", lambda path: path in files or real_exists(path))

    def open_mapped(path, *args, **kwargs):
        return builtins.open(files.get(path, path), *args, **kwargs)

    def exit_with(code=None):
        raise SystemExit(code)

    source = TEMPLATE.read_text(encoding="utf-8")
    for token, value in RENDERED.items():
        source = source.replace(token, value)
    assert not re.search(r"__[A-Z][A-Z0-9_]*__", source), "every token of the template is rendered"
    namespace = {"__name__": "__main__", "__file__": str(SRC / "securelock.py"),
                 "__builtins__": builtins, "open": open_mapped, "exit": exit_with}
    with _captured(capsys) as run:
        try:
            exec(compile(source, str(TEMPLATE), "exec"), namespace)
            run.exit_code = None
        except SystemExit as stop:
            run.exit_code = stop.code
    run.store = store
    run.keys = keys
    run.harvest_line = key_set.harvest_line(sl_public)
    stored = lambda name: store._store.get(f"{BUCKET}/{name}")
    run.opened = lambda name: handover.open_object(stored(name), keys.kb, handover.BACK, name)[0].decode("utf-8")
    run.result = run.opened("result.trustedzone") if stored("result.trustedzone") else None
    run.code = run.opened("result_code.trustedzone") if stored("result_code.trustedzone") else None
    return run


def _result_line(code, text):
    data = text.encode("utf-8")
    return f"TASK RESULT: code {code}, {len(data)} bytes, sha256 {hashlib.sha256(data).hexdigest()}"


def _secrets_of(run):
    keys = [run.keys.psk.hex(), SL_SEED.hex()] + [key.hex() for key in (run.keys.kf, run.keys.kb) if key]
    return SECRETS + tuple(keys)


def test_a_plain_task_that_succeeds_writes_its_code_length_and_sha256_alone(monkeypatch, capsys, tmp_path):
    run = _run(monkeypatch, capsys, tmp_path, f"'{PAYLOAD_MARK}'\necld.result('{RESULT}:' + ecld.input)\n")
    _assert_nothing_of(run, _secrets_of(run), "a SUCCESS")
    assert run.exit_code is None and run.code == "0"
    envelope = json.loads(run.result)
    assert envelope["data"] == f"{RESULT}:{INPUT}"
    assert (envelope["order_id"], envelope["challenge"]) == (ORDER_ID, CHALLENGE)
    assert _result_line(0, run.result) in run.messages
    assert "Finished the execution" in run.messages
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
    with _captured(capsys) as hooks:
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
