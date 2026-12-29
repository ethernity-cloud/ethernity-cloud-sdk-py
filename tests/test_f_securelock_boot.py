"""The securelock template's wiring of WS-F (PHASE-D-PLAN.md F.1, F.3) and of
the hand-over of suite 2 (spec handover.json), read from securelock.py.tmpl
itself (the template does not import outside an enclave build): the boot
order (metadata, task.securelock and the trustedzone's key set before the
payload wait, the probe started before it), the transfer exit after the
idle tail without a result, the tail after _report_failure, the ready
object sealed to the trustedzone's key under the PSK with Kf and Kb kept,
the back objects written under Kb and a refused put raising, the forward
objects read under Kf and one that does not open refused, the payload and
the input held to their digests under the request digest key
task.securelock carries, that key zeroed at the end of the check, no result
written before the ready object, and no object of the pre-quantum
hand-over read or written; task.securelock of the file answered by the
whole securelock, whose payload and input run. The mark of the program's start (spec
handover.json clock, started): mark_start seals the clock's bytes once under
Kb at counter 0 (the file's objects and its first beforeMark pair through
that path), puts them until the store takes them, again every second with
the same bytes, reads a clock the store does not answer again every second
and ends a clock absent, not opening or outside its form under CLOCK_END
with nothing sealed; execute calls it after the state registry and before
the busy flag and the program; the waits have no end of their own. The
order's request on the release's PoX (load_order_metadata, request_strings):
the strings of the one DORequestData log of the request in the block
getDORequestStamp names, the data owner the order's, over a PoX that holds
no _getDORequestMetadata; a block with no such log or two, and a read that
reverts, are no answer and are read again, each read at a block not below
the first answer's."""
import ast
import hashlib
import importlib
import io
import json
import logging
import sys
import threading
import traceback
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.f_session_support import pieces_of
from tests.securelock_main import REQUEST_KEY, checksum, handover_vector, run_main

SRC = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py" / "commands" / "pynithy" / "build" / "securelock" / "src"
TEMPLATE = SRC / "securelock.py.tmpl"


def _tree():
    return ast.parse(TEMPLATE.read_text(encoding="utf-8"))


def _class():
    return next(n for n in _tree().body if isinstance(n, ast.ClassDef) and n.name == "EtnySecureLock")


def _method(name):
    return next(n for n in _class().body if isinstance(n, ast.FunctionDef) and n.name == name)


def _main_body():
    guard = next(n for n in _tree().body if isinstance(n, ast.If)
                 and isinstance(n.test, ast.Compare) and getattr(n.test.left, "id", "") == "__name__")
    return guard.body


def _calls(nodes, receiver):
    """Attribute names called on `receiver` under `nodes`, in source order."""
    names = []
    for node in nodes:
        for call in ast.walk(node):
            if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and getattr(call.func.value, "id", "") == receiver):
                names.append((call.lineno, call.func.attr))
    return [name for _, name in sorted(names)]


def _compile(methods, stub_methods=(), namespace=None):
    """EtnySecureLock with only `methods` of the template and `stub_methods`
    (source text), compiled so private names mangle as in the template."""
    body = [n for n in _class().body if isinstance(n, ast.FunctionDef) and n.name in methods]
    assert len(body) == len(methods)
    for src in stub_methods:
        body.extend(ast.parse(src).body)
    module = ast.Module(body=[ast.ClassDef(name="EtnySecureLock", bases=[], keywords=[], body=body,
                                           decorator_list=[], type_params=[])], type_ignores=[])
    ns = {"io": io, "logging": logging, **(namespace or {})}
    exec(compile(ast.fix_missing_locations(module), str(TEMPLATE), "exec"), ns)
    return ns["EtnySecureLock"]


def test_the_boot_order_puts_the_binding_and_the_probe_before_the_payload_wait():
    calls = _calls(_main_body(), "app")
    order = ["prepare_task", "start_probe", "wait_for_payload_and_input", "validate_client_payload",
             "execute", "save_result"]
    positions = [calls.index(name) for name in order]
    assert positions == sorted(positions)
    # The tail after the result on the normal path, and once on the transfer path.
    assert calls.count("end_probe") == 2
    assert calls.index("save_result") < len(calls) - 1 - calls[::-1].index("end_probe")
    prepare = _calls(_method("prepare_task").body, "self")
    assert prepare == ["load_order_metadata", "wait_for_trustedzone", "__open_task", "__read_trustedzone_key"]
    assert "NAMES.task" in ast.unparse(_method("prepare_task"))
    assert "get_do_request_metadata" not in _calls(_method("validate_client_payload").body, "self")
    start = ast.unparse(_method("start_probe"))
    assert "securelock_probe.SecurelockProbe" in start
    # The probe is kept only once start() wrote the ready object.
    assert start.index("probe.start()") < start.index("self.probe = probe")


def test_the_template_holds_no_object_of_the_pre_quantum_hand_over():
    source = TEMPLATE.read_text(encoding="utf-8")
    for gone in ("etny_crypto", "caller.securelock", ".sig'", '.sig"', "encrypt_file_and_push_to_swifstream",
                 "get_and_verify_trustedzone_object", "signed_prefix"):
        assert gone not in source, gone
    assert not (SRC / "etny_crypto.py").exists()


def test_the_transfer_exits_after_the_tail_without_a_result():
    main = _main_body()
    transfer = next(n for node in main for n in ast.walk(node) if isinstance(n, ast.If)
                    and ast.unparse(n.test) == "app.transferred")
    assert _calls(transfer.body, "app") == ["end_probe"]
    assert "os._exit(0)" in ast.unparse(transfer.body[-1])
    assert "save_result" not in ast.unparse(transfer)
    execute = ast.unparse(_method("execute"))
    assert "if task_result is None:" in execute and "self.transferred = True" in execute
    assert "self.probe.busy_start(securelock_probe.PHASE_TASK)" in execute and "self.probe.idle()" in execute


def test_report_failure_ends_with_the_idle_tail():
    report = next(n for n in _tree().body if isinstance(n, ast.FunctionDef) and n.name == "_report_failure")
    calls = _calls(report.body, "app")
    assert calls.index("save_result") < calls.index("end_probe")


class _StoreError(Exception):
    """An error the store answers, with its S3 code."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


class _Swift:
    """A store whose puts are taken where `ok` (else refused) and whose
    reads answer `store` and NoSuchKey for any other object."""

    def __init__(self, ok, store=None):
        self.ok = ok
        self.puts = []
        self.store = store or {}

    def create_bucket(self, bucket):
        return True, ""

    def put_file_content(self, bucket, name, prefix, data):
        self.puts.append(name)
        if not self.ok:
            return False, f"{name} refused"
        self.store[name] = data.getvalue()
        return True, ""

    def get_file_content_bytes(self, bucket, name):
        return (True, self.store[name]) if name in self.store else (False, _StoreError("NoSuchKey"))

    def read_object(self, bucket, name, take):
        """The read's answer as SwiftStreamService.read_object gives it: the
        bytes get_file_content_bytes answers handed to `take` in their pieces
        (pieces_of), their length stated."""
        status, data = self.get_file_content_bytes(bucket, name)
        return (True, take(len(data), pieces_of(data))) if status is True else (status, data)


class _Time:
    """time as the template and answered use it: sleep moves the clock of
    the test, never the process's, and each duration asked is kept."""

    def __init__(self):
        self.sleeps = []

    def sleep(self, seconds):
        self.sleeps.append(seconds)


@pytest.fixture
def s2(monkeypatch):
    """The securelock's suite-2 modules and answered loaded anew, answered's
    sleeps kept in `clock` (a _Time)."""
    monkeypatch.syspath_prepend(str(SRC))
    names = ("suite2_key_set", "suite2_kem", "suite2_hpke", "suite2_handover", "task_digest", "log_text", "answered",
             "etny_exec")
    for name in names:
        monkeypatch.delitem(sys.modules, name, raising=False)
    modules = SimpleNamespace(**{name: importlib.import_module(name) for name in names})
    modules.clock = _Time()
    monkeypatch.setattr(modules.answered, "time", modules.clock)
    return modules


METHODS = ["write_ready", "read_trustedzone_bytes", "forward_bytes", "push_to_trustedzone", "__back",
           "save_result", "__get_file_bytes", "__held_bytes", "__put"]


def _app(s2, swift, **fields):
    cls = _compile(METHODS, namespace={"suite2_handover": s2.suite2_handover, "NAMES": s2.suite2_handover.NAMES,
                                       "answered": s2.answered, "text_bytes": s2.etny_exec.text_bytes})
    app = cls.__new__(cls)
    app.etny_bucket = "b"
    app.swift_stream_service = swift
    app.directions = None
    app.sealed_back, app.taken_back, app.back_lock = {}, set(), threading.RLock()
    for name, value in fields.items():
        setattr(app, name, value)
    return app


def test_the_ready_object_is_sealed_to_the_trustedzone_s_key_under_the_psk_and_gives_kf_and_kb(s2):
    h = s2.suite2_handover
    tz_private, tz_public = s2.suite2_kem.KEM.key_pair(bytes(range(32)))
    psk, psk_id = bytes(range(48)), h.HANDOVER_LABEL + bytes(32)
    pox = "0x5fc8d32690cc91d4c39d9d3abcbd16989f875707"
    swift = _Swift(ok=True)
    app = _app(s2, swift, trustedzone_key=tz_public, trustedzone_key_version=3, order_id=4101, psk=psk,
               psk_id=psk_id, chain_id=31337, smart_contract_address=pox)
    plaintext = '{"order_id":4101,"key":"' + "ab" * 32 + '","seq0":1}'
    app.write_ready(plaintext)
    assert swift.puts == ["securelock.ready"] and (app.psk, app.psk_id) == (None, None)
    envelope = swift.store["securelock.ready"]
    assert envelope[11:13] == b"\x01\x06" and int.from_bytes(envelope[13:17], "big") == 3
    opened, context = h.open_envelope(envelope, h.KIND_READY, 4101, tz_private, 31337, pox, psk, psk_id)
    assert opened == plaintext.encode("utf-8")
    kf = s2.suite2_hpke.export(context, h.FORWARD_LABEL, 32)
    kb = s2.suite2_hpke.export(context, h.BACK_LABEL, 32)
    swift.store["payload.securelock"] = h.seal_object(kf, h.FORWARD, "payload.securelock", 0, b"print(1)")
    assert app.read_trustedzone_bytes("payload.securelock") == b"print(1)"
    app.push_to_trustedzone("Hello, World!", "result.trustedzone")
    assert h.open_object(swift.store["result.trustedzone"], kb, h.BACK, "result.trustedzone") == (b"Hello, World!", 0)


def test_back_objects_are_written_under_kb(s2):
    h = s2.suite2_handover
    kf, kb = bytes(32), bytes(range(32))
    swift = _Swift(ok=True)
    app = _app(s2, swift, directions=h.Directions(kf, kb), task_result="done", task_code=0)
    app.save_result()
    assert swift.puts == ["result.trustedzone", "result_code.trustedzone"]
    assert h.open_object(swift.store["result.trustedzone"], kb, h.BACK, "result.trustedzone") == (b"done", 0)
    assert h.open_object(swift.store["result_code.trustedzone"], kb, h.BACK, "result_code.trustedzone") == (b"0", 1)


def test_no_result_is_written_before_the_ready_object(s2):
    swift = _Swift(ok=True)
    app = _app(s2, swift, task_result="done", task_code=0)
    with pytest.raises(RuntimeError, match="no back key"):
        app.save_result()
    assert swift.puts == []


def test_a_forward_object_that_does_not_open_is_refused_and_one_is_taken_once(s2):
    h = s2.suite2_handover
    kf = bytes(range(32))
    sealed = h.seal_object(kf, h.FORWARD, "session.input.0.securelock", 4, b'{"question":1}')
    swift = _Swift(ok=True, store={"session.input.0.securelock": sealed[:-1] + bytes([sealed[-1] ^ 1]),
                                   "session.control.securelock": h.seal_object(kf, h.FORWARD,
                                                                              "session.control.securelock", 5,
                                                                              b"close")})
    app = _app(s2, swift, directions=h.Directions(kf, bytes(32)))
    with pytest.raises(h.ObjectRefused, match=r"does not open \(aead\)"):
        app.forward_bytes("session.input.0.securelock")
    swift.store["session.input.0.securelock"] = sealed
    assert json.loads(app.forward_bytes("session.input.0.securelock"))["question"] == 1
    with pytest.raises(h.ObjectRefused, match=r"\(counter\)"):
        app.forward_bytes("session.input.0.securelock")
    with pytest.raises(h.ObjectRefused, match=r"\(name\)"):
        swift.store["session.config.securelock"] = sealed
        app.forward_bytes("session.config.securelock")
    assert app.forward_bytes("session.control.securelock") == b"close"
    assert app.forward_bytes("session.input.1.securelock") is None, "an object the store holds none of"


class _Chain:
    """The reads __read_trustedzone_key makes: the Image Registry's newest
    certified entry of a trustedzone name, its key set and session name, the
    ValidatorRegistry's keyStore() and the key store's identityKey; each
    call kept in `calls`."""

    def __init__(self, value, session, record):
        self.value, self.session, self.record = value, session, record
        self.calls = []
        self.eth = SimpleNamespace(contract=self.contract)

    def to_checksum_address(self, address):
        return address

    def answer(self, name, *args):
        self.calls.append((name,) + args)
        return {"getLatestTrustedZoneImageCertPublicKey": ("QmTz", "cert", "QmCompose"),
                "trustedZoneImageKeySet": self.value, "getTrustedZoneImageSession": self.session,
                "keyStore": "0xKEYSTORE", "identityKey": self.record + (0,)}[name]

    def contract(self, address, abi):
        names = [entry["name"] for entry in abi]
        caller = SimpleNamespace(**{n: (lambda *args, n=n: self.answer(n, *args)) for n in names})
        return SimpleNamespace(caller=lambda: caller)


class _Revert(Exception):
    """web3's ContractLogicError in the compiled methods' namespace."""


class _NoData(Exception):
    """web3's BadFunctionCallOutput in the compiled methods' namespace."""


def _key_reader(s2, chain, validator_registry):
    cls = _compile(["__read_trustedzone_key", "unsafe_road", "__view"],
                   namespace={"suite2_key_set": s2.suite2_key_set, "answered": s2.answered,
                              "ContractLogicError": _Revert, "BadFunctionCallOutput": _NoData})
    app = cls.__new__(cls)
    app._metadata = SimpleNamespace(trustedzone_image_name="etny-pynithy-testnet")
    app.image_registry = chain.contract("0xREGISTRY", [{"name": "getLatestTrustedZoneImageCertPublicKey"}])
    app.image_registry_address = "0xREGISTRY"
    app.validator_registry_address = validator_registry
    app.w3 = chain
    app.KEY_SET_ABI = [{"name": "trustedZoneImageKeySet"}, {"name": "getTrustedZoneImageSession"}]
    app.KEY_STORE_ABI = [{"name": "keyStore"}, {"name": "identityKey"}]
    app.SUITE = 2
    return app


def test_the_trustedzone_s_key_set_is_checked_k1_to_k7_or_k1_to_k5_without_a_validator_registry(s2):
    ks = s2.suite2_key_set
    _, tz_public = s2.suite2_kem.KEM.key_pair(bytes(range(32)))
    value = ks.build_value(tz_public, 1)
    record = (1, hashlib.sha256(value).digest())
    chain = _Chain(value, "tz-session", record)
    app = _key_reader(s2, chain, "0xVALIDATORS")
    app._EtnySecureLock__read_trustedzone_key()
    assert (app.trustedzone_key, app.trustedzone_key_version) == (tz_public, 1)
    assert ("trustedZoneImageKeySet", "QmTz", 2) in chain.calls and ("identityKey", "tz-session/keyset/2") in chain.calls
    for value_, session, record_, why in ((b"", "tz-session", record, "K1"), (value, "tz/session", record, "K6"),
                                          (value, "tz-session", (0, b""), "K7a"),
                                          (value, "tz-session", (1, bytes(32)), "K7b")):
        app = _key_reader(s2, _Chain(value_, session, record_), "0xVALIDATORS")
        with pytest.raises(ValueError, match=rf"the key set of trustedzone image QmTz \(etny-pynithy-testnet\) is "
                                             rf"refused \({why}\)"):
            app._EtnySecureLock__read_trustedzone_key()
        assert not hasattr(app, "trustedzone_key")
    unsafe = _Chain(value, "", (0, b""))
    app = _key_reader(s2, unsafe, "")
    app._EtnySecureLock__read_trustedzone_key()
    assert app.trustedzone_key == tz_public
    assert [call[0] for call in unsafe.calls] == ["getLatestTrustedZoneImageCertPublicKey", "trustedZoneImageKeySet"]
    with pytest.raises(ValueError, match=r"\(K1\)"):
        _key_reader(s2, _Chain(b"", "", (0, b"")), "")._EtnySecureLock__read_trustedzone_key()


def test_task_securelock_gives_the_binding_the_task_caller_and_the_request_digest_key(s2):
    h = s2.suite2_handover
    sl_private, sl_public = s2.suite2_kem.KEM.key_pair(bytes(range(1, 33)))
    pox = "0x5fc8d32690cc91d4c39d9d3abcbd16989f875707"
    text = ('{"order_id":4101,"challenge":"c1","caller":"0x' + "11" * 20 + '","handover":3,"commits":2,"new_keys":1,'
            '"request_digest_key":"' + REQUEST_KEY.hex() + '"}')
    task, context = h.seal_envelope(sl_public, h.KIND_TASK, 1, 4101, text.encode("utf-8"), 31337, pox)
    cls = _compile(["clear_frames_of", "__open_task", "__get_file_bytes", "__held_bytes"],
                   namespace={"suite2_handover": h, "NAMES": h.NAMES, "answered": s2.answered,
                              "traceback": traceback})
    app = cls.__new__(cls)
    app.etny_bucket, app.swift_stream_service = "b", _Swift(ok=True, store={"task.securelock": task})
    app.suite2_key, app.order_id, app.chain_id, app.smart_contract_address = sl_private, 4101, 31337, pox
    app._EtnySecureLock__open_task()
    assert app.task_binding == {"order_id": 4101, "challenge": "c1"} and app.task_caller == "0x" + "11" * 20
    assert app.task_declared == (2, 1)
    assert type(app.request_digest_key) is bytearray and app.request_digest_key == REQUEST_KEY
    assert app.psk == s2.suite2_hpke.export(context, h.PSK_LABEL, 48)
    assert app.psk_id == h.HANDOVER_LABEL + hashlib.sha256(task).digest()
    assert app.suite2_key is None, "the key serves one opening"
    app.suite2_key, app.order_id = sl_private, 4102
    with pytest.raises(h.EnvelopeRefused, match=r"\(orderId\)"):
        app._EtnySecureLock__open_task()
    assert app.suite2_key is None
    with pytest.raises(ValueError, match="holds no suite-2 key"):
        app._EtnySecureLock__open_task()


def _validator(s2, store, payload_sum, input_sum):
    h = s2.suite2_handover
    cls = _compile(["__handed_object", "validate_client_payload", "checksum_end", "read_trustedzone_bytes",
                    "forward_bytes", "drop_request_digest_key", "wipe", "handed_text"],
                   namespace={"suite2_handover": h, "NAMES": h.NAMES, "task_digest": s2.task_digest,
                              "answered": s2.answered,
                              "TaskStatus": SimpleNamespace(SIGNATURE_ERROR=20, PAYLOAD_CHECKSUM_ERROR=6,
                                                            INPUT_CHECKSUM_ERROR=7)})
    app = cls.__new__(cls)
    app.etny_bucket, app.swift_stream_service = "b", _Swift(ok=True, store=store)
    app.directions = h.Directions(KF, bytes(32))
    app.request_digest_key = bytearray(REQUEST_KEY)
    app.is_valid_client_data = False
    app.PAYLOAD_NOT_TEXT = "PAYLOAD DOES NOT DECRYPT TO UTF-8 TEXT"
    app.INPUT_NOT_TEXT = "INPUT DOES NOT DECRYPT TO UTF-8 TEXT"
    checksum = lambda value: SimpleNamespace(has_checksum=True, checksum=value, ipfs_hash="QmFile")
    app._metadata = SimpleNamespace(payload_metadata_obj=checksum(payload_sum), input_metadata_obj=checksum(input_sum))
    app.order_metadata = SimpleNamespace(do_owner="0x" + "11" * 20)
    return app


KF = bytes(range(32))
KB = bytes(range(32, 64))
# The clock the trustedzone seals before the payload (spec handover.json
# clock.plaintext).
CLOCK_HASH = b"cd" * 32
CLOCK = b'{"order_id":4101,"block":30001185,"hash":"' + CLOCK_HASH + b'"}'


def _forward(s2, payload, input_data, flip=None):
    """The forward objects of a plain task under KF, numbered in the order
    the trustedzone writes them: the clock, the payload and the input."""
    h = s2.suite2_handover
    objects = (("task.clock.securelock", CLOCK), ("payload.securelock", payload), ("input.securelock", input_data))
    store = {name: h.seal_object(KF, h.FORWARD, name, counter, data) for counter, (name, data) in enumerate(objects)}
    if flip:
        store[flip] = store[flip][:-1] + bytes([store[flip][-1] ^ 1])
    return store


def test_the_payload_and_the_input_open_under_kf_or_end_the_task_under_code_20(s2):
    def checked(payload, input_data, flip=None, sums=None):
        """An app that validated the forward objects of `payload` and
        `input_data`, whose checksums are the digests of the two plaintexts
        `sums`, theirs unless given; its request digest key is zeroed by
        then."""
        of_payload, of_input = sums or (payload, input_data)
        app = _validator(s2, _forward(s2, payload, input_data, flip), checksum("payload", of_payload),
                         checksum("input", of_input))
        held = app.request_digest_key
        app.validate_client_payload()
        assert app.request_digest_key is None and held == bytes(32)
        return app
    payload, input_data = "print('hello')".encode("utf-8"), b'{"x":1}'
    app = checked(payload, input_data)
    assert app.is_valid_client_data and (app.payload_data, app.input_data) == ("print('hello')", '{"x":1}')
    for flip, text in (("payload.securelock", "INVALID PAYLOAD SIGNATURE"), ("input.securelock", "INVALID INPUT SIGNATURE")):
        app = checked(payload, input_data, flip)
        assert not app.is_valid_client_data and (app.task_code, app.task_result) == (20, text)
    app = checked(payload, input_data, sums=(b"other", input_data))
    assert (app.task_code, app.task_result) == (6, "PAYLOAD CHECKSUM DOESN'T MATCH")
    app = checked(payload, input_data, sums=(payload, b"other"))
    assert (app.task_code, app.task_result) == (7, "INPUT CHECKSUM DOESN'T MATCH")
    for payload_, input_, code, text in ((b"\xff", input_data, 6, "PAYLOAD DOES NOT DECRYPT TO UTF-8 TEXT"),
                                         (payload, b"\xc3\x28", 7, "INPUT DOES NOT DECRYPT TO UTF-8 TEXT")):
        app = checked(payload_, input_)
        assert not app.is_valid_client_data and (app.task_code, app.task_result) == (code, text)


def test_task_securelock_of_the_file_is_answered_and_a_payload_and_an_input_under_their_digests_run(
        monkeypatch, capsys, tmp_path):
    vector = handover_vector()
    payload, input_data = "ecld.result(ran(ecld.input))", "the input"
    backend = "def ran(data):\n    record_program_start()\n    return 'ran ' + data\n"
    run = lambda name, **options: run_main(monkeypatch, capsys, tmp_path / name, payload, input_data, vector=vector,
                                           clock=vector.clock, backend=backend, **options)
    for name in ("runs", "a payload", "an input"):
        (tmp_path / name).mkdir()
    done = run("runs")
    assert done.code == "0" and json.loads(done.result)["data"] == "ran the input" and len(done.program_starts) == 1
    assert "securelock.ready" in [name for name, _, taken in done.store.puts if taken]
    assert done.back("run.started") == (vector.clock, 0)
    # The SHA-256 of a plaintext is no digest of it.
    sha = lambda text: hashlib.sha256(text.encode("utf-8")).hexdigest()
    digest = lambda role, text: checksum(role, text, vector.request_key)
    for name, checksums, code, text in (
            ("a payload", (sha(payload), digest("input", input_data)), "6", "PAYLOAD CHECKSUM DOESN'T MATCH"),
            ("an input", (digest("payload", payload), sha(input_data)), "7", "INPUT CHECKSUM DOESN'T MATCH")):
        ended = run(name, checksums=checksums)
        assert (ended.code, ended.result, ended.program_starts) == (code, text, []), name
        assert "run.started" not in [put for put, _, _ in ended.store.puts], name


def test_the_session_declares_the_suite2_seed_and_injects_it_where_the_securelock_reads_it():
    from tests.litvm_checkout import suite2_spec
    kinds = {k["kind"]: k for k in suite2_spec("secret-kinds.json")["kinds"]}
    assert "MLKEM1024-P384" in kinds["hybrid-kem-seed"]["keyTypes"] and kinds["hybrid-kem-seed"]["bytes"] == 32
    session = (SRC.parents[2] / "run" / "etny-securelock-test.yaml.tpl").read_text(encoding="utf-8")
    assert ("   - name: SUITE2_KEY\n     kind: hybrid-kem-seed\n     key_type: MLKEM1024-P384\n") in session
    assert ("       - path: /private/__ENCLAVE_NAME__/SUITE2_KEY\n"
            "         content: $$SCONE::SUITE2_KEY$$\n") in session
    main = ast.unparse(next(n for n in _tree().body if isinstance(n, ast.If)
                            and getattr(n.test.left, "id", "") == "__name__"))
    assert "suite2_seed_file = '/private/__SECURELOCK_SESSION__/SUITE2_KEY'" in main
    assert "open(suite2_seed_file, 'r+b', buffering=0)" in main
    assert "EtnySecureLock.suite2_seed_read(f)" in main and "EtnySecureLock.unsafe_suite2_seed()" in main


def _clock_end():
    """The template's EtnySecureLock.CLOCK_END, TaskStatus.SIGNATURE_ERROR
    20."""
    node = next(n for n in _class().body if isinstance(n, ast.Assign)
                and [getattr(t, "id", None) for t in n.targets] == ["CLOCK_END"])
    return eval(compile(ast.Expression(node.value), str(TEMPLATE), "eval"),
                {"TaskStatus": SimpleNamespace(SIGNATURE_ERROR=20)})


def test_the_clock_s_end_is_code_20_over_its_text_as_fakeapp_answers_it():
    from tests.f_session_support import CLOCK_END
    assert _clock_end() == CLOCK_END == (20, "INVALID CLOCK SIGNATURE")


class _Store(_Swift):
    """_Swift with scripted answers: `reads` the first answers to the reads
    of a name, each an exception raised or a (status, value) pair; `raises`
    and `refusals` the number of the first puts of a name that raise and
    that the store refuses; `put_data` every put's name and bytes."""

    def __init__(self, store=None, reads=None, raises=None, refusals=None):
        super().__init__(ok=True, store=store)
        self.reads = {name: list(answers) for name, answers in (reads or {}).items()}
        self.raises = dict(raises or {})
        self.refusals = dict(refusals or {})
        self.put_data = []

    def get_file_content_bytes(self, bucket, name):
        if self.reads.get(name):
            answer = self.reads[name].pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer
        return super().get_file_content_bytes(bucket, name)

    def put_file_content(self, bucket, name, prefix, data):
        self.put_data.append((name, data.getvalue()))
        for scripted, answer in ((self.raises, None), (self.refusals, (False, f"{name} refused"))):
            if scripted.get(name, 0) > 0:
                scripted[name] -= 1
                self.puts.append(name)
                if answer is None:
                    raise ConnectionError(f"{name} not reached")
                return answer
        return super().put_file_content(bucket, name, prefix, data)


def _marker(s2, store, names=None, kf=KF, kb=KB, order_id=4101):
    """EtnySecureLock with mark_start and the methods it calls, and
    save_result, over `store` (a _Store), the directions' keys `kf` and
    `kb` and the store names `names` (NAMES unless given); returns the app
    and the _Time of answered's sleeps."""
    h = s2.suite2_handover
    cls = _compile(["mark_start", "forward_bytes", "__put", "__back", "save_result", "push_to_trustedzone"],
                   namespace={"suite2_handover": h, "NAMES": names or h.NAMES, "answered": s2.answered,
                              "error_class": s2.log_text.error_class, "text_bytes": s2.etny_exec.text_bytes})
    app = cls.__new__(cls)
    app.etny_bucket, app.swift_stream_service = "b", store
    app.directions = h.Directions(kf, kb)
    app.sealed_back, app.taken_back, app.back_lock = {}, set(), threading.RLock()
    app.order_id = order_id
    app.CLOCK_END = _clock_end()
    return app, s2.clock


def test_the_mark_is_the_clock_s_bytes_sealed_once_under_kb_at_counter_0(s2, caplog):
    h = s2.suite2_handover
    store = _Store(store=_forward(s2, b"print(1)", b""))
    app, clock = _marker(s2, store)
    with caplog.at_level(logging.INFO):
        assert app.mark_start() is None
    assert store.puts == ["run.started"] and clock.sleeps == []
    assert h.open_object(store.store["run.started"], KB, h.BACK, "run.started") == (CLOCK, 0)
    # Of the mark, the block's number alone is logged.
    assert "the program starts at block 30001185" in caplog.messages
    assert CLOCK_HASH.decode("ascii") not in caplog.text
    app.task_result, app.task_code = "done", 0
    app.save_result()
    assert h.open_object(store.store["result.trustedzone"], KB, h.BACK, "result.trustedzone") == (b"done", 1)
    assert h.open_object(store.store["result_code.trustedzone"], KB, h.BACK, "result_code.trustedzone") == (b"0", 2)


def _vectors():
    from tests.litvm_checkout import suite2_spec
    return suite2_spec("handover.json")["vectors"]


def _unhex(text):
    return bytes.fromhex(text[2:])


def _node_names(h):
    """NAMES with the Node stack's names of the mark, the result and its
    code, the names the file's objects are sealed under."""
    return h.NAMES._replace(started="run.started.securelock", result="result.txt.securelock",
                            result_code="result_code.txt.securelock")


def test_the_mark_s_own_path_gives_the_file_s_clock_started_result_and_code(s2):
    h = s2.suite2_handover
    v = _vectors()
    objects = {o["name"]: o for o in v["objects"]}
    store = _Store(store={"task.clock.securelock": _unhex(objects["clock"]["hex"])})
    app, _ = _marker(s2, store, _node_names(h), _unhex(v["ready"]["kf"]), _unhex(v["ready"]["kb"]), v["orderId"])
    assert app.mark_start() is None
    assert app.directions._taken == {"task.clock.securelock": int(objects["clock"]["expected"]["counter"])}
    mark = next(m for m in v["marks"]["vectors"] if m["name"] == "mark")
    assert store.store["run.started.securelock"] == _unhex(objects["started"]["hex"]) == _unhex(mark["hex"])
    plaintext, counter = h.open_object(store.store["run.started.securelock"], _unhex(v["ready"]["kb"]), h.BACK,
                                       mark["readUnder"])
    assert plaintext == objects["clock"]["plaintext"]["text"].encode("utf-8") == v["clock"]["plaintext"].encode()
    assert (str(counter), str(h.clock_block(plaintext, v["orderId"])), json.loads(plaintext)["hash"]) == (
        mark["expected"]["counter"], mark["expected"]["block"], mark["expected"]["hash"])
    app.task_result = objects["result"]["plaintext"]["text"]
    app.task_code = objects["result-code"]["plaintext"]["text"]
    app.save_result()
    assert store.store["result.txt.securelock"] == _unhex(objects["result"]["hex"])
    assert store.store["result_code.txt.securelock"] == _unhex(objects["result-code"]["hex"])


def test_an_end_before_the_mark_is_the_file_s_first_before_mark_pair(s2):
    h = s2.suite2_handover
    v = _vectors()
    pair = v["beforeMark"]["vectors"][0]
    assert (pair["name"], pair["expected"]) == ("end-before-program", {"adopted": True, "field20": "0"})
    store = _Store()
    app, clock = _marker(s2, store, _node_names(h), _unhex(v["ready"]["kf"]), _unhex(v["ready"]["kb"]), v["orderId"])
    end = app.mark_start()
    assert end == _clock_end() and store.puts == [] and clock.sleeps == []
    app.task_code, app.task_result = end[0], next(o for o in v["objects"] if o["name"] == "result")["plaintext"]["text"]
    app.save_result()
    assert store.store["result.txt.securelock"] == _unhex(pair["result"]["hex"])
    assert store.store["result_code.txt.securelock"] == _unhex(pair["resultCode"]["hex"])


def _sealed_clock(s2, plaintext, key=KF, flip=False):
    h = s2.suite2_handover
    data = h.seal_object(key, h.FORWARD, "task.clock.securelock", 0, plaintext)
    return {"task.clock.securelock": data[:-1] + bytes([data[-1] ^ 1]) if flip else data}


# The clocks mark_start refuses, as the store's objects.
REFUSED_CLOCKS = {
    "absent": lambda s2: {},
    "sealed under another key": lambda s2: _sealed_clock(s2, CLOCK, key=bytes(32)),
    "one bit changed": lambda s2: _sealed_clock(s2, CLOCK, flip=True),
    "another order's": lambda s2: _sealed_clock(s2, CLOCK.replace(b":4101,", b":4102,")),
    "with white space": lambda s2: _sealed_clock(s2, CLOCK.replace(b'"block":', b'"block": ')),
    "with an upper-case hash": lambda s2: _sealed_clock(s2, CLOCK.replace(CLOCK_HASH, CLOCK_HASH.upper())),
    "with a hash of 0x": lambda s2: _sealed_clock(s2, CLOCK.replace(CLOCK_HASH, b"0x" + CLOCK_HASH[2:])),
    "a block of a leading zero": lambda s2: _sealed_clock(s2, CLOCK.replace(b"30001185", b"030001185")),
    "a block above 2^53 - 1": lambda s2: _sealed_clock(s2, CLOCK.replace(b"30001185", b"9007199254740992")),
    "a block of 4,301 digits": lambda s2: _sealed_clock(s2, CLOCK.replace(b"30001185", b"9" * 4301)),
    "the block as a string": lambda s2: _sealed_clock(s2, CLOCK.replace(b"30001185", b'"30001185"')),
    "the members in another order": lambda s2: _sealed_clock(
        s2, b'{"block":30001185,"order_id":4101,"hash":"' + CLOCK_HASH + b'"}'),
    "a fourth member": lambda s2: _sealed_clock(s2, CLOCK[:-1] + b',"x":1}'),
    "a line end after it": lambda s2: _sealed_clock(s2, CLOCK + b"\n"),
}


@pytest.mark.parametrize("case", sorted(REFUSED_CLOCKS))
def test_a_clock_absent_not_opening_or_outside_its_form_ends_under_code_20_with_nothing_sealed(s2, case):
    store = _Store(store=REFUSED_CLOCKS[case](s2))
    app, clock = _marker(s2, store)
    assert app.mark_start() == _clock_end()
    assert store.puts == [] and clock.sleeps == [] and app.directions._counter == 0


def test_a_clock_at_the_bounds_of_its_numbers_is_taken(s2):
    h = s2.suite2_handover
    for block in (b"0", b"9007199254740991"):
        store = _Store(store=_sealed_clock(s2, CLOCK.replace(b"30001185", block)))
        app, _ = _marker(s2, store)
        assert app.mark_start() is None
        assert h.open_object(store.store["run.started"], KB, h.BACK, "run.started")[0] == CLOCK.replace(
            b"30001185", block)


def test_a_mark_the_store_does_not_take_is_put_again_every_second_with_the_same_bytes(s2):
    store = _Store(store=_sealed_clock(s2, CLOCK), raises={"run.started": 1}, refusals={"run.started": 2})
    app, clock = _marker(s2, store)
    assert app.mark_start() is None
    marks = [data for name, data in store.put_data if name == "run.started"]
    assert len(marks) == 4 and len(set(marks)) == 1 and store.store["run.started"] == marks[0]
    assert clock.sleeps == [1, 1, 1] and app.directions._counter == 1


def test_a_clock_read_the_store_does_not_answer_is_made_again_every_second(s2):
    unanswered = [ConnectionError("no answer"), (False, _StoreError("InternalError")), (None, None), (False, None),
                  (False, b"")]
    store = _Store(store=_sealed_clock(s2, CLOCK), reads={"task.clock.securelock": unanswered})
    app, clock = _marker(s2, store)
    assert app.mark_start() is None
    assert clock.sleeps == [1] * 5 and store.puts == ["run.started"]
    store = _Store(store=_sealed_clock(s2, CLOCK), reads={"task.clock.securelock": [(False, _StoreError("NoSuchKey"))]})
    app, clock = _marker(s2, store)
    assert app.mark_start() == _clock_end()
    assert clock.sleeps == [1] * 5 and store.puts == []


def test_a_wait_has_no_end_of_its_own_and_a_check_the_store_does_not_answer_is_made_again(s2):
    cls = _compile(["wait_for_trustedzone", "present"], namespace={"time": s2.clock, "answered": s2.answered})
    app = cls.__new__(cls)
    absent = (False, _StoreError("NoSuchKey"))
    answers = iter([absent] * 3600 + [ConnectionError("no answer"), (False, _StoreError("SlowDown")),
                                      (False, "no such object"), (True, "")])
    checks = []

    def is_object_in_bucket(bucket, name):
        checks.append((bucket, name))
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    app.etny_bucket = "b"
    app.swift_stream_service = SimpleNamespace(is_object_in_bucket=is_object_in_bucket)
    app.wait_for_trustedzone("payload.securelock")
    assert s2.clock.sleeps == [1] * 3603 and len(checks) == 3604 and set(checks) == {("b", "payload.securelock")}
    assert [arg.arg for arg in _method("wait_for_trustedzone").args.args] == ["self", "object_name"]


def _executor(s2, monkeypatch, mark_end=None, session=False, config=("five seconds", "eight messages")):
    """EtnySecureLock's execute over stand-ins that record, in order, the
    state registry's configuration, the session's config read (it answers
    `config`), the mark, the heartbeat's busy and idle edges, the program
    and the session's run, on a request whose input string opens a session
    where `session`; returns the app and the record."""
    events = []
    monkeypatch.setitem(sys.modules, "ecld_state",
                        SimpleNamespace(finish=lambda: events.append(("finish",)) or False))
    sessions = SimpleNamespace(run_session=lambda app, config: (events.append(("session", config)), (0, "summary"))[1])
    monkeypatch.setitem(sys.modules, "etny_session_exec", sessions)

    def program(payload, input_data):
        events.append(("program",))
        return 0, "done"

    cls = _compile(["execute", "_attach_task_attestation"],
                   stub_methods=["def configure_state_registry(self):\n    self.events.append(('configure',))\n",
                                 "def mark_start(self):\n    self.events.append(('mark',))\n    return self.mark_end\n",
                                 "def session_config(self):\n    self.events.append(('config',))\n"
                                 "    return self.config\n"],
                   namespace={"TaskStatus": SimpleNamespace(SUCCESS=0, SECURITY_VIOLATION=35),
                              "NAMES": s2.suite2_handover.NAMES, "execute_task_v3": program, "json": json,
                              "securelock_probe": SimpleNamespace(PHASE_TASK="T"),
                              "result_length": s2.log_text.result_length})
    app = cls.__new__(cls)
    app.events, app.mark_end, app.config = events, mark_end, config
    app._metadata = SimpleNamespace(input_metadata_obj=SimpleNamespace(session=session))
    app.CONFIG_END = (20, "INVALID CONFIG SIGNATURE")
    app.probe = SimpleNamespace(busy_start=lambda phase: events.append(("busy", phase)),
                                idle=lambda: events.append(("idle",)))
    app.etny_bucket, app.validator_registry_address = "b", "0xVR"
    app.payload_data, app.input_data, app.task_binding, app.task_caller = "payload", "input", None, None
    app.transferred = False
    return app, events


def test_execute_marks_the_start_after_the_state_registry_before_the_busy_flag_and_the_program(s2, monkeypatch):
    app, events = _executor(s2, monkeypatch)
    app.execute()
    # The registry is finished after the program, before the result.
    assert events == [("configure",), ("mark",), ("busy", "T"), ("program",), ("idle",), ("finish",)]
    assert (app.task_code, app.task_result) == ("0", "done")


def test_execute_ends_a_clock_the_mark_refuses_before_the_busy_flag_and_the_program(s2, monkeypatch):
    app, events = _executor(s2, monkeypatch, mark_end=_clock_end())
    with pytest.raises(ValueError, match="^INVALID CLOCK SIGNATURE$"):
        app.execute()
    assert events == [("configure",), ("mark",)]
    assert (app.task_code, app.task_result) == _clock_end()


class _Pox:
    """The release's PoX as the securelock reads an order's request: its
    caller(block_identifier) answers _getOrder and getDORequestStamp
    (createdBlock the eighth value), and events.DORequestData.get_logs the
    entries of `logs` in turn, each the logs of the block asked, the last
    again once the others were answered; it holds no
    _getDORequestMetadata. Each read is kept in `reads`, with the block it
    named."""

    OWNER = "0x" + "aa" * 20
    DO_REQUEST = 12
    CREATED = 30001100

    def __init__(self, logs):
        self.logs = list(logs)
        self.reads = []
        self.events = SimpleNamespace(DORequestData=SimpleNamespace(get_logs=self.get_logs))

    def caller(self, block_identifier=None):
        return SimpleNamespace(_getOrder=lambda order_id: self.get_order(order_id, block_identifier),
                               getDORequestStamp=lambda do_req: self.stamp(do_req, block_identifier))

    def get_order(self, order_id, block):
        self.reads.append(("_getOrder", order_id, block))
        return [self.OWNER, "0x" + "bb" * 20, self.DO_REQUEST, 13, 1]

    def stamp(self, do_req, block):
        self.reads.append(("getDORequestStamp", do_req, block))
        return (2, 4, 8, 10, 3600, 1, 1700000000, self.CREATED, bytes(22), 1)

    def get_logs(self, from_block, to_block, argument_filters):
        self.reads.append(("DORequestData", from_block, to_block, argument_filters))
        return self.logs.pop(0) if len(self.logs) > 1 else self.logs[0]


STRINGS = {"metadata1": "v3:QmSecurelock:etny-pynithy-testnet:0:0:0x42", "metadata2": "v4:QmPayload:" + "ab" * 32,
           "metadata3": "v4s:QmInput:" + "cd" * 32, "metadata4": "0x" + "22" * 20}
LOG = {"args": dict(STRINGS, doRequestId=_Pox.DO_REQUEST)}


class _Head:
    """eth as __fact reads it: block_number answers `numbers` in turn, the
    last again."""

    def __init__(self, *numbers):
        self.numbers = list(numbers)

    @property
    def block_number(self):
        return self.numbers.pop(0) if len(self.numbers) > 1 else self.numbers[0]


def _request_reader(s2, pox, head=None):
    """EtnySecureLock with load_order_metadata and its reads, over `pox`
    for order 4101 and the newest blocks `head` (a _Head)."""
    models = importlib.import_module("models")
    cls = _compile(["load_order_metadata", "__fact", "request_strings"],
                   namespace={"Order": models.Order, "DOReqMetadata": models.DOReqMetadata, "answered": s2.answered})
    app = cls.__new__(cls)
    app.etny, app.order_id, app.facts_block = pox, 4101, None
    app.w3 = SimpleNamespace(eth=head or _Head(_Pox.CREATED + 10))
    return app


def test_a_request_of_the_release_s_form_is_read_from_its_log_in_the_block_of_its_stamp(s2, monkeypatch):
    monkeypatch.delitem(sys.modules, "models", raising=False)
    pox = _Pox([[LOG]])
    app = _request_reader(s2, pox)
    app.load_order_metadata()
    block = _Pox.CREATED + 10
    assert pox.reads == [("_getOrder", 4101, block), ("getDORequestStamp", _Pox.DO_REQUEST, block),
                         ("DORequestData", _Pox.CREATED, _Pox.CREATED, {"doRequestId": _Pox.DO_REQUEST})]
    metadata = app._metadata
    assert (metadata.do_owner, metadata.image_metadata, metadata.payload_metadata, metadata.input_metadata,
            metadata.node_address) == (_Pox.OWNER, *STRINGS.values())
    assert metadata.trustedzone_image_name == "etny-pynithy-testnet" and metadata.do_req_id == _Pox.DO_REQUEST
    assert (metadata.payload_metadata_obj.checksum, metadata.input_metadata_obj.checksum) == ("ab" * 32, "cd" * 32)
    assert app.order_metadata.do_owner == _Pox.OWNER
    assert not hasattr(pox.caller(), "_getDORequestMetadata")


@pytest.mark.parametrize("logs", [[], [LOG, LOG]], ids=["no log", "two logs"])
def test_a_block_with_no_log_of_the_request_or_two_is_no_answer_and_is_read_again(s2, monkeypatch, logs):
    monkeypatch.delitem(sys.modules, "models", raising=False)
    pox = _Pox([logs, logs, [LOG]])
    app = _request_reader(s2, pox)
    app.load_order_metadata()
    assert [read[0] for read in pox.reads].count("DORequestData") == 3
    assert s2.clock.sleeps == [1, 1] and app._metadata.do_req_id == _Pox.DO_REQUEST


def test_the_reads_of_the_order_s_facts_name_no_block_below_the_first_answer_s(s2, monkeypatch):
    monkeypatch.delitem(sys.modules, "models", raising=False)
    pox = _Pox([[], [LOG]])
    first = _Pox.CREATED + 20
    app = _request_reader(s2, pox, _Head(first, first - 5, first + 3))
    app.load_order_metadata()
    blocks = [read[2] for read in pox.reads if read[0] in ("_getOrder", "getDORequestStamp")]
    assert blocks == [first, first, first + 3] and app.facts_block == first


def test_a_revert_of_a_read_of_the_order_s_facts_is_no_answer_and_is_read_again(s2, monkeypatch):
    monkeypatch.delitem(sys.modules, "models", raising=False)
    pox = _Pox([[LOG]])
    answers = [RuntimeError("execution reverted"), ConnectionError("no answer")]
    real = pox.get_order

    def get_order(order_id, block):
        if answers:
            raise answers.pop(0)
        return real(order_id, block)

    pox.get_order = get_order
    app = _request_reader(s2, pox)
    app.load_order_metadata()
    assert s2.clock.sleeps == [1, 1] and app.order_metadata.do_owner == _Pox.OWNER


def test_execute_holds_no_end_of_the_cas_and_a_session_leaves_the_mark_to_its_own_place(s2, monkeypatch):
    assert "cas_attestation_fault" not in ast.unparse(_method("execute"))
    app, events = _executor(s2, monkeypatch, session=True)
    app.execute()
    # The state registry is configured once the session's config is read.
    assert events == [("config",), ("configure",), ("session", app.config)] and app.task_code == "0"


def test_a_session_whose_config_the_securelock_refuses_ends_under_code_20_before_the_mark(s2, monkeypatch):
    app, events = _executor(s2, monkeypatch, session=True, config=None)
    with pytest.raises(ValueError, match="^INVALID CONFIG SIGNATURE$"):
        app.execute()
    assert events == [("config",)] and (app.task_code, app.task_result) == app.CONFIG_END


def test_a_plain_task_reads_no_config(s2, monkeypatch):
    app, events = _executor(s2, monkeypatch, session=False)
    app.execute()
    assert ("config",) not in events and ("mark",) in events
