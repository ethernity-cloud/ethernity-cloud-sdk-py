"""The securelock template's wiring of WS-F (PHASE-D-PLAN.md F.1, F.3) and of
the hand-over of suite 2 (spec handover.json), read from securelock.py.tmpl
itself (the template does not import outside an enclave build): the boot
order (metadata, task.securelock and the trustedzone's key set before the
payload wait, the probe started before it), the transfer exit after the
idle tail without a result, the tail after _report_failure, the ready
object sealed to the trustedzone's key under the PSK with Kf and Kb kept,
the back objects written under Kb and a refused put raising, the forward
objects read under Kf and one that does not open refused, no result
written before the ready object, and no object of the pre-quantum
hand-over read or written."""
import ast
import hashlib
import importlib
import io
import json
import logging
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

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
    assert "self.probe.busy(securelock_probe.PHASE_TASK)" in execute and "self.probe.idle()" in execute


def test_report_failure_ends_with_the_idle_tail():
    report = next(n for n in _tree().body if isinstance(n, ast.FunctionDef) and n.name == "_report_failure")
    calls = _calls(report.body, "app")
    assert calls.index("save_result") < calls.index("end_probe")


class _Swift:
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
        return (True, self.store[name]) if name in self.store else (False, b"")


@pytest.fixture
def s2(monkeypatch):
    """The securelock's suite-2 modules loaded anew."""
    monkeypatch.syspath_prepend(str(SRC))
    names = ("suite2_key_set", "suite2_kem", "suite2_hpke", "suite2_handover")
    for name in names:
        monkeypatch.delitem(sys.modules, name, raising=False)
    return SimpleNamespace(**{name: importlib.import_module(name) for name in names})


METHODS = ["write_ready", "read_trustedzone_bytes", "read_trustedzone_object", "push_to_trustedzone",
           "save_result", "__get_file_bytes", "__put"]


def _app(s2, swift, **fields):
    cls = _compile(METHODS, namespace={"suite2_handover": s2.suite2_handover, "NAMES": s2.suite2_handover.NAMES})
    app = cls.__new__(cls)
    app.etny_bucket = "b"
    app.swift_stream_service = swift
    app.directions = None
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


def test_back_objects_are_written_under_kb_and_a_refused_put_raises(s2):
    h = s2.suite2_handover
    kf, kb = bytes(32), bytes(range(32))
    swift = _Swift(ok=True)
    app = _app(s2, swift, directions=h.Directions(kf, kb), task_result="done", task_code=0)
    app.save_result()
    assert swift.puts == ["result.trustedzone", "result_code.trustedzone"]
    assert h.open_object(swift.store["result.trustedzone"], kb, h.BACK, "result.trustedzone") == (b"done", 0)
    assert h.open_object(swift.store["result_code.trustedzone"], kb, h.BACK, "result_code.trustedzone") == (b"0", 1)
    app.swift_stream_service = _Swift(ok=False)
    with pytest.raises(RuntimeError, match="could not write session.ready"):
        app.push_to_trustedzone('{"ready": true}', "session.ready")


def test_no_result_is_written_before_the_ready_object(s2):
    swift = _Swift(ok=True)
    app = _app(s2, swift, task_result="done", task_code=0)
    with pytest.raises(RuntimeError, match="no back key"):
        app.save_result()
    assert swift.puts == []


def test_a_forward_object_that_does_not_open_is_refused_and_one_is_taken_once(s2):
    h = s2.suite2_handover
    kf = bytes(range(32))
    sealed = h.seal_object(kf, h.FORWARD, "session.fence.securelock", 4, b'{"order_id":4101,"bound":1,"kind":"toBlock"}')
    swift = _Swift(ok=True, store={"session.fence.securelock": sealed[:-1] + bytes([sealed[-1] ^ 1]),
                                   "session.control.securelock": h.seal_object(kf, h.FORWARD,
                                                                              "session.control.securelock", 5,
                                                                              b"close")})
    app = _app(s2, swift, directions=h.Directions(kf, bytes(32)))
    with pytest.raises(h.ObjectRefused, match=r"does not open \(aead\)"):
        app.read_trustedzone_object("session.fence.securelock")
    swift.store["session.fence.securelock"] = sealed
    assert json.loads(app.read_trustedzone_object("session.fence.securelock"))["bound"] == 1
    with pytest.raises(h.ObjectRefused, match=r"\(counter\)"):
        app.read_trustedzone_object("session.fence.securelock")
    with pytest.raises(h.ObjectRefused, match=r"\(name\)"):
        swift.store["session.config.securelock"] = sealed
        app.read_trustedzone_object("session.config.securelock")
    assert app.read_trustedzone_object("session.control.securelock") == "close"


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


def _key_reader(s2, chain, validator_registry):
    cls = _compile(["__read_trustedzone_key", "unsafe_road"], namespace={"suite2_key_set": s2.suite2_key_set})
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


def test_task_securelock_gives_the_binding_and_the_task_caller(s2):
    h = s2.suite2_handover
    sl_private, sl_public = s2.suite2_kem.KEM.key_pair(bytes(range(1, 33)))
    pox = "0x5fc8d32690cc91d4c39d9d3abcbd16989f875707"
    text = '{"order_id":4101,"challenge":"c1","caller":"0x' + "11" * 20 + '","handover":3}'
    task, context = h.seal_envelope(sl_public, h.KIND_TASK, 1, 4101, text.encode("utf-8"), 31337, pox)
    cls = _compile(["__open_task", "__get_file_bytes"], namespace={"suite2_handover": h, "NAMES": h.NAMES})
    app = cls.__new__(cls)
    app.etny_bucket, app.swift_stream_service = "b", _Swift(ok=True, store={"task.securelock": task})
    app.suite2_key, app.order_id, app.chain_id, app.smart_contract_address = sl_private, 4101, 31337, pox
    app._EtnySecureLock__open_task()
    assert app.task_binding == {"order_id": 4101, "challenge": "c1"} and app.task_caller == "0x" + "11" * 20
    assert app.psk == s2.suite2_hpke.export(context, h.PSK_LABEL, 48)
    assert app.psk_id == h.HANDOVER_LABEL + hashlib.sha256(task).digest()
    app.order_id = 4102
    with pytest.raises(h.EnvelopeRefused, match=r"\(orderId\)"):
        app._EtnySecureLock__open_task()
    app.suite2_key = None
    with pytest.raises(ValueError, match="holds no suite-2 key"):
        app._EtnySecureLock__open_task()


def _validator(s2, store, payload_sum, input_sum):
    h = s2.suite2_handover
    cls = _compile(["__handed_object", "validate_client_payload", "read_trustedzone_bytes", "__get_file_bytes",
                    "compute_sha256_checksum", "handed_text"],
                   namespace={"suite2_handover": h, "NAMES": h.NAMES, "hashlib": hashlib,
                              "TaskStatus": SimpleNamespace(SIGNATURE_ERROR=20, PAYLOAD_CHECKSUM_ERROR=6,
                                                            INPUT_CHECKSUM_ERROR=7)})
    app = cls.__new__(cls)
    app.etny_bucket, app.swift_stream_service = "b", _Swift(ok=True, store=store)
    app.directions = h.Directions(KF, bytes(32))
    app.is_valid_client_data = False
    app.PAYLOAD_NOT_TEXT = "PAYLOAD DOES NOT DECRYPT TO UTF-8 TEXT"
    app.INPUT_NOT_TEXT = "INPUT DOES NOT DECRYPT TO UTF-8 TEXT"
    checksum = lambda value: SimpleNamespace(has_checksum=True, checksum=value)
    app._metadata = SimpleNamespace(payload_metadata_obj=checksum(payload_sum), input_metadata_obj=checksum(input_sum))
    app.order_metadata = SimpleNamespace(do_owner="0x" + "11" * 20)
    return app


KF = bytes(range(32))


def _forward(s2, payload, input_data, flip=None):
    h = s2.suite2_handover
    store = {name: h.seal_object(KF, h.FORWARD, name, counter, data)
             for counter, (name, data) in enumerate((("payload.securelock", payload), ("input.securelock", input_data)))}
    if flip:
        store[flip] = store[flip][:-1] + bytes([store[flip][-1] ^ 1])
    return store


def test_the_payload_and_the_input_open_under_kf_or_end_the_task_under_code_20(s2):
    sha = lambda data: hashlib.sha256(data).hexdigest()
    payload, input_data = "print('hello')".encode("utf-8"), b'{"x":1}'
    app = _validator(s2, _forward(s2, payload, input_data), sha(payload), sha(input_data))
    app.validate_client_payload()
    assert app.is_valid_client_data and (app.payload_data, app.input_data) == ("print('hello')", '{"x":1}')
    for flip, text in (("payload.securelock", "INVALID PAYLOAD SIGNATURE"), ("input.securelock", "INVALID INPUT SIGNATURE")):
        app = _validator(s2, _forward(s2, payload, input_data, flip), sha(payload), sha(input_data))
        app.validate_client_payload()
        assert not app.is_valid_client_data and (app.task_code, app.task_result) == (20, text)
    app = _validator(s2, _forward(s2, payload, input_data), sha(b"other"), sha(input_data))
    app.validate_client_payload()
    assert (app.task_code, app.task_result) == (6, "PAYLOAD CHECKSUM DOESN'T MATCH")
    for payload_, input_, code, text in ((b"\xff", input_data, 6, "PAYLOAD DOES NOT DECRYPT TO UTF-8 TEXT"),
                                         (payload, b"\xc3\x28", 7, "INPUT DOES NOT DECRYPT TO UTF-8 TEXT")):
        app = _validator(s2, _forward(s2, payload_, input_), sha(payload_), sha(input_))
        app.validate_client_payload()
        assert not app.is_valid_client_data and (app.task_code, app.task_result) == (code, text)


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
    assert "EtnySecureLock.suite2_seed_of(f.read())" in main and "EtnySecureLock.unsafe_suite2_seed()" in main


def test_the_seed_is_64_lower_case_hex_digits_and_the_self_signing_seed_is_the_module_s(monkeypatch):
    cls = _compile(["suite2_seed_of", "unsafe_suite2_seed"])
    cls.SEED_FORM = re.compile(r"[0-9a-f]{64}")
    assert cls.suite2_seed_of(("ab" * 32).encode("ascii")) == bytes.fromhex("ab" * 32)
    for text in (("AB" * 32).encode("ascii"), ("ab" * 32 + "\n").encode("ascii"), b"ab" * 31, "é".encode("utf-8")):
        assert cls.suite2_seed_of(text) is None

    class _Module:
        def __init__(self, answer):
            if answer is not None:
                self.derive_suite2_seed = lambda role: (self.roles.append(role), answer)[1]
            self.roles = []

    for answer, seed in ((("cd" * 32).encode("ascii"), bytes.fromhex("cd" * 32)), (None, None), (b"", None)):
        module = _Module(answer)
        cls = _compile(["suite2_seed_of", "unsafe_suite2_seed"],
                       namespace={"ctypes": SimpleNamespace(CDLL=lambda path: module, c_char_p=object, c_int=object)})
        cls.SEED_FORM = re.compile(r"[0-9a-f]{64}")
        assert cls.unsafe_suite2_seed() == seed
        assert module.roles == ([0] if answer is not None else [])
