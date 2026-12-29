"""The securelock's suite-2 seed and key (securelock.py.tmpl): the seed's
file read unbuffered into a bytearray of one byte more than its 64 digits,
held to its form and decoded byte by byte into a bytearray of 32 bytes,
each zeroed once used; the seed of a build that signs its own certificate
copied from the key-generation module's own buffer, which is zeroed, and
taken the same way; the key pair derived where the seed is loaded, for the
harvest line, the seed zeroed; the key held by the app alone until
task.securelock is opened, and on every way out of the opening (an envelope
that opens, one refused, one whose opening raises) no name of the module or
the app and no frame holds it; a second opening answers that the securelock
holds no suite-2 key; on a start that names a state registry the identity
key held by the app until the state registry is configured, and on one that
names none held by nothing; the request digest key task.securelock carries,
held by one member of the app from the opening to the end of the check of
the payload and the input, zeroed and let go once the two digests are tested,
whatever the check answered, and on every way out before it, and held by
nothing at the program's first line, nor its digits, nor the plaintext of
task.securelock; the order of the module's steps from its start to
the program's first line. The template's methods are compiled from its
source; the whole securelock runs as its __main__ block over one order
(tests/securelock_main.py); the hand-over's vectors are
pox-smart-contract-litvm spec handover.json and key-set.json."""
import ast
import ctypes
import logging

import pytest

from tests.f_session_support import SRC, load_modules
from tests.litvm_checkout import suite2_spec
from tests.securelock_main import (CLOCK_OBJECT, CONFIG, INPUT, ORDER_ID, PAYLOAD, REGISTRY, REQUEST_KEY, SL_KEY,
                                   SL_SEED, KeyModule, bytes_of, checksum, handover_vector, places_of, run_main,
                                   task_plaintext)

TEMPLATE = SRC / "securelock.py.tmpl"
SEED_NAMES = ("SEED_DIGITS", "wipe", "suite2_seed_of", "suite2_seed_read", "unsafe_suite2_seed", "suite2_key_pair")
# The payload of a run, one call of a function of the backend staged for it
# (RECORDING_BACKEND), which records the program's start.
RECORDING = "ecld.result(done())"
RECORDING_BACKEND = "def done():\n    record_program_start()\n    return 'done'\n"


def _named(node):
    if isinstance(node, ast.FunctionDef):
        return node.name
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        return node.targets[0].id
    return None


def _template_class():
    return next(n for n in ast.parse(TEMPLATE.read_text(encoding="utf-8")).body
                if isinstance(n, ast.ClassDef) and n.name == "EtnySecureLock")


def _compiled(names, namespace, stubs=()):
    """EtnySecureLock with the methods and assignments `names` of the
    template and the methods of `stubs` (source text), compiled so private
    names mangle as in the template, in `namespace`."""
    body = [n for n in _template_class().body if _named(n) in names]
    assert sorted(_named(n) for n in body) == sorted(names)
    for source in stubs:
        body.extend(ast.parse(source).body)
    module = ast.Module(body=[ast.ClassDef(name="EtnySecureLock", bases=[], keywords=[], body=body,
                                           decorator_list=[], type_params=[])], type_ignores=[])
    exec(compile(ast.fix_missing_locations(module), str(TEMPLATE), "exec"), namespace)
    return namespace["EtnySecureLock"]


def _seed_class(mods):
    return _compiled(SEED_NAMES, {"ctypes": ctypes, "logging": logging, "suite2_kem": mods["suite2_kem"],
                                  "error_class": lambda error: type(error).__name__})


def _method(name):
    return next(n for n in _template_class().body if isinstance(n, ast.FunctionDef) and n.name == name)


def _main():
    guard = next(n for n in ast.parse(TEMPLATE.read_text(encoding="utf-8")).body
                 if isinstance(n, ast.If) and getattr(n.test.left, "id", "") == "__name__")
    return ast.unparse(guard)


class _File:
    """An unbuffered file of `data` whose readinto answers at most `step`
    bytes a call; each buffer it wrote into is recorded (the bytearray under
    a view)."""

    def __init__(self, data, step=65):
        self.data, self.step, self.buffers = data, step, []

    def readinto(self, buffer):
        view = memoryview(buffer)
        self.buffers.append(view.obj)
        count = min(len(view), self.step, len(self.data))
        view[:count] = self.data[:count]
        self.data = self.data[count:]
        return count


def _zero(buffer):
    return isinstance(buffer, bytearray) and not any(buffer)


def test_the_seed_s_file_is_read_into_65_bytes_held_to_64_lower_case_hex_digits_and_every_buffer_zeroed(
        monkeypatch):
    cls = _seed_class(load_modules(monkeypatch))
    digits = "0123456789abcdef" * 4
    for step in (65, 7, 1):
        file = _File(digits.encode("ascii"), step)
        seed = cls.suite2_seed_read(file)
        assert type(seed) is bytearray and seed == bytes.fromhex(digits), step
        assert {id(buffer) for buffer in file.buffers} == {id(file.buffers[0])}, "one bytearray read into"
        assert len(file.buffers[0]) == 65 and _zero(file.buffers[0])
    for data in (("AB" * 32).encode("ascii"), ("ab" * 32 + "\n").encode("ascii"), ("ab" * 33).encode("ascii"),
                 b"ab" * 31, ("ab" * 31 + "ag").encode("ascii"), ("ab" * 31 + " a").encode("ascii"),
                 "é".encode("utf-8") * 32, b""):
        file = _File(data)
        assert cls.suite2_seed_read(file) is None, data
        assert all(_zero(buffer) for buffer in file.buffers), data


def test_the_digits_are_decoded_with_no_str_and_no_bytes_of_them_or_of_the_seed():
    def called(name):
        names = set()
        for call in ast.walk(_method(name)):
            if isinstance(call, ast.Call):
                names.add(ast.unparse(call.func))
        return names
    assert called("suite2_seed_of") == {"bytearray", "range", "EtnySecureLock.wipe"}
    assert called("suite2_seed_read") == {"bytearray", "len", "memoryview", "file.readinto",
                                          "EtnySecureLock.suite2_seed_of", "EtnySecureLock.wipe"}
    assert called("wipe") == {"bytes", "len"}, "the zeros of the wipe are the one bytes made"


def test_the_key_pair_is_the_kem_s_of_the_seed_and_the_seed_handed_in_holds_zeros_after(monkeypatch, caplog):
    mods = load_modules(monkeypatch)
    cls = _seed_class(mods)
    seed = bytearray(SL_SEED)
    key, public_key = cls.suite2_key_pair(seed)
    assert public_key == mods["suite2_kem"].KEM.key_pair(SL_SEED)[1] and key is not None
    assert _zero(seed)
    short = bytearray(SL_SEED[:31])
    with caplog.at_level(logging.ERROR):
        assert cls.suite2_key_pair(short) == (None, None)
    assert _zero(short) and "suite-2 seed refused: ValueError" in caplog.text
    assert cls.suite2_key_pair(None) == (None, None)


class _Module:
    """A key-generation module whose derive_suite2_seed answers the address
    of `buffer`, or None where `buffer` is None; none at all where `derives`
    is false."""

    def __init__(self, buffer, derives=True):
        self.buffer, self.roles = buffer, []
        if derives:
            def derive(role):
                self.roles.append(role)
                return None if buffer is None else ctypes.addressof(buffer)
            self.derive_suite2_seed = derive


def test_the_self_signing_seed_is_copied_from_the_module_s_buffer_the_buffer_zeroed_and_taken_the_same_way(
        monkeypatch, caplog):
    cls = _seed_class(load_modules(monkeypatch))
    module = KeyModule()
    monkeypatch.setattr(ctypes, "CDLL", lambda path: module)
    seed = cls.unsafe_suite2_seed()
    assert type(seed) is bytearray and seed == SL_SEED and module.roles == [0]
    assert module.seed.raw == bytes(65), "the module's buffer of the digits and its NUL is zeroed"
    for buffer in (ctypes.create_string_buffer(("ab" * 31 + "a").encode("ascii"), 65),
                   ctypes.create_string_buffer(("AB" * 32).encode("ascii"), 65)):
        other = _Module(buffer)
        monkeypatch.setattr(ctypes, "CDLL", lambda path: other)
        assert cls.unsafe_suite2_seed() is None and buffer.raw == bytes(65)
    for other in (_Module(None), _Module(None, derives=False)):
        monkeypatch.setattr(ctypes, "CDLL", lambda path: other)
        with caplog.at_level(logging.ERROR):
            assert cls.unsafe_suite2_seed() is None
    assert "the key-generation module derives no suite-2 seed" in caplog.text


def test_the_unsafe_securelock_s_vector_seed_gives_its_public_key_through_the_module_s_road(monkeypatch):
    mods = load_modules(monkeypatch)
    cls = _seed_class(mods)
    image = suite2_spec("key-set.json")["vectors"]["images"]["unsafeSecurelock"]
    digits = image["seed"][2:] if image["seed"].startswith("0x") else image["seed"]
    module = _Module(ctypes.create_string_buffer(digits.encode("ascii"), 65))
    monkeypatch.setattr(ctypes, "CDLL", lambda path: module)
    key, public_key = cls.suite2_key_pair(cls.unsafe_suite2_seed())
    assert key is not None and public_key.hex() == image["publicKey"].removeprefix("0x")


def _opener(mods, envelope, order_id, chain_id, pox):
    """An app of the template's __open_task (and clear_frames_of) whose
    store answers `envelope` as task.securelock."""
    import traceback
    cls = _compiled(("clear_frames_of", "__open_task"),
                    {"suite2_handover": mods["suite2_handover"], "NAMES": mods["suite2_handover"].NAMES,
                     "logging": logging, "traceback": traceback},
                    stubs=("def __get_file_bytes(self, name):\n    return self.files[name]\n",))
    app = cls.__new__(cls)
    app.files = {mods["suite2_handover"].NAMES.task: envelope}
    app.order_id, app.chain_id, app.smart_contract_address = order_id, chain_id, pox
    return app


def test_the_hand_over_vectors_open_through_the_read_the_key_pair_and_one_opening_and_a_second_answers_no_key(
        monkeypatch):
    mods = load_modules(monkeypatch)
    cls = _seed_class(mods)
    v = suite2_spec("handover.json")["vectors"]
    image = suite2_spec("key-set.json")["vectors"]["images"]["securelock"]
    digits = image["seed"].removeprefix("0x")
    file = _File(digits.encode("ascii"))
    seed = cls.suite2_seed_read(file)
    key, public_key = cls.suite2_key_pair(seed)
    assert _zero(seed) and _zero(file.buffers[0]) and public_key.hex() == image["publicKey"].removeprefix("0x")
    app = _opener(mods, bytes.fromhex(v["task"]["envelope"].removeprefix("0x")), v["orderId"], v["chainId"], v["pox"])
    app.suite2_key, key = key, None
    getattr(app, "_EtnySecureLock__open_task")()
    assert app.suite2_key is None
    assert (app.psk.hex(), app.psk_id.hex()) == (v["task"]["psk"].removeprefix("0x"),
                                                 v["task"]["pskId"].removeprefix("0x"))
    assert app.task_binding == {"order_id": v["orderId"], "challenge": v["enclaveChallenge"]}
    with pytest.raises(ValueError, match="this securelock holds no suite-2 key: task.securelock is not opened"):
        getattr(app, "_EtnySecureLock__open_task")()


def test_an_opening_that_raises_leaves_its_frames_cleared_and_the_key_on_no_name(monkeypatch):
    mods = load_modules(monkeypatch)
    v = suite2_spec("handover.json")["vectors"]
    image = suite2_spec("key-set.json")["vectors"]["images"]["securelock"]
    key = mods["suite2_kem"].KEM.key_pair(bytes.fromhex(image["seed"].removeprefix("0x")))[0]
    seen = []

    def failing(private_key, enc):
        seen.append(private_key is key)
        raise RuntimeError("the decapsulation did not answer")
    monkeypatch.setattr(mods["suite2_kem"].KEM, "decapsulate", failing)
    app = _opener(mods, bytes.fromhex(v["task"]["envelope"].removeprefix("0x")), v["orderId"], v["chainId"], v["pox"])
    app.suite2_key = key
    with pytest.raises(RuntimeError) as raised:
        getattr(app, "_EtnySecureLock__open_task")()
    assert seen == [True] and app.suite2_key is None
    # The traceback's first frame is this test's own, which holds `key`.
    tb, held = raised.value.__traceback__.tb_next, []
    while tb is not None:
        held += [name for name, value in tb.tb_frame.f_locals.items() if value is key]
        tb = tb.tb_next
    assert held == [], "no frame of the traceback holds the key"


def _names_none(names, but=()):
    return all(value is None for name, value in names.items() if name not in but)


def test_after_a_hand_over_that_opens_no_name_and_no_frame_holds_the_seed_or_the_key(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, RECORDING, "", watch_key=True, backend=RECORDING_BACKEND)
    assert run.code == "0" and run.messages.count(run.harvest_line) == 1
    assert len(run.key_pairs) == 1 and len(run.seeds) == 1 and _zero(run.seeds[0]) and len(run.seeds[0]) == 32
    opened, again = run.seed_opens
    assert (opened.args, opened.kwargs) == (("r+b",), {"buffering": 0})
    assert {len(buffer) for buffer in opened.buffers} == {65} and all(_zero(b) for b in opened.buffers)
    assert (again.args, again.buffers) == (("rb",), []), "the emptied file is opened again and read"
    assert (tmp_path / "SUITE2_KEY").read_bytes() == b"", "the seed's file is emptied"
    assert [when for when, _, _ in run.held] == ["payload", "program", "result"]
    for when, names, holders in run.held:
        assert holders == [[]], when
    _, at_payload, _ = run.held[0]
    assert _names_none(at_payload), "at the read of the payload no name holds a seed or a key"
    assert _names_none(run.held[1][1]), "at the program's first line the module and the app hold no key"
    app = run.namespace["app"]
    assert (app.suite2_key, app.private_key_pem) == (None, None)
    assert all(run.namespace[name] is None for name in ("suite2_seed", "suite2_key", "private_key_pem"))


@pytest.mark.parametrize("road", ["refused", "raises"])
def test_after_a_hand_over_refused_or_whose_opening_raises_no_name_and_no_frame_holds_the_key(
        monkeypatch, capsys, tmp_path, road):
    def failing(private_key, enc):
        raise RuntimeError("the decapsulation did not answer")
    options = (dict(task_order=ORDER_ID + 1) if road == "refused" else
               dict(before_start=lambda mods: monkeypatch.setattr(mods["suite2_kem"].KEM, "decapsulate", failing)))
    run = run_main(monkeypatch, capsys, tmp_path, RECORDING, "", watch_key=True, backend=RECORDING_BACKEND, **options)
    assert run.exit_code == 0 and run.messages.count(run.harvest_line) == 1
    assert ("Error: EnvelopeRefused" if road == "refused" else "Error: RuntimeError") in run.messages
    assert "securelock.ready" not in [name for name, _, _ in run.store.puts]
    assert run.store.payload_asked is False and run.program_starts == []
    assert _zero(run.seeds[0]) and all(_zero(b) for b in run.seed_opens[0].buffers)
    (when, names, holders), = run.held
    assert when == "exit" and holders == [[]], "while the failure is reported no frame holds the key"
    assert _names_none(names)
    assert run.namespace["app"].suite2_key is None and run.namespace["suite2_key"] is None


def test_the_build_that_signs_its_own_certificate_takes_the_same_road(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, RECORDING, "", self_signing=True, watch_key=True,
                   backend=RECORDING_BACKEND)
    assert run.code == "0" and run.messages.count(run.harvest_line) == 1
    assert any(message.startswith("PUBLIC_CERT: -----BEGIN CERTIFICATE-----") for message in run.messages)
    module = run.key_module
    assert module.roles == [0, 0], "the identity scalar, then the seed, each of the securelock's role"
    assert module.scalar.raw == bytes(97) and module.seed.raw == bytes(65)
    assert run.seed_opens == [] and len(run.seeds) == 1 and _zero(run.seeds[0])
    assert [when for when, _, _ in run.held] == ["payload", "program", "result"]
    assert all(holders == [[]] for _, _, holders in run.held) and _names_none(run.held[1][1])


def test_the_identity_key_reaches_the_state_registry_and_neither_the_module_nor_the_app_holds_it(
        monkeypatch, capsys, tmp_path):
    esr = "0x" + "e5" * 20
    backend = ("from ecld_state import StateRegistry\n\n\ndef save():\n    record_program_start()\n"
               "    StateRegistry().commit('a', lambda s: {'n': 1})\n    return 'done'\n")
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result(save())", "", watch_key=True, declared=(1, 1),
                   chain={esr: {"getState": lambda enclave, key_hash: [0, bytes(32), 0, 0]}},
                   environment={"ESR_CONTRACT_ADDRESS": esr}, backend=backend)
    assert run.code == "0"
    at_program = run.held[1][1]
    assert _names_none(at_program, but=("ecld_state._run.identity_priv",)), "at the program's first line"
    assert at_program["ecld_state._run.identity_priv"] == SL_KEY, "the state module's run holds the identity key"
    import json
    (commit,) = json.loads(run.opened("session.output.0"))["esr"]["commits"]
    assert commit["signature"].startswith("0x") and len(commit["signature"]) == 132


# ------------------------------------------------------------------ the request digest key

TASK = "task.securelock"
# The first call of the store of a failure's report.
REPORT = ("put", "result.trustedzone")
SESSION = {"order_id": ORDER_ID, "close_after_seconds": 0, "max_messages": 8}


def _secrets(key=REQUEST_KEY, plaintext=None):
    """The values places_of looks for: the request digest key (its digits
    with it), the plaintext of task.securelock and its bytes before the last
    89, the members before the key."""
    data = bytes_of(task_plaintext() if plaintext is None else plaintext)
    return {"the key": key, "the plaintext": data, "the members before the key": data[:-89]}


def _raising(what="the call did not answer"):
    def call(*args, **kwargs):
        raise RuntimeError(what)
    return call


def _in_place_of(name, stand_in):
    """A with_class that puts stand_in(the template's method) in the place
    of the method `name`."""
    def with_class(cls):
        setattr(cls, name, stand_in(getattr(cls, name)))
    return with_class


def _of_object(name, stand_in):
    """_in_place_of's stand-in of a method of an object of the store:
    `stand_in` for the object `name`, the method itself for every other."""
    return lambda method: lambda self, object_name, *args: (
        stand_in if object_name == name else method)(self, object_name, *args)


def _held_until(run, end):
    """Asserts that of the run's calls of the store none up to the read of
    task.securelock finds the request digest key held, each one after it
    does before the call `end` (its kind and name), and neither that one nor
    a later one, exit() among them, does."""
    calls = run.request_key_held
    names = [(kind, name) for kind, name, _ in calls]
    opened, let_go = names.index(("get", TASK)) + 1, names.index(end)
    assert [held for _, _, held in calls] == (
        [False] * opened + [True] * (let_go - opened) + [False] * (len(calls) - let_go)), names


def _let_go(run):
    """Asserts that the app holds no request digest key and that the one
    bytearray the reading answered holds 32 zero bytes."""
    (key,) = run.request_keys
    assert run.namespace["app"].request_digest_key is None
    assert _zero(key) and len(key) == 32


def _patched(monkeypatch, module, name, value):
    return dict(before_start=lambda mods: monkeypatch.setattr(mods[module], name, value))


# What the check answers: (the run's options, code, text).
CHECKED = {
    "an order that runs": (lambda patch: {}, "0", None),
    "a payload under another digest": (
        lambda patch: dict(checksums=(checksum("payload", "another"), checksum("input", ""))), "6",
        "PAYLOAD CHECKSUM DOESN'T MATCH"),
    "an input under another digest": (
        lambda patch: dict(checksums=(checksum("payload", RECORDING), checksum("input", "another"))), "7",
        "INPUT CHECKSUM DOESN'T MATCH"),
    "a payload string without a checksum": (
        lambda patch: dict(checksums=("", checksum("input", ""))), "6", "PAYLOAD CHECKSUM DOESN'T EXIST"),
    "a payload that is no UTF-8": (lambda patch: dict(payload=b"\xff"), "6", "PAYLOAD DOES NOT DECRYPT TO UTF-8 TEXT"),
    "an input that is no UTF-8": (lambda patch: dict(input_data=b"\xc3\x28"), "7",
                                  "INPUT DOES NOT DECRYPT TO UTF-8 TEXT"),
    "a check that raises": (lambda patch: _patched(patch, "task_digest", "checksum_holds", _raising()), "1",
                            "ENCLAVE ERROR: the call did not answer"),
}


@pytest.mark.parametrize("case", sorted(CHECKED))
def test_after_the_check_whatever_it_answered_the_securelock_holds_no_request_digest_key(
        monkeypatch, capsys, tmp_path, case):
    given, code, text = CHECKED[case]
    options = dict({"payload": RECORDING, "input_data": "", "backend": RECORDING_BACKEND}, **given(monkeypatch))
    run = run_main(monkeypatch, capsys, tmp_path, seek=lambda namespace: places_of(namespace, _secrets()), **options)
    assert run.code == code and (text is None or run.result == text)
    assert ("get", INPUT, True) in run.request_key_held
    _held_until(run, ("get", CLOCK_OBJECT) if text is None else REPORT)
    _let_go(run)
    assert run.sought == [("program" if text is None else "exit", [])]
    if text is not None:
        assert run.program_starts == [] and "run.started" not in [name for name, _, _ in run.store.puts]


def _start_that_fails(probe):
    """SecurelockProbe.start that raises once the ready object is written."""
    probe._app.write_ready("{}")
    raise RuntimeError("the call did not answer")


# The ways out between the opening of task.securelock and the check: (the
# run's options, the code and the text of the result, None where no ready
# object was written and so no result).
READ, HELD = "read_trustedzone_bytes", "forward_bytes"
AN_ERROR = ("1", "ENCLAVE ERROR: the call did not answer")
WAYS_OUT = {
    "a key set that fails its checks": (
        lambda patch: dict(chain={REGISTRY: {"trustedZoneImageKeySet": lambda image_hash, suite: b""}}), None),
    "a key set's read that raises": (
        lambda patch: dict(with_class=_in_place_of("_EtnySecureLock__view", lambda method: _raising())), None),
    "a ready object whose sealing raises": (
        lambda patch: _patched(patch, "suite2_handover", "seal_ready", _raising()), None),
    "a ready object whose put raises": (
        lambda patch: dict(with_class=_in_place_of("_EtnySecureLock__put", _of_object("securelock.ready", _raising()))),
        None),
    "a probe whose start raises": (
        lambda patch: dict(before_start=lambda mods: patch.setattr(
            mods["securelock_probe"].SecurelockProbe, "start", _start_that_fails)), AN_ERROR),
    "a wait that raises": (
        lambda patch: dict(with_class=_in_place_of("wait_for_payload_and_input", lambda method: _raising())), AN_ERROR),
    "a payload's object that is absent": (
        lambda patch: dict(with_class=_in_place_of(HELD, _of_object(PAYLOAD, lambda self, name: None))),
        ("1", "ENCLAVE ERROR: the store holds no payload.securelock")),
    "a payload's read that raises": (
        lambda patch: dict(with_class=_in_place_of(READ, _of_object(PAYLOAD, _raising()))), AN_ERROR),
    "a payload's object that does not open": (
        lambda patch: dict(flip=(PAYLOAD,)), ("20", "INVALID PAYLOAD SIGNATURE")),
    "an input's object that is absent": (
        lambda patch: dict(with_class=_in_place_of(HELD, _of_object(INPUT, lambda self, name: None))),
        ("1", "ENCLAVE ERROR: the store holds no input.securelock")),
    "an input's read that raises": (
        lambda patch: dict(with_class=_in_place_of(READ, _of_object(INPUT, _raising()))), AN_ERROR),
    "an input's object that does not open": (
        lambda patch: dict(flip=(INPUT,)), ("20", "INVALID INPUT SIGNATURE")),
}


@pytest.mark.parametrize("case", sorted(WAYS_OUT))
def test_on_every_way_out_before_the_check_the_securelock_holds_no_request_digest_key(monkeypatch, capsys, tmp_path,
                                                                                    case):
    given, end = WAYS_OUT[case]
    run = run_main(monkeypatch, capsys, tmp_path, RECORDING, "",
                   seek=lambda namespace: places_of(namespace, _secrets()), **given(monkeypatch))
    assert run.exit_code == 0 and (None if run.code is None else (run.code, run.result)) == end
    assert run.program_starts == [] and "run.started" not in [name for name, _, _ in run.store.puts]
    # The failure's report, where there is one, begins with no key held.
    _held_until(run, ("exit", None) if end is None else REPORT)
    _let_go(run)
    assert run.sought == [("exit", [])]


# Plaintexts of task.securelock that are refused, in the place of
# task_plaintext().
REFUSED = {
    "the six members": task_plaintext().replace(f',"request_digest_key":"{REQUEST_KEY.hex()}"', ""),
    "a key of upper-case digits": task_plaintext().replace(REQUEST_KEY.hex(), REQUEST_KEY.hex().upper()),
    "another order's": task_plaintext(ORDER_ID + 1),
    "a member before the key": task_plaintext().replace(',"request_digest_key"', ',"x":1,"request_digest_key"'),
    "members that are no JSON": task_plaintext().replace('"handover":3', '"handover":'),
    "members that are no UTF-8": task_plaintext().encode("ascii").replace(b'"handover":3', b'"handover":\xff'),
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_once_a_plaintext_is_refused_nothing_holds_the_key_its_digits_or_the_plaintext(monkeypatch, capsys, tmp_path,
                                                                                      case):
    run = run_main(monkeypatch, capsys, tmp_path, RECORDING, "", task=REFUSED[case],
                   seek=lambda namespace: places_of(namespace, _secrets(plaintext=REFUSED[case])))
    assert run.exit_code == 0 and "Error: TaskRefused" in run.messages
    assert "securelock.ready" not in [name for name, _, _ in run.store.puts] and run.store.payload_asked is False
    assert run.namespace["app"].request_digest_key is None and run.request_keys == []
    assert run.sought == [("exit", [])]


def test_while_the_securelock_waits_one_member_of_the_app_holds_the_key_and_nothing_its_digits_or_the_plaintext(
        monkeypatch, capsys, tmp_path):
    vector = handover_vector()
    seen = []

    def seeking(method):
        def wait(self):
            seen.append(places_of({"app": self}, _secrets(vector.request_key, vector.plaintext)))
            return method(self)
        return wait
    run = run_main(monkeypatch, capsys, tmp_path, RECORDING, "", vector=vector, clock=vector.clock,
                   with_class=_in_place_of("wait_for_payload_and_input", seeking), backend=RECORDING_BACKEND)
    assert run.code == "0" and seen == [["securelock['app'].request_digest_key: the key"]]


@pytest.mark.parametrize("road", ["the file's order", "a session", "a start that names a state registry"])
def test_at_the_program_s_first_line_nothing_holds_the_request_digest_key_its_digits_or_task_securelock_s_plaintext(
        monkeypatch, capsys, tmp_path, road):
    payload, options, secrets = RECORDING, {}, _secrets()
    if road == "the file's order":
        vector = handover_vector()
        options = dict(vector=vector, clock=vector.clock, backend=RECORDING_BACKEND)
        secrets = _secrets(vector.request_key, vector.plaintext)
    elif road == "a session":
        # A session's first run of a script, on a build that signs its own
        # certificate.
        payload = "record_program_start()\necld.on_input = lambda data: data\n"
        options = dict(session=SESSION, self_signing=True)
    else:
        payload = "ecld.result(first())"
        options = dict(environment={"ESR_CONTRACT_ADDRESS": "0x" + "e5" * 20},
                       backend="def first():\n    record_program_start()\n    return 'done'\n")
    run = run_main(monkeypatch, capsys, tmp_path, payload, "", seek=lambda namespace: places_of(namespace, secrets),
                   **options)
    assert run.code == "0" and run.sought == [("program", [])]
    _held_until(run, ("get", CONFIG if road == "a session" else CLOCK_OBJECT))
    _let_go(run)


def test_places_of_finds_a_value_in_each_form_and_place_it_follows():
    key = bytes(range(200, 232))

    class Holder:
        pass

    holder = Holder()
    holder.items = [{"a": (bytearray(key),)}]

    def refused(digits):
        try:
            raise ValueError("refused")
        except ValueError as error:
            return error
    found = places_of({"holder": holder, "text": f"<{key.hex()}>", "number": int.from_bytes(key, "big"),
                       "error": refused(key.hex().upper()), "other": key[:31]}, {"it": key})
    assert sorted(found) == [
        "securelock['error']<frame refused>['digits']: it", "securelock['holder'].items[0]['a'][0]: it",
        "securelock['number']: it", "securelock['text']: it"]


def test_the_request_digest_key_is_set_after_the_opening_used_by_the_check_alone_and_let_go_by_one_rule():
    source = TEMPLATE.read_text(encoding="utf-8")
    assert [line.strip() for line in source.splitlines() if "self.request_digest_key" in line] == [
        "self.request_digest_key = None",
        "self.request_digest_key = binding.request_digest_key",
        "if self.request_digest_key is not None:",
        "EtnySecureLock.wipe(self.request_digest_key)",
        "self.request_digest_key = None",
        "digest = task_digest.request_digest(self.request_digest_key, role)"]
    # Set in the statement after the opening's.
    opening = _method("__open_task").body
    attempt = next(index for index, node in enumerate(opening) if isinstance(node, ast.Try))
    assert ast.unparse(opening[attempt + 1]) == "self.request_digest_key = binding.request_digest_key"
    # The check: the two reads and the check in one try, the drop its finally.
    check = next(node for node in _method("validate_client_payload").body if isinstance(node, ast.Try))
    assert [ast.unparse(node) for node in check.finalbody] == ["self.drop_request_digest_key()"]
    assert ast.unparse(check.body[-1]) == "end = self.checksum_end(payload_data, input_data)" and check.handlers == []
    # The main block: every step from the opening to the check in one try.
    guard = next(node for node in ast.parse(source).body
                 if isinstance(node, ast.If) and getattr(node.test.left, "id", "") == "__name__")
    (steps,) = [node for node in ast.walk(guard) if isinstance(node, ast.Try)
                and [ast.unparse(last) for last in node.finalbody] == ["app.drop_request_digest_key()"]]
    called = [ast.unparse(node) for node in steps.body if not ast.unparse(node).startswith("logging.")]
    assert called == ["app.prepare_task()", "app.start_probe()", "app.wait_for_payload_and_input()",
                      "app.validate_client_payload()"] and steps.handlers == []


def test_the_module_s_steps_from_its_start_to_the_program_s_first_line():
    main = _main()
    steps = ["EtnySecureLock.suite2_seed_read(f)", "EtnySecureLock.unsafe_suite2_seed()",
             "EtnySecureLock.suite2_key_pair(suite2_seed)", "suite2_seed = None",
             "suite2_key_set.harvest_line(suite2_public_key)", "esr_wallet.derive_wallet_address(private_key_pem)",
             "answered.until_answered(read_bucket_env", "EtnySecureLock.load_node_env(env_content)",
             "app = EtnySecureLock(cert_pem, private_key_pem, suite2_key, swiftStreamClient)",
             "suite2_key = private_key_pem = None", "app.prepare_task()", "app.start_probe()",
             "app.wait_for_payload_and_input()", "app.validate_client_payload()", "app.drop_request_digest_key()",
             "app.execute()"]
    at = 0
    for step in steps:
        assert step in main[at:], step
        at = main.index(step, at) + len(step)
    assert main.index("named_state_registry()") < main.index("open(key_file, 'r+b')"), \
        "the start's answer is asked before the key's file is opened"
    prepare = ast.unparse(_method("prepare_task"))
    assert prepare.index("self.__open_task()") < prepare.index("self.__read_trustedzone_key()")
    opening = _method("__open_task").body
    assert ast.unparse(opening[1]) == "key, self.suite2_key = (self.suite2_key, None)", "the key taken first"
    attempt = next(node for node in opening if isinstance(node, ast.Try))
    assert ast.unparse(attempt.handlers[0].type) == "BaseException"
    assert [ast.unparse(n) for n in attempt.handlers[0].body] == ["EtnySecureLock.clear_frames_of(error)", "raise"]
    assert [ast.unparse(n) for n in attempt.finalbody] == ["key = None"]
    configure = _method("configure_state_registry").body
    assert ast.unparse(configure[1]) == "identity, self.private_key_pem = (self.private_key_pem, None)"
    execute = ast.unparse(_method("execute"))
    assert execute.index("self.configure_state_registry()") < execute.index("run_session(self, config)")
    assert execute.rindex("self.configure_state_registry()") < execute.index("self.mark_start()")
