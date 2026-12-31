"""The template's securelock run as its __main__ block over one order: the
harness of the tests that run the whole securelock
(test_f_log_confidentiality.py, test_f_securelock_mark.py).

securelock.py.tmpl is rendered as a build of the road of the CAS session
(build_road): its ValidatorRegistry cas_answers.VALIDATORS baked, so it
loads the key, the certificate and its suite-2 seed from the session paths,
which the harness maps to files of its own, checks the CAS against the
stand-ins of tests/cas_answers.py (the three variables of the session's
environment, the ValidatorRegistry's and its key store's calls, the member's
port) and reads the trustedzone's key set on the attested road (K1 to K7);
or, for a build that signs its own certificate, rendered with no
ValidatorRegistry, its key-generation module the stand-in KeyModule. It is
executed as __main__ with stand-ins for web3 (the answers of one order: the
release's PoX with the order, its request's stamp and the request's
DORequestData log of suite 2's strings, and the Image Registry with the
trustedzone's key set and its session name), the file store_credential
reads (one of the test's own, absent unless the run gives its bytes),
swift_stream_service (esr_local's MemSwift, which plays the
trustedzone of the hand-over of suite 2: it holds task.securelock sealed to
the securelock's key, its seven members with the request digest key
REQUEST_KEY, opens the ready object the securelock writes and then
seals the forward objects under Kf in the order of one run, numbered from
0: on a session session.config, then the clock, the payload, the input and
each session input after a clock of its own; or the securelock's image,
order and task.securelock of spec handover.json's vectors, handover_vector),
exit() and time.sleep (capped at 0.02 s). The request's checksums are the
digests of its payload and input under that key (tests/request_digest.py).
A payload, or a function of a backend staged for the run, calls
record_program_start() (a builtin the harness installs) to record its
start. The securelock modules are loaded anew from src/."""
import builtins
import collections
import ctypes
import gc
import hashlib
import importlib
import importlib.util
import json
import logging
import os
import re
import sys
import threading
import time
import types
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from tests import cas_answers
from tests.f_session_support import SRC, load_modules, pieces_of, stage_backend
from tests.litvm_checkout import suite2_spec
from tests.request_digest import request_digest, request_digest_key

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
# The order's DO request and the block its stamp names.
DO_REQUEST = 7
REQUEST_BLOCK = 30001100
RENDERED = {
    "__NETWORK_TYPE__": "testnet",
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
# The key-generation module of a build that signs its own certificate.
KEY_MODULE = "/etny-securelock/get_sgx_report.so"
SL_SEED = hashlib.sha256(b"log confidentiality securelock seed").digest()
TZ_SEED = hashlib.sha256(b"log confidentiality trustedzone seed").digest()
# The request digest key of the order's client challenge, which
# task.securelock carries.
REQUEST_KEY = request_digest_key(b"securelock main client challenge")[1]
# The clock the trustedzone seals before the payload, in the form of spec
# handover.json clock.plaintext.
CLOCK_BLOCK = 30001185
CLOCK_HASH = hashlib.sha256(b"securelock main clock").hexdigest()
CLOCK = f'{{"order_id":{ORDER_ID},"block":{CLOCK_BLOCK},"hash":"{CLOCK_HASH}"}}'
# The store names of the forward objects as the Python stack writes them.
CONFIG = "session.config.securelock"
CLOCK_OBJECT = "task.clock.securelock"
PAYLOAD = "payload.securelock"
INPUT = "input.securelock"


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


def bytes_of(value):
    return value.encode("utf-8") if isinstance(value, str) else value


def cut_after(given, name):
    """An answer of the store that gives the bytes `given` and then ends
    without its other bytes: the error of a read the store does not answer
    to its end."""
    yield given
    raise ConnectionError(f"the answer of {name} ended partway")


def checksum(role, plaintext, key=REQUEST_KEY):
    """The checksum a request's string of `role` ("payload" or "input")
    carries for `plaintext`: its digest under `key`."""
    return request_digest(key, role, plaintext)


def task_plaintext(order_id=ORDER_ID, declared=(0, 0), key=REQUEST_KEY):
    """The plaintext of task.securelock as the trustedzone writes it for
    `order_id`, the declared commits and new keys `declared` and the request
    digest key `key`."""
    return json.dumps({"order_id": order_id, "challenge": CHALLENGE, "caller": OWNER, "handover": 3,
                       "commits": declared[0], "new_keys": declared[1], "request_digest_key": key.hex()},
                      separators=(",", ":"))


def handover_vector():
    """The order of spec handover.json's vectors as run_main's `vector`: the
    order id, the chain id, the PoX, the securelock image's seed (spec
    key-set.json), task.securelock's envelope and plaintext, the PSK, its id,
    the clock's plaintext and the request digest key of spec
    proof-tags.json."""
    unhex = lambda text: bytes.fromhex(text.removeprefix("0x"))
    v = suite2_spec("handover.json")["vectors"]
    return SimpleNamespace(
        order_id=v["orderId"], chain_id=v["chainId"], pox=v["pox"],
        seed=unhex(suite2_spec("key-set.json")["vectors"]["images"]["securelock"]["seed"]),
        task=unhex(v["task"]["envelope"]), plaintext=v["task"]["plaintext"], psk=unhex(v["task"]["psk"]),
        psk_id=unhex(v["task"]["pskId"]), clock=v["clock"]["plaintext"],
        request_key=unhex(suite2_spec("proof-tags.json")["vectors"]["requestDigestKey"]["key"]))


def _of_src(path):
    return Path(path or ".").resolve().parent == SRC.resolve()


def places_of(namespace, secrets):
    """The places of the securelock that hold a value of `secrets` ({name:
    bytes}): `namespace`, the template's module as it runs, and every module
    of src/ loaded beside it. A place holds a value where bytes, a bytearray
    or a memoryview hold its bytes or its hex digits of either case, where a
    text does, or where an int is its number. Followed are dicts, lists,
    tuples, sets, deques, an object's attributes, the classes and the
    functions of src/ (a function's defaults and closure), a bound method's
    object, and an exception's arguments, its chained exceptions and the
    locals of its traceback's frames; the store of the harness is not."""
    modules = {name: vars(module) for name, module in list(sys.modules.items())
               if isinstance(module, types.ModuleType) and _of_src(getattr(module, "__file__", None))}
    store = namespace.get("swiftStreamClient")
    pending = [("securelock", namespace)] + list(modules.items())
    seen, found = {id(store): store}, []

    def held(value):
        if isinstance(value, (bytes, bytearray, memoryview, str)):
            data = value.encode("utf-8", "surrogatepass") if isinstance(value, str) else bytes(value)
            return [name for name, secret in secrets.items()
                    if secret in data or secret.hex().encode("ascii") in data.lower()]
        if type(value) is int:
            return [name for name, secret in secrets.items() if value == int.from_bytes(secret, "big")]
        return []

    def parts(value):
        if isinstance(value, dict):
            yield from ((f"[{key!r}]"[:40], item) for key, item in list(value.items()))
            yield from (("<key>", key) for key in list(value))
        elif isinstance(value, (list, tuple, set, frozenset, collections.deque)):
            yield from ((f"[{index}]", item) for index, item in enumerate(list(value)))
        elif isinstance(value, types.FunctionType):
            if _of_src(value.__code__.co_filename):
                yield "<defaults>", (value.__defaults__, value.__kwdefaults__)
                yield from (("<closure>", cell.cell_contents) for cell in value.__closure__ or ()
                            if cell != types.CellType())
        elif isinstance(value, types.MethodType):
            yield "<self>", value.__self__
        elif isinstance(value, type):
            if value.__module__ == "__main__" or value.__module__ in modules:
                yield from ((f".{name}", item) for name, item in list(vars(value).items()))
        elif not isinstance(value, types.ModuleType):
            if isinstance(value, BaseException):
                yield "<args>", (value.args, value.__cause__, value.__context__)
                tb = value.__traceback__
                while tb is not None:
                    yield f"<frame {tb.tb_frame.f_code.co_name}>", dict(tb.tb_frame.f_locals)
                    tb = tb.tb_next
            yield from ((f".{name}", item) for name, item in list(getattr(value, "__dict__", {}).items()))

    while pending:
        at, value = pending.pop()
        found += [f"{at}: {name}" for name in held(value)]
        if id(value) in seen or isinstance(value, (bytes, bytearray, memoryview, str, int)):
            continue
        seen[id(value)] = value
        pending += [(at + step, item) for step, item in parts(value)]
    return found


# The measurement and the identity scalar KeyModule answers.
MR_ENCLAVE = hashlib.sha256(b"securelock main measurement").hexdigest()
IDENTITY_SCALAR = hashlib.sha384(b"securelock main identity scalar").hexdigest()


class KeyModule:
    """The key-generation module of a build that signs its own certificate
    as ctypes.CDLL gives it: get_mr_enclave and get_mr_signer answer hex
    digits, derive_identity_scalar(role) and derive_suite2_seed(role) the
    address of a buffer of the module's own (`scalar`, `seed`) of
    IDENTITY_SCALAR's 96 digits and SL_SEED's 64, each with a NUL; `roles`
    holds the roles asked, in order."""

    def __init__(self):
        self.scalar = ctypes.create_string_buffer(IDENTITY_SCALAR.encode("ascii"), 97)
        self.seed = ctypes.create_string_buffer(SL_SEED.hex().encode("ascii"), 65)
        self.roles = []
        self.get_mr_enclave = lambda: MR_ENCLAVE.encode("ascii")
        self.get_mr_signer = lambda: MR_ENCLAVE[::-1].encode("ascii")
        self.derive_identity_scalar = self._answer(self.scalar)
        self.derive_suite2_seed = self._answer(self.seed)

    def _answer(self, buffer):
        def derive(role):
            self.roles.append(role)
            return ctypes.addressof(buffer)
        return derive


def holders_of(record, index):
    """The objects other than the list `record` and this call's frame that
    hold record[index], after a collection."""
    gc.collect()
    here = sys._getframe()
    return [holder for holder in gc.get_referrers(record[index]) if holder is not record and holder is not here]


class _SeedFile:
    """The seed file as the template opened it, each buffer its readinto
    wrote into recorded in `buffers` (the bytearray under a view)."""

    def __init__(self, file, buffers):
        self.file = file
        self.buffers = buffers

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.file.close()

    def readinto(self, buffer):
        self.buffers.append(memoryview(buffer).obj)
        return self.file.readinto(buffer)

    def read(self, *args):
        return self.file.read(*args)

    def truncate(self, size):
        return self.file.truncate(size)


class _SecretFile:
    """A secret's file as the template opened it (the identity key's, or
    the seed's under a _SeedFile): each read recorded in `reads`, each
    truncate in `truncates`; a truncate raises OSError where `unemptied`,
    and leaves the file's bytes as they are where `kept` (a file a second
    open reads bytes of)."""

    def __init__(self, file, opened, unemptied, kept=False):
        self.file = file
        self.opened = opened
        self.unemptied = unemptied
        self.kept = kept

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.file.close()

    def close(self):
        self.file.close()

    def read(self, *args):
        self.opened.reads.append(args)
        return self.file.read(*args)

    def readinto(self, buffer):
        self.opened.reads.append(len(buffer))
        return self.file.readinto(buffer)

    def truncate(self, size):
        self.opened.truncates.append(size)
        if self.unemptied:
            raise OSError("the file system does not empty the file")
        if self.kept:
            return size
        return self.file.truncate(size)


def map_credential(monkeypatch, tmp_path, credential):
    """src/store_credential.py imported (its directory on sys.path), its
    baked path read as ecld/store.json under `tmp_path`, which holds the
    bytes `credential`, or is not there where None."""
    reader = importlib.import_module("store_credential")
    at = tmp_path / "ecld" / "store.json"
    at.unlink(missing_ok=True)
    if credential is not None:
        at.parent.mkdir(exist_ok=True)
        at.write_bytes(credential)
    monkeypatch.setattr(reader, "open", lambda path, *args: builtins.open(
        at if path == reader.STORE_CREDENTIAL_PATH else path, *args), raising=False)


def store_service(endpoint, access_key, secret_key):
    """The securelock's own SwiftStreamService (src/swift_stream_service.py,
    loaded under a name of its own beside the harness's stand-in)."""
    spec = importlib.util.spec_from_file_location("securelock_store_service", SRC / "swift_stream_service.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.SwiftStreamService(endpoint, access_key, secret_key)


def web3_modules(answers, events, block_number=CLOCK_BLOCK):
    """web3 and the modules of it the securelock imports, by name:
    Web3(provider).eth.contract(address=, abi=) answers the calls of
    `answers[address]` through caller(block_identifier=...) and through
    functions.<name>(...).call(block_identifier=...), and holds
    `events[address]` as its events, and eth.block_number is
    `block_number`; web3.exceptions holds ContractLogicError and
    BadFunctionCallOutput, web3.providers.base a JSONBaseProvider."""
    def bound(function):
        return lambda *args: SimpleNamespace(call=lambda block_identifier=None: function(*args))

    class _Contract:
        def __init__(self, functions, contract_events):
            self._functions = functions
            self.functions = SimpleNamespace(**{name: bound(f) for name, f in functions.items()})
            self.events = contract_events

        def caller(self, block_identifier=None):
            return SimpleNamespace(**self._functions)

    class Web3:
        def __init__(self, provider):
            self.provider = provider
            self.middleware_onion = SimpleNamespace(inject=lambda *a, **k: None)
            self.eth = SimpleNamespace(contract=lambda address, abi: _Contract(answers[address], events.get(address)),
                                       block_number=block_number)

        @staticmethod
        def to_checksum_address(address):
            return address

    class JSONBaseProvider:
        pass

    web3 = types.ModuleType("web3")
    middleware = types.ModuleType("web3.middleware")
    middleware.ExtraDataToPOAMiddleware = object()
    exceptions = types.ModuleType("web3.exceptions")
    exceptions.ContractLogicError = type("ContractLogicError", (Exception,), {})
    exceptions.BadFunctionCallOutput = type("BadFunctionCallOutput", (Exception,), {})
    providers = types.ModuleType("web3.providers")
    base = types.ModuleType("web3.providers.base")
    base.JSONBaseProvider = JSONBaseProvider
    providers.base = base
    web3.Web3 = Web3
    web3.middleware, web3.exceptions, web3.providers = middleware, exceptions, providers
    return {"web3": web3, "web3.middleware": middleware, "web3.exceptions": exceptions, "web3.providers": providers,
            "web3.providers.base": base}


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
def captured(capsys):
    """stdout, stderr and the logging module while the block runs, at any
    level; yields the namespace that holds them after the block, its
    messages the logging module's so far while the block runs."""
    capsys.readouterr()
    records = _Records()
    root = logging.getLogger()
    level = root.level
    root.addHandler(records)
    root.setLevel(logging.DEBUG)
    out = SimpleNamespace(messages=records.messages)
    try:
        yield out
    finally:
        root.removeHandler(records)
        root.setLevel(level)
        written = capsys.readouterr()
        out.text = "\n".join([written.out, written.err, *records.texts])


# The template's line its main block begins on.
MAIN_GUARD = "if __name__ == '__main__':\n"


def run_main(monkeypatch, capsys, tmp_path, payload, input_data, session=None, inputs=(), config_text=None,
             request_session=None, clock=CLOCK, flip=(), checksums=None, later=None, refuse=None,
             failing_checks=None, chain=None, validator_registry=None, cas=True, environment=None,
             declared=(0, 0), hold_beats=False, busy_wait=None, task_order=ORDER_ID, self_signing=False,
             before_start=None, watch_key=False, backend=None, unemptied=(), uncaught=False, vector=None, task=None,
             with_class=None, seek=None, network_type="testnet", env_lines=(), kept=(), failing_reads=None,
             broken_reads=None, credential=None, client=None):
    """The template's securelock run as __main__ over one order: `payload`
    and `input_data` sealed under Kf as the trustedzone hands them over once
    the securelock's ready object opened, the order's metadata their
    checksums under the request digest key task.securelock carries (or
    `checksums`, the payload's and the input's); with
    `session` (a session.config, compact JSON of it sealed, or `config_text`
    as its plain text) a session whose inputs are `inputs` (text, or bytes
    sealed as they are). The request's input string opens a session
    (`v4s:`) where `request_session`, or where it is None and a config is
    given. `clock` is the
    clock's plaintext, None for no clock object; the forward objects named
    in `flip` are sealed with one bit of their last byte changed; `later`
    maps a back object's name to the forward objects (name, plaintext)
    sealed once the store took it; `refuse` maps a name to the number of its
    first puts the store refuses; `failing_checks` maps a name to the
    number of its first presence checks that raise ConnectionError, and
    `failing_reads` to the errors its first reads raise, in turn;
    `broken_reads` maps a forward object's name to the number of its first
    reads whose answer ends partway (cut_after). `chain`
    maps a contract's address to calls (name: function) that stand beside
    or in the place of the order's; `validator_registry` is the
    ValidatorRegistry the template bakes, none where empty, and where None
    cas_answers.VALIDATORS, or none where `self_signing`; where `cas` and a
    ValidatorRegistry is baked the CAS check is answered by the stand-ins of
    tests/cas_answers.py (the session's three variables in the process
    environment, the calls of VALIDATORS and of its key
    store, the member's port, and the session name of the trustedzone's
    image); `network_type` the network type the template bakes;
    `env_lines` lines of the bucket's .env after its ETNY_ORDER_ID line;
    `environment` holds variables of the process environment of the run,
    over those of the CAS session; `declared` the
    commits and new keys task.securelock declares; where `hold_beats` the
    store answers no put of the heartbeat until the program calls
    record_program_start(); `busy_wait` the probe's BUSY_BEAT_WAIT_SECONDS
    for the run; `task_order` the order task.securelock is sealed for;
    where `self_signing` the build signs its own certificate, its
    key-generation module a KeyModule; `before_start` a function of the
    loaded modules called before the template runs; where `watch_key`, at
    the read of the payload, at the program's start, at the put of the
    result and at exit(), held records (when, the module's and the app's
    names of a seed or a key and the state module's run's identity key, the
    holders_of each private key the template derived), and, of a build that
    signs its own certificate, derived_held records (when, the holders_of
    each key generate_cert_from_mrenclave answered); `backend` the source of
    a backend staged for the executor (stage_backend) under tmp_path/staged;
    `unemptied` the session paths (KEY_FILE, SEED_FILE) whose truncate
    raises OSError, `kept` those whose truncate leaves their bytes, which a
    second open reads; where `uncaught`, an exception that leaves the template,
    which ends a process with status 1, is answered as `uncaught` in the
    place of being raised; `vector` a handover_vector(), whose order, chain,
    PoX, seed, task.securelock and request digest key take the place of the
    harness's; `task` the plaintext of task.securelock in the place of
    task_plaintext's; `with_class` a function called with the template's
    class once it is defined, before the main block; `seek` a function called
    with the template's namespace at each record_program_start() and at
    exit(); `credential` the bytes of the file store_credential finds at its
    baked path, None for no file there; `client` a function called with the
    store of the harness and the arguments of the template's
    SwiftStreamService, whose answer is the template's store client in the
    place of that store.

    Returns what was written (text, and messages: the logging module's), the
    exit code, the keys of the hand-over, the store (its puts in order as
    (name, bytes, taken), the names it was asked for, the forward objects as
    sealed (name, counter)), the names of the puts taken when each
    record_program_start() was called, and the result and code as the
    trustedzone opens them under Kb (back(name) gives an object's text and
    counter); the template's module namespace, the seeds and the private
    keys of KEM.key_pair's calls in the run, the seed file's opens (their
    arguments and the buffers read into), the key file's and the seed file's
    opens as secret_opens (path, arguments, reads, truncates), held,
    derived and derived_held, the KeyModule, the request digest keys the
    readings of task.securelock's plaintext answered (request_keys, the
    bytearrays the securelock holds), and request_key_held: at each call of
    the store but the heartbeat's its (kind, name, whether the app or one of
    those bytearrays holds a key then), and ("exit", None, the same) at
    exit(); sought, the answers of `seek` as (when, answer); clients, the
    arguments of each SwiftStreamService the template made, with the
    messages logged before it; and the checksums of the request's strings,
    the payload's and the input's."""
    if backend is not None:
        stage_backend(monkeypatch, tmp_path / "staged", backend)
    mods = load_modules(monkeypatch)
    kem, handover, key_set = mods["suite2_kem"].KEM, mods["suite2_handover"], mods["suite2_key_set"]
    order_id, chain_id, pox, sl_seed, request_key = ORDER_ID, CHAIN_ID, POX, SL_SEED, REQUEST_KEY
    if vector is not None:
        order_id, chain_id, pox, sl_seed = vector.order_id, vector.chain_id, vector.pox, vector.seed
        request_key = vector.request_key
    _, sl_public = kem.key_pair(sl_seed)
    tz_private, tz_public = kem.key_pair(TZ_SEED)
    seeds, key_pairs, watched, derived, derived_held = [], [], [], [], []
    request_keys, request_key_held, sought = [], [], []
    real_read_task = handover.read_task

    def recorded_read_task(plaintext, order):
        binding = real_read_task(plaintext, order)
        request_keys.append(binding.request_digest_key)
        return binding
    monkeypatch.setattr(handover, "read_task", recorded_read_task)

    def note_request_key(kind, name=None):
        """Whether the request digest key is held at this point of the run,
        noted in request_key_held."""
        held = getattr(namespace.get("app"), "request_digest_key", None) is not None
        request_key_held.append((kind, name, held or any(any(key) for key in request_keys)))

    def seek_at(when):
        if seek is not None:
            sought.append((when, seek(namespace)))
    real_key_pair = kem.key_pair

    def recorded_key_pair(seed):
        seeds.append(seed)
        pair = real_key_pair(seed)
        key_pairs.append(pair[0])
        return pair
    monkeypatch.setattr(kem, "key_pair", recorded_key_pair)

    def watch(when):
        if not watch_key:
            return
        app = namespace.get("app")
        names = {name: namespace.get(name) for name in ("suite2_seed", "suite2_key", "private_key_pem")}
        names.update({f"app.{name}": getattr(app, name, None) for name in ("suite2_key", "private_key_pem")})
        names["ecld_state._run.identity_priv"] = getattr(mods["ecld_state"]._run, "identity_priv", None)
        watched.append((when, names, [holders_of(key_pairs, index) for index in range(len(key_pairs))]))
        derived_held.append((when, [holders_of(derived, index) for index in range(len(derived))]))
    for name in ("models", "log_text", "answered", "bounded_http", "chain_rpc", "store_credential"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    map_credential(monkeypatch, tmp_path, credential)
    registry = validator_registry if validator_registry is not None else (
        "" if self_signing else cas_answers.VALIDATORS)
    answers_cas = cas and bool(registry)
    if answers_cas:
        # The module the template imports, its member's port the stand-in.
        monkeypatch.setattr(importlib.import_module("bounded_http"), "exchange",
                            cas_answers.Member(["quote"] * 4).exchange)
    monkeypatch.setattr(mods["etny_session_exec"], "TICK_SECONDS", 0.02)
    monkeypatch.setattr(mods["securelock_probe"], "HEARTBEAT_PERIOD_SECONDS", 0.02)
    monkeypatch.setattr(mods["securelock_probe"], "IDLE_TAIL_SECONDS", 0.04)
    if busy_wait is not None:
        monkeypatch.setattr(mods["securelock_probe"], "BUSY_BEAT_WAIT_SECONDS", busy_wait)
    real_sleep = time.sleep
    monkeypatch.setattr(time, "sleep", lambda seconds: real_sleep(min(seconds, 0.02)))
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)
    monkeypatch.setattr(threading, "excepthook", threading.excepthook)
    for name in ("ESR_CONTRACT_ADDRESS", "ECAS_CAS_QUOTE", "ECAS_ATTEST_SESSION", "ECAS_ENCLAVE_NONCE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ETNY_ORDER_ID", str(order_id))
    for name, value in dict(cas_answers.environment() if answers_cas else {}, **(environment or {})).items():
        monkeypatch.setenv(name, value)

    if vector is not None:
        task_envelope, psk, psk_id = vector.task, vector.psk, vector.psk_id
    else:
        task_envelope, task_context = handover.seal_envelope(
            sl_public, handover.KIND_TASK, 1, task_order,
            bytes_of(task_plaintext(task_order, declared) if task is None else task), chain_id, pox)
        psk = mods["suite2_hpke"].export(task_context, handover.PSK_LABEL, handover.PSK_BYTES)
        psk_id = handover.HANDOVER_LABEL + hashlib.sha256(task_envelope).digest()
    keys = SimpleNamespace(kb=None, kf=None, psk=psk)
    forward = []
    configured = session is not None or config_text is not None
    if configured:
        forward.append((CONFIG, config_text if config_text is not None
                        else json.dumps(session, separators=(",", ":"))))
    if clock is not None:
        forward.append((CLOCK_OBJECT, clock))
    forward += [(PAYLOAD, payload), (INPUT, input_data)]
    for seq, data in enumerate(inputs):
        if clock is not None:
            forward.append((CLOCK_OBJECT, clock))
        forward.append((f"session.input.{seq}.securelock", data))
    later = dict(later or {})
    refused = dict(refuse or {})
    unanswered = dict(failing_checks or {})
    failing = {name: list(errors) for name, errors in (failing_reads or {}).items()}
    broken = dict(broken_reads or {})

    class _Trustedzone(mods["esr_local"].MemSwift):
        """The store, and the trustedzone's end of the hand-over: once the
        ready object is written it opens it and seals the forward objects
        under Kf, and the objects of `later` once the store took their
        back object."""

        def __init__(self):
            super().__init__()
            self.puts = []
            self.gets = []
            self.sealed = []
            self.broken = []
            self.payload_asked = False

        def seal(self, name, plaintext):
            data = handover.seal_object(keys.kf, handover.FORWARD, name, len(self.sealed), bytes_of(plaintext))
            if name in flip:
                data = data[:-1] + bytes([data[-1] ^ 1])
            self._store[f"{BUCKET}/{name}"] = data
            self.sealed.append((name, len(self.sealed)))

        def put_file_content(self, bucket, object_name, prefix, io_obj):
            if hold_beats and object_name == "securelock.heartbeat" and not started.is_set():
                started.wait(30)
            if object_name == "result.trustedzone":
                watch("result")
            if object_name != "securelock.heartbeat":
                note_request_key("put", object_name)
            if refused.get(object_name, 0) > 0:
                refused[object_name] -= 1
                self.puts.append((object_name, io_obj.getvalue(), False))
                return False, f"{object_name} refused"
            answer = super().put_file_content(bucket, object_name, prefix, io_obj)
            self.puts.append((object_name, io_obj.getvalue(), True))
            if object_name == "securelock.ready":
                _, context = handover.open_envelope(io_obj.getvalue(), handover.KIND_READY, order_id, tz_private,
                                                    chain_id, pox, psk, psk_id)
                keys.kf = mods["suite2_hpke"].export(context, handover.FORWARD_LABEL, 32)
                keys.kb = mods["suite2_hpke"].export(context, handover.BACK_LABEL, 32)
                for name, plaintext in forward:
                    self.seal(name, plaintext)
            for name, plaintext in later.pop(object_name, ()):
                self.seal(name, plaintext)
            return answer

        def touch(self, object_name):
            """watch("payload") at the store's first ask of the payload."""
            if object_name == PAYLOAD and not self.payload_asked:
                self.payload_asked = True
                watch("payload")

        def get_file_content_bytes(self, bucket, object_name):
            self.touch(object_name)
            self.gets.append(object_name)
            note_request_key("get", object_name)
            if failing.get(object_name):
                raise failing[object_name].pop(0)
            return super().get_file_content_bytes(bucket, object_name)

        def read_object(self, bucket, object_name, take):
            """The read's answer as SwiftStreamService.read_object gives it:
            the object's bytes (get_file_content_bytes) handed to `take` in
            their pieces (pieces_of), their length stated; an answer of
            `broken_reads` ends partway, half its bytes given."""
            status, data = self.get_file_content_bytes(bucket, object_name)
            if status is not True:
                return status, data
            pieces = pieces_of(data)
            if broken.get(object_name, 0) > 0:
                broken[object_name] -= 1
                self.broken.append(object_name)
                pieces = cut_after(data[:len(data) // 2], object_name)
            return True, take(len(data), pieces)

        def is_object_in_bucket(self, bucket, object_name):
            self.touch(object_name)
            note_request_key("check", object_name)
            if unanswered.get(object_name, 0) > 0:
                unanswered[object_name] -= 1
                raise ConnectionError(f"the store did not answer for {object_name}")
            return super().is_object_in_bucket(bucket, object_name)

    started = threading.Event()
    store = _Trustedzone()
    store._store[f"{BUCKET}/.env"] = b"ETNY_ORDER_ID=%d\n" % order_id + "".join(
        f"{line}\n" for line in env_lines).encode("utf-8")
    store._store[f"{BUCKET}/task.securelock"] = task_envelope
    program_starts = []

    def record_program_start():
        program_starts.append([name for name, _, taken in store.puts if taken])
        watch("program")
        seek_at("program")
        started.set()
    monkeypatch.setattr(builtins, "record_program_start", record_program_start, raising=False)

    payload_sum, input_sum = checksums if checksums is not None else (
        checksum("payload", payload, request_key), checksum("input", input_data, request_key))
    input_suite = "v4s" if (configured if request_session is None else request_session) else "v4"
    strings = {"metadata1": "v3:QmSecurelock:etny-suite-trustedzone:0:0:0x42",
               "metadata2": f"v4:QmPayload:{payload_sum}", "metadata3": f"{input_suite}:QmInput:{input_sum}",
               "metadata4": NODE}
    # The release's PoX: the order, its request's stamp (createdBlock the
    # eighth value) and the one DORequestData log of the request in that
    # block.
    answers = {
        pox: {
            "_getOrder": lambda order: [OWNER, NODE, DO_REQUEST, 9, 1],
            "getDORequestStamp": lambda do_req: (1, 1, 1, 1, 3600, 1, 1700000000, REQUEST_BLOCK, bytes(22), 1),
        },
        REGISTRY: {
            "getLatestTrustedZoneImageCertPublicKey":
                lambda name, version: ("QmTrustedzone", TZ_CERT.decode("ascii"), "QmCompose"),
            "trustedZoneImageKeySet": lambda image_hash, suite: key_set.build_value(tz_public, 1),
            "getTrustedZoneImageSession": lambda image_hash: cas_answers.TRUSTEDZONE_SESSION,
        },
    }
    if answers_cas:
        answers[registry] = cas_answers.registry_calls()
        answers[cas_answers.KEY_STORE] = cas_answers.key_store_calls(
            key_set, lambda: answers[REGISTRY]["trustedZoneImageKeySet"]("QmTrustedzone", key_set.SUITE))
    for address, calls in (chain or {}).items():
        answers[address] = dict(answers.get(address, {}), **calls)

    def request_logs(from_block, to_block, argument_filters):
        held = (from_block, to_block, argument_filters) == (REQUEST_BLOCK, REQUEST_BLOCK, {"doRequestId": DO_REQUEST})
        return [{"args": dict(strings, doRequestId=DO_REQUEST)}] if held else []

    events = {pox: SimpleNamespace(DORequestData=SimpleNamespace(get_logs=request_logs))}
    clients = []

    def store_client(*args, **kwargs):
        clients.append(SimpleNamespace(args=args, kwargs=kwargs, messages=list(run.messages)))
        return store if client is None else client(store, *args, **kwargs)

    swift = types.ModuleType("swift_stream_service")
    swift.SwiftStreamService = store_client
    for name, module in dict(web3_modules(answers, events), swift_stream_service=swift).items():
        monkeypatch.setitem(sys.modules, name, module)

    files = {KEY_FILE: tmp_path / "key.pem", CERT_FILE: tmp_path / "cert.pem", SEED_FILE: tmp_path / "SUITE2_KEY"}
    files[KEY_FILE].write_bytes(SL_KEY)
    files[CERT_FILE].write_bytes(SL_CERT)
    files[SEED_FILE].write_bytes(sl_seed.hex().encode("ascii"))
    real_exists = os.path.exists
    key_module = KeyModule() if self_signing else None
    present = set(files) | ({KEY_MODULE} if self_signing else set())
    monkeypatch.setattr(os.path, "exists", lambda path: path in present or real_exists(path))
    if self_signing:
        real_cdll = ctypes.CDLL
        monkeypatch.setattr(ctypes, "CDLL", lambda path, *args, **kwargs:
                            key_module if path == KEY_MODULE else real_cdll(path, *args, **kwargs))
    seed_opens, secret_opens = [], []

    def open_mapped(path, *args, **kwargs):
        opened = builtins.open(files.get(path, path), *args, **kwargs)
        if path not in (KEY_FILE, SEED_FILE):
            return opened
        secret_opens.append(SimpleNamespace(path=path, args=args, kwargs=kwargs, reads=[], truncates=[]))
        secret = _SecretFile(opened, secret_opens[-1], path in unemptied, path in kept)
        if path != SEED_FILE:
            return secret
        seed_opens.append(SimpleNamespace(args=args, kwargs=kwargs, buffers=[]))
        return _SeedFile(secret, seed_opens[-1].buffers)

    def exit_with(code=None):
        watch("exit")
        note_request_key("exit")
        seek_at("exit")
        raise SystemExit(code)

    source = TEMPLATE.read_text(encoding="utf-8")
    for token, value in dict(RENDERED, __VALIDATOR_REGISTRY_ADDRESS__=registry, __NETWORK_TYPE__=network_type,
                             __SMART_CONTRACT_ADDRESS__=pox, __CHAIN_ID__=str(chain_id)).items():
        source = source.replace(token, value)
    if with_class is not None:
        assert source.count(MAIN_GUARD) == 1, "the template's main block begins on one line"
        source = source.replace(MAIN_GUARD, "with_class(EtnySecureLock)\n" + MAIN_GUARD)
    assert not re.search(r"__[A-Z][A-Z0-9_]*__", source), "every token of the template is rendered"
    namespace = {"__name__": "__main__", "__file__": str(SRC / "securelock.py"),
                 "__builtins__": builtins, "open": open_mapped, "exit": exit_with, "with_class": with_class}
    if before_start is not None:
        before_start(mods)

    def record_derived(frame, event, arg):
        """The key of each answer of generate_cert_from_mrenclave, recorded
        in `derived` as the call returns."""
        if event == "return" and frame.f_code.co_name == "generate_cert_from_mrenclave" and arg is not None:
            derived.append(arg[0])
    profile = sys.getprofile()
    if self_signing and watch_key:
        sys.setprofile(record_derived)
    with captured(capsys) as run:
        run.uncaught = None
        try:
            exec(compile(source, str(TEMPLATE), "exec"), namespace)
            run.exit_code = None
        except SystemExit as stop:
            run.exit_code = stop.code
        except Exception as error:
            if not uncaught:
                raise
            run.exit_code, run.uncaught = None, error
        finally:
            sys.setprofile(profile)
    run.store = store
    run.keys = keys
    run.program_starts = program_starts
    run.namespace = namespace
    run.seeds, run.key_pairs, run.seed_opens, run.held = seeds, key_pairs, seed_opens, watched
    run.secret_opens, run.derived, run.derived_held = secret_opens, derived, derived_held
    run.key_module = key_module
    run.request_keys, run.request_key_held, run.sought = request_keys, request_key_held, sought
    run.clients = clients
    run.checksums = (payload_sum, input_sum)
    run.harvest_line = key_set.harvest_line(sl_public)
    stored = lambda name: store._store.get(f"{BUCKET}/{name}")

    def back(name):
        plaintext, counter = handover.open_object(stored(name), keys.kb, handover.BACK, name)
        return plaintext.decode("utf-8"), counter

    run.back = back
    run.opened = lambda name: back(name)[0]
    run.result = run.opened("result.trustedzone") if stored("result.trustedzone") else None
    run.code = run.opened("result_code.trustedzone") if stored("result_code.trustedzone") else None
    return run
