"""Stand-ins shared by the WS-F tests (test_f_*.py): the securelock sources
loaded fresh, a backend staged for the executor, a recording MemSwift, the
heartbeat reader of
pox-smart-contract-litvm spec/heartbeat.json, a session environment over esr_local with the
state registry configured, and the securelock app as the session executor
and the probe see it (the trustedzone objects it verifies, the objects it
pushes)."""
import base64
import importlib
import io
import json
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SRC = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py/commands/pynithy/build/securelock/src"
# The local emulation beside the securelock's sources, outside its image:
# esr_local and local_api.
LOCAL = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py/commands/local"
MODULES = ("suite2_key_set", "suite2_kem", "suite2_hpke", "suite2_handover", "task_digest", "answered",
           "payload_form", "etny_exec", "esr_wallet", "ecld_state", "esr_local", "securelock_probe",
           "etny_session_exec", "local_api")
# The backend's modules the executor imports at its load.
BACKEND_MODULES = ("serverless", "serverless.backend")
# The registry, chain id and order of the state module's runs in the tests
# (spec session-commits.json registry, chainId, orderId).
REGISTRY = "0x1dc58496ed1ca66fd1e0b51fa28a9e7451970843"
CHAIN_ID = 31337

ORDER_ID = 4101
CHALLENGE = "k7p2x9qv4m1zr8t3hw6n"
BUCKET = "ecld-local"
CALLER = "0x" + "11" * 20
IDENTITY = b"ecld-local-test-identity-key-0001"
# The clock FakeApp stages before the payload (spec handover.json
# clock.plaintext), its store name and the mark's.
CLOCK = "task.clock.securelock"
CLOCK_TEXT = f'{{"order_id":{ORDER_ID},"block":30001185,"hash":"{"ab" * 32}"}}'
MARK = "run.started"
# The end mark_start answers for a clock object that is absent or does not
# open: the template's EtnySecureLock.CLOCK_END.
CLOCK_END = (20, "INVALID CLOCK SIGNATURE")


def load_modules(monkeypatch, scripts=False):
    """The securelock modules and the local emulation's imported anew, as a
    dict by name; where `scripts`, the executor told that a script runs by
    the securelock's own call (etny_exec.let_scripts_run), as the template's
    main block tells it on a build that signs its own certificate."""
    monkeypatch.syspath_prepend(str(LOCAL))
    monkeypatch.syspath_prepend(str(SRC))
    for name in MODULES:
        sys.modules.pop(name, None)
    modules = {name: importlib.import_module(name) for name in MODULES}
    if scripts:
        modules["etny_exec"].let_scripts_run()
    return modules


# The most bytes of a read of the store's answer (swift_stream_service
# PIECE_BYTES).
PIECE_BYTES = 1024 * 1024


def pieces_of(data):
    """The pieces of the store's answer of `data`, each of at most
    PIECE_BYTES, as SwiftStreamService.read_object hands them on."""
    return (data[at:at + PIECE_BYTES] for at in range(0, len(data), PIECE_BYTES))


def in_pieces(store):
    """`store` answering read_object as SwiftStreamService does: the bytes
    its get_file_content_bytes answers handed to take(stated, pieces) in the
    pieces of pieces_of, their length stated."""
    def read_object(bucket, name, take):
        status, data = store.get_file_content_bytes(bucket, name)
        return (True, take(len(data), pieces_of(data))) if status is True else (status, data)
    store.read_object = read_object
    return store


def stage_backend(monkeypatch, directory, source):
    """`source` staged as the backend the executor loads next:
    serverless/__init__.py and serverless/backend.py under `directory`,
    `directory` on sys.path, and the backend's modules out of sys.modules
    before the load and at the test's end (each set and then deleted under
    monkeypatch, so that its undo deletes whatever the test loaded under the
    name).
    Answers the backend's file."""
    package = directory / "serverless"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "backend.py").write_text(source, encoding="utf-8")
    monkeypatch.syspath_prepend(str(directory))
    for name in BACKEND_MODULES:
        monkeypatch.setitem(sys.modules, name, None)
        monkeypatch.delitem(sys.modules, name)
    return package / "backend.py"


def decode_beat(body_base64, key, aad):
    """heartbeat.json's readerRule: the nonce from the first 12 bytes, the
    record decrypted under the key and AAD, seq equal to the nonce."""
    body = base64.b64decode(body_base64, validate=True)
    assert len(body) == 60
    nonce = body[:12]
    text = AESGCM(key).decrypt(nonce, body[12:], aad.encode("utf-8")).decode("ascii")
    seq = int(text[11:21])
    assert int.from_bytes(nonce, "big") == seq and nonce[:4] == b"\0" * 4
    return {"seq": seq, "busy": int(text[22]), "runs": int(text[24:30]), "phase": text[31], "text": text}


def session_env(monkeypatch, tick=0.02, period=0.02, tail=0.04, scripts=True, **options):
    """The securelock modules with the session tick, the heartbeat period
    and the idle tail shortened, the executor told that a script runs where
    `scripts` (load_modules), a recording MemSwift, esr_local's registry and
    web3, and ecld_state configured for a session of ORDER_ID on CHAIN_ID and
    REGISTRY for CALLER (`options` beside), its save envelopes sealed by the
    newest app `app(**kwargs)` gave (a FakeApp over the store);
    config(close_after_seconds, max_messages) gives a session's config."""
    m = load_modules(monkeypatch, scripts=scripts)
    ecld_state, esr_local = m["ecld_state"], m["esr_local"]
    monkeypatch.setattr(m["etny_session_exec"], "TICK_SECONDS", tick)
    monkeypatch.setattr(m["securelock_probe"], "HEARTBEAT_PERIOD_SECONDS", period)
    monkeypatch.setattr(m["securelock_probe"], "IDLE_TAIL_SECONDS", tail)
    swift = recording_swift(esr_local.MemSwift)
    reg = esr_local.MemRegistry(address=REGISTRY, chain_id=CHAIN_ID)
    web3 = esr_local.MemWeb3(reg)
    apps = []
    settings = dict(identity_priv=IDENTITY, swift_stream_service=swift, bucket=BUCKET, contract_address=REGISTRY,
                    web3=web3, caller=CALLER, chain_id=CHAIN_ID, order_id=ORDER_ID, session=True,
                    answer=answered_at_once, wait=lambda seconds: None,
                    floor=lambda: (apps[-1].clock_block if apps else None) or 0,
                    seal_output=lambda text: apps[-1].seal_output(text))
    settings.update(options)
    ecld_state.configure(**settings)

    def app(**kwargs):
        apps.append(FakeApp(swift, **dict({"caller": CALLER}, **kwargs)))
        return apps[-1]
    return SimpleNamespace(ecld_state=ecld_state, exec_mod=m["etny_session_exec"], m=m,
                           probe_mod=m["securelock_probe"], swift=swift, reg=reg, web3=web3, app=app,
                           config=lambda close_after_seconds=5, max_messages=256: m["suite2_handover"].SessionConfig(
                               close_after_seconds, max_messages))


def wait_for(predicate, seconds=3.0):
    deadline = time.monotonic() + seconds
    while not predicate():
        assert time.monotonic() < deadline, "condition not met in time"
        time.sleep(0.005)


def names(swift, prefix):
    """The object names in the store starting with `prefix`, sorted."""
    return sorted(n[len(BUCKET) + 1:] for n in swift._store if n.startswith(f"{BUCKET}/{prefix}"))


def content(swift, name):
    return swift._store[f"{BUCKET}/{name}"]


def recording_swift(mem_swift_class, put_delay=0.0, refuse=()):
    """An esr_local.MemSwift that also keeps every heartbeat body written,
    in order (`beats`), sleeps `put_delay` on every put and refuses the puts
    of the names in `refuse`."""
    swift = mem_swift_class()
    swift.beats = []
    base_put = swift.put_file_content

    def put_file_content(bucket, object_name, prefix, io_obj):
        if object_name in refuse:
            return False, f"{object_name} refused"
        if put_delay:
            time.sleep(put_delay)
        if object_name == "securelock.heartbeat":
            swift.beats.append(io_obj.getvalue().decode("ascii"))
        return base_put(bucket, object_name, prefix, io_obj)

    swift.put_file_content = put_file_content
    return swift


class FakeApp:
    """The securelock as etny_session_exec and securelock_probe use it:
    stage() places a trustedzone object (its plaintext) in the bucket, the
    clock among them unless `clock` is False; present answers whether the
    bucket holds an object; forward_bytes answers its bytes, None for one
    not staged, and raises ObjectRefused for one staged with refused=True,
    an ECH2 object that does not open; push_to_trustedzone, write_ready and
    mark_start record what the
    securelock writes and write it to the bucket, raising on a refused
    put; seal_output numbers an output as the run's next session.output.<n>
    under one lock and returns its put."""

    def __init__(self, swift, caller=None, payload="", input_data="", binding=True, clock=True):
        self.swift_stream_service = swift
        self.etny_bucket = BUCKET
        self.task_binding = {"order_id": ORDER_ID, "challenge": CHALLENGE} if binding else None
        self.task_caller = caller
        self.payload_data = payload
        self.input_data = input_data
        self.probe = None
        self._objects = {}
        self._refused = set()
        self.pushed = []
        self.log = []
        self.outputs = 0
        self.sealed = []
        self._lock = threading.Lock()
        if clock:
            self.stage(CLOCK, CLOCK_TEXT)

    def stage(self, name, text, refused=False):
        """`text` (a text, or bytes as they are) staged under `name`; where
        `refused`, an object that does not open."""
        self._objects[name] = text
        if refused:
            self._refused.add(name)
        else:
            self._refused.discard(name)
        self.swift_stream_service.put_file_content(BUCKET, name, "", io.BytesIO(b"ECH2"))

    def present(self, name):
        """Whether the bucket holds `name`, as the securelock's present
        answers it: the store's check made again until answered."""
        answered = sys.modules["answered"]
        return answered.until_answered(
            lambda: answered.present(self.swift_stream_service, BUCKET, name), f"the presence check of {name}",
            pause=0)

    def forward_bytes(self, name):
        """The plaintext's bytes of `name` (a text staged as its UTF-8)."""
        self.log.append(("read", name))
        if name not in self._objects:
            return None
        if name in self._refused:
            raise sys.modules["suite2_handover"].ObjectRefused(name, "aead")
        data = self._objects[name]
        return data if isinstance(data, bytes) else data.encode("utf-8")

    def unstage(self, name):
        """`name` taken out of the bucket."""
        self._objects.pop(name, None)
        self._refused.discard(name)
        self.swift_stream_service._store.pop(f"{BUCKET}/{name}", None)

    # The template's text of an input that is no UTF-8, and its reading.
    INPUT_NOT_TEXT = "INPUT DOES NOT DECRYPT TO UTF-8 TEXT"

    @staticmethod
    def handed_text(data):
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return None

    clock_block = None

    def take_clock(self):
        """The newest clock the bucket holds taken, as the securelock's
        take_clock: its block the floor of the reads."""
        self.log.append(("take_clock",))
        if CLOCK in self._objects and CLOCK not in self._refused:
            self.clock_block = json.loads(self._objects[CLOCK])["block"]

    def _write(self, name, data):
        self.pushed.append((name, data))
        self.log.append(("push", name))
        ok, message = self.swift_stream_service.put_file_content(BUCKET, name, "", io.BytesIO(data.encode("utf-8")))
        if not ok:
            raise RuntimeError(message)

    def push_to_trustedzone(self, data, name):
        self._write(name, data)

    def seal_output(self, text):
        with self._lock:
            name = f"session.output.{self.outputs}"
            self.outputs += 1
            self.sealed.append((name, text))
        return lambda: self._write(name, text)

    def put_output(self, text):
        self.seal_output(text)()

    def output_texts(self):
        """The texts of the outputs put, in their numbers."""
        put = dict(self.pushed)
        return [put[f"session.output.{n}"] for n in range(self.outputs) if f"session.output.{n}" in put]

    def write_ready(self, plaintext):
        self._write("securelock.ready", plaintext)

    def mark_start(self):
        """The mark as the securelock writes it: the clock read once and its
        text written back under MARK, None; CLOCK_END, and no mark, where the
        clock is absent or does not open."""
        try:
            clock = self.forward_bytes(CLOCK)
        except ValueError:
            return CLOCK_END
        if clock is None:
            return CLOCK_END
        self._write(MARK, clock.decode("utf-8"))
        return None

    def pushed_data(self, name):
        return next(data for n, data in self.pushed if n == name)

    def pushed_names(self):
        return [n for n, _ in self.pushed]


def answered_at_once(call, what):
    """The one function of calls made again with no pause between two
    attempts."""
    answered = sys.modules["answered"]
    return answered.until_answered(call, what, pause=0)


class StateEnv:
    """The state module of fresh securelock modules over esr_local's store
    and registry: run() configures a run of order ORDER_ID on CHAIN_ID and
    REGISTRY, every envelope it seals kept in `outputs`, in their numbers;
    where the run lands, the records of each save envelope land once the
    envelope is put, as the trustedzone puts each state object as
    state.<cid>.enc and the PoX sends each record."""

    def __init__(self, monkeypatch):
        self.m = load_modules(monkeypatch)
        self.ecld_state = self.m["ecld_state"]
        self.esr_local = self.m["esr_local"]
        self.etny_exec = self.m["etny_exec"]
        self.swift = self.esr_local.MemSwift()
        self.reg = self.esr_local.MemRegistry(address=REGISTRY, chain_id=CHAIN_ID)
        self.web3 = self.esr_local.MemWeb3(self.reg)
        self.outputs = []
        self.unlanded = []

    def run(self, session=False, land=True, caller=CALLER, **options):
        def seal_output(text):
            self.outputs.append(text)

            def put():
                if land:
                    self.land(text)
                else:
                    self.unlanded.append(text)
            return put
        settings = dict(identity_priv=IDENTITY, swift_stream_service=self.swift, bucket=BUCKET,
                        contract_address=REGISTRY, web3=self.web3, caller=caller, chain_id=CHAIN_ID,
                        order_id=ORDER_ID, session=session, answer=answered_at_once, wait=lambda seconds: None,
                        seal_output=seal_output)
        settings.update(options)
        self.ecld_state.configure(**settings)
        return self.ecld_state.StateRegistry()

    def land(self, text, objects=True):
        """The records of the envelope `text` landed for ORDER_ID, each
        state object put as state.<cid>.enc first where `objects`."""
        esr = json.loads(text)["esr"]
        for record in esr["commits"]:
            if objects:
                self.swift.put_file_content(BUCKET, f"state.{record['cid']}.enc", "",
                                            io.BytesIO(base64.b64decode(esr["objects"][record["cid"]])))
            assert self.reg.land(ORDER_ID, record), "the registry takes the record"

    def land_pending(self):
        while self.unlanded:
            self.land(self.unlanded.pop(0))

    def records(self, start=0):
        """The first record of each envelope sealed from `start` on."""
        return [json.loads(text)["esr"]["commits"][0] for text in self.outputs[start:]]

    def names(self, prefix=""):
        return names(self.swift, prefix)
