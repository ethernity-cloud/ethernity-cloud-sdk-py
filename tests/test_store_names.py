"""The names the pynithy securelock puts in the node's object store, and the
calls it makes of the store's client: those its store user holds.

ROW is the list of those names. The template runs as its __main__ block over
one order (tests/securelock_main.py), its client the securelock's own
SwiftStreamService (src/swift_stream_service.py) over a stand-in of the S3
client that records every call it is asked, refused puts among them. Over
each flow (a start that ends before the ready object, a plain task and each
of its ends, a task that saves states and one that asks for the object of a
state an earlier order saved, a session with its inputs and outputs, its
config, its close, its close point, its transfer, a failure's report, puts
the store does not take at first) the names put are the flow's own, every one
of ROW, all in the order's bucket; the client is asked five calls alone, so
nothing is removed and nothing listed, and a bucket is made only where the
store answers that it holds none. swift_stream_service calls no other method
of the client, and no other module of src/ reaches it.

Each flow runs again once for each of its gets, its puts and its first
presence checks with that one call answered as a store that is ending
answers it, a 200 with no ETag and nothing done, and once for each put with
the store having taken it and answered 499: it comes to the same objects,
code, result and exit.

The number of session.output.<n> has at most four decimal digits: one output
a save, at most ecld_state.MAX_COMMITS_PER_TASK a run (256), and one an input
below the session's max_messages, which the trustedzone writes as
session-rows.json times.figures maxMessages (256): a session of 256 inputs
whose program makes 256 saves between two of them ends at
session.output.511."""
import ast
import base64
import builtins
import io
import json
import os
import re
import sys
import threading
from types import SimpleNamespace

import pytest
from minio.error import S3Error

from tests.f_session_support import SRC, load_modules, pieces_of
from tests.litvm_checkout import suite2_spec, times_figure
from tests.securelock_main import (BUCKET, CLOCK, CLOCK_OBJECT, INPUT, ORDER_ID, PAYLOAD, REGISTRY, checksum, run_main,
                                   store_service)

# The names the securelock puts; <n> the number of an output, <cid> the CID
# of a state object, a CIDv1 in base32 or a CIDv0, as the registry's pointer
# gives it.
ROW = ("securelock.ready", "securelock.heartbeat", "run.started", "session.ready", "result.trustedzone",
       "result_code.trustedzone", "session.output.<n>", "state.want.<cid>")
TOKENS = {"<n>": "(?:0|[1-9][0-9]{0,3})", "<cid>": "(?:b[a-z2-7]{58}|Qm[1-9A-HJ-NP-Za-km-z]{44})"}
# A CID of each form.
CIDS = ("bafkrei" + "a" * 52, "Qm" + "a" * 44)
CALLS = {"bucket_exists", "make_bucket", "get_object", "stat_object", "put_object"}
CONTROL = "session.control.securelock"
BEAT = "securelock.heartbeat"


def row_form():
    """The pattern of the names of ROW, their tokens as TOKENS writes
    them."""
    text = "|".join(re.escape(name) for name in ROW)
    for token, form in TOKENS.items():
        text = text.replace(token, form)
    return re.compile(text)


def _s3_error(status, code, name):
    return S3Error(code=code, message="m", resource=name, request_id="r", host_id="h",
                   response=SimpleNamespace(status=status))


# The wrong answers a StoreClient gives of a get, a stat and a put, as minio
# hands them on (tests/test_store_answers.py holds what minio makes of the
# store's): ENDING, a store that is ending answered 200 with no ETag and an
# empty body and did nothing; TAKEN, it did the put and answered 499; a
# status, an S3 error of it with nothing done.
ENDING, TAKEN = "200 with no ETag", "499 once done"
# The objects the securelock waits for before the program, and the number of
# presence checks of one after which a StoreClient ends the run.
WAITED_FOR, MOST_CHECKS = ("task.securelock", PAYLOAD, INPUT), 500


class StoreClient:
    """The S3 client of a SwiftStreamService over the harness's store: the
    five calls of CALLS, each recorded in `calls` as (call, bucket, name). A
    call the client is asked beside them is recorded and ends the run. Of the
    buckets it holds `standing`; once it took the put of a name of `staged`,
    the bucket holds that entry's objects ({name: bytes}) as the node agent
    puts them, and `taken` is called with each name it took. `wrong(call,
    name, number)`, asked at each get, stat and put with the number of such
    calls of the name before it, names the wrong answer the call gets, or
    None for the right one; `answered_wrongly` keeps (call, name, number) of
    those that got one. A put the store took and answered 499 is given again
    with the same bytes, and the store holds them already; other bytes end
    the run, and so do MOST_CHECKS checks of an object of WAITED_FOR."""

    def __init__(self, store, standing=(BUCKET,), staged=None, taken=None, wrong=None):
        self.store = store
        self.standing = set(standing)
        self.staged = dict(staged or {})
        self.taken = taken
        self.wrong = wrong
        self.calls = []
        self.numbers = {}
        self.answered_wrongly = []
        self.unanswered = {}

    def _wrong(self, call, bucket, name):
        """The call recorded; the wrong answer it gets, None for the right
        one."""
        self.calls.append((call, bucket, name))
        number = self.numbers.get((call, name), 0)
        self.numbers[call, name] = number + 1
        wrong = None if self.wrong is None else self.wrong(call, name, number)
        if wrong is not None:
            self.answered_wrongly.append((call, name, number))
        if isinstance(wrong, int):
            raise _s3_error(wrong, "InternalError", name)
        return wrong

    def bucket_exists(self, bucket):
        self.calls.append(("bucket_exists", bucket, None))
        return bucket in self.standing

    def make_bucket(self, bucket):
        self.calls.append(("make_bucket", bucket, None))
        self.standing.add(bucket)

    def _response(self, headers, data):
        return SimpleNamespace(headers=headers, stream=lambda amt: pieces_of(data), close=lambda: None,
                               release_conn=lambda: None)

    def get_object(self, bucket, name):
        if self._wrong("get_object", bucket, name) == ENDING:
            return self._response({"Content-Length": "0"}, b"")
        status, data = self.store.get_file_content_bytes(bucket, name)
        if status is not True:
            raise _s3_error(404, "NoSuchKey", name)
        return self._response({"Content-Length": str(len(data)), "ETag": '"e7a9"'}, data)

    def stat_object(self, bucket, name):
        if self._wrong("stat_object", bucket, name) == ENDING:
            return SimpleNamespace(object_name=name, etag="")
        if name in WAITED_FOR and self.numbers["stat_object", name] > MOST_CHECKS:
            raise SystemExit(f"{name} did not come")
        if self.store.is_object_in_bucket(bucket, name)[0] is not True:
            raise _s3_error(404, "NoSuchKey", name)
        return SimpleNamespace(object_name=name, etag="e7a9")

    def put_object(self, bucket, name, data, length):
        wrong = self._wrong("put_object", bucket, name)
        content = data.read()
        assert len(content) == length
        if wrong == ENDING:
            return SimpleNamespace(object_name=name, etag="")
        if name in self.unanswered and name != BEAT:
            if not self.unanswered.pop(name) == content == self.store._store[f"{bucket}/{name}"]:
                raise SystemExit(f"the put of {name} made again gives other bytes")
            return SimpleNamespace(object_name=name, etag="e7a9")
        if self.store.put_file_content(bucket, name, "", io.BytesIO(content))[0] is not True:
            raise _s3_error(503, "SlowDown", name)
        for object_name, held in self.staged.pop(name, {}).items():
            self.store._store[f"{bucket}/{object_name}"] = held
        if self.taken is not None:
            self.taken(name)
        if wrong == TAKEN:
            self.unanswered[name] = content
            raise _s3_error(499, "ClientDisconnected", name)
        return SimpleNamespace(object_name=name, etag="e7a9")

    def __getattr__(self, call):
        def asked(*args, **kwargs):
            bucket, name = (*args, None, None)[:2]
            self.calls.append((call, bucket, name))
            raise SystemExit(f"the client was asked {call}")
        return asked

    def put_names(self):
        return {name for call, _, name in self.calls if call == "put_object"}


def run_flow(monkeypatch, capsys, tmp_path, payload="ecld.result('done')", input_data="", standing=(BUCKET,),
             staged=None, taken=None, wrong=None, **options):
    """run_main over the securelock's own store service on a StoreClient,
    kept as the run's `client`."""
    made = []

    def client(store, endpoint, access_key, secret_key):
        service = store_service(endpoint, access_key, secret_key)
        service.client = StoreClient(store, standing, staged, taken, wrong)
        made.append(service.client)
        return service
    run = run_main(monkeypatch, capsys, tmp_path, payload, input_data, client=client, **options)
    (run.client,) = made
    return run


def assert_of_the_row(run, expected, made=0):
    """The run's names put are `expected`, each of ROW; its calls are of the
    order's bucket alone and of CALLS, and it made that bucket `made`
    times."""
    calls = run.client.calls
    put, form = run.client.put_names(), row_form()
    assert sorted(name for name in put if not form.fullmatch(name)) == []
    assert put == set(expected)
    assert {bucket for _, bucket, _ in calls} == {BUCKET}
    assert {call for call, _, _ in calls} <= CALLS
    assert [call for call, _, _ in calls].count("make_bucket") == made


def test_the_names_are_those_the_specification_gives_the_securelock():
    names = suite2_spec("handover.json")["objects"]["names"]["pynithy"]
    beat = suite2_spec("heartbeat.json")["objects"]["pynithy"]["heartbeat"]
    written = {entry["name"] for entry in suite2_spec("agent-objects.json")["names"]["objects"]
               if entry["writer"].startswith("the securelock")}
    assert set(ROW) == {*names["back"], names["ready"], beat} | written
    form = row_form()
    others = [*names["forward"], "task.securelock", "cert.pem", ".env", "payload.etny", "input.txt", "result.txt",
              "transaction.txt", "transaction.call", "session.wallet.proof", "session.output.0.bin",
              "session.output.0.commits", "session.output.0.proof", "session.output.12345", "session.output.",
              "session.output.x", "state.want.", *(f"state.{cid}.enc" for cid in CIDS),
              *(f"state.want.{cid}a" for cid in CIDS), *(f"state.want.{cid[:-1]}" for cid in CIDS),
              f"state.want.{CIDS[1][:-1]}0", "result.trustedzone.sig"]
    assert [name for name in others if form.fullmatch(name.replace("<n>", "0"))] == []
    assert all(form.fullmatch(f"session.output.{n}") for n in (0, 9, 10, 511, 1000, 9999))
    assert all(form.fullmatch(f"state.want.{cid}") for cid in CIDS)


def test_the_name_of_a_want_is_of_the_row_for_each_kind_of_the_registry_s_pointer(monkeypatch):
    state = load_modules(monkeypatch)["ecld_state"]
    digest = bytes(range(32))
    cids = [state.pointer_cid(kind, digest) for kind in (state.KIND_CIDV0, *state._CIDV1_CODEC_OF_KIND)]
    assert [cid for cid in cids if not row_form().fullmatch(f"state.want.{cid}")] == []
    assert {(cid[:1], len(cid)) for cid in cids} == {(cid[:1], len(cid)) for cid in CIDS}


# ------------------------------------------------------------------ the flows

BEFORE_THE_PROGRAM = {"securelock.ready", "securelock.heartbeat", "result.trustedzone", "result_code.trustedzone"}
PLAIN = BEFORE_THE_PROGRAM | {"run.started"}
SESSION = PLAIN | {"session.ready"}
CONFIG = {"order_id": ORDER_ID, "close_after_seconds": 30, "max_messages": 8}
HANDLER = "ecld.on_input = lambda data: 'answer:' + data\n"
# A handler that does not end by itself.
HOLDING = ("import threading\necld.on_input = lambda data: threading.Event().wait(30)\n")


def outputs(count):
    return {f"session.output.{n}" for n in range(count)}


# The flows with no state registry: (the run's options, its code, the names
# it puts).
FLOWS = {
    "a CAS an answer refuses": (dict(cas=False, validator_registry="0x" + "be" * 20), None, set()),
    "a key set that fails its checks": (
        dict(chain={REGISTRY: {"trustedZoneImageKeySet": lambda image_hash, suite: b""}}), None, set()),
    "a task.securelock of another order": (dict(task_order=ORDER_ID + 1), None, set()),
    "a .env that is refused": (dict(env_lines=[f"ETNY_ORDER_ID={ORDER_ID}"]), None, set()),
    "a plain task": (dict(input_data="the input"), "0", PLAIN),
    "a program that raises": (dict(payload="raise ValueError('refused')", self_signing=True), "4", PLAIN),
    "a payload outside the form": (dict(payload="raise ValueError('refused')"), "5", PLAIN),
    "a payload that does not open": (dict(flip=("payload.securelock",)), "20", BEFORE_THE_PROGRAM),
    "an input of another digest": (dict(checksums=(checksum("payload", "ecld.result('done')"),
                                                   checksum("input", "another input"))), "7", BEFORE_THE_PROGRAM),
    "a clock that is absent": (dict(clock=None), "20", BEFORE_THE_PROGRAM),
    "a session's config that does not open": (dict(payload=HANDLER, session=CONFIG, self_signing=True,
                                                   flip=("session.config.securelock",)), "20", BEFORE_THE_PROGRAM),
    "a session closed after its second output": (
        dict(payload=HANDLER, session=CONFIG, self_signing=True, inputs=["a", "b"],
             later={"session.output.1": [(CONTROL, "close")]}), "0", SESSION | outputs(2)),
    "a session whose first run raises": (dict(payload="raise ValueError('setup')", session=CONFIG,
                                              self_signing=True), "4", PLAIN),
    "a session's close point with a step in hand and an input left": (
        dict(payload=HOLDING, session=dict(CONFIG, close_after_seconds=1), self_signing=True, inputs=["a", "b"]),
        "0", SESSION | outputs(2)),
    "an input that is no text": (dict(payload=HANDLER, session=dict(CONFIG, max_messages=1), self_signing=True,
                                      inputs=[b"\xc3\x28"]), "0", SESSION | outputs(1)),
    "puts the store does not take at first": (dict(refuse={name: 2 for name in PLAIN}), "0", PLAIN),
}


@pytest.mark.parametrize("flow", sorted(FLOWS))
def test_a_flow_puts_its_own_names_of_the_row_in_the_order_s_bucket_and_asks_for_no_other_call(monkeypatch, capsys,
                                                                                               tmp_path, flow):
    options, code, names = FLOWS[flow]
    run = run_flow(monkeypatch, capsys, tmp_path, **options)
    assert run.code == code
    assert_of_the_row(run, names)


def test_a_session_the_transfer_control_ends_puts_no_result(monkeypatch, capsys, tmp_path):
    # The template ends this process with os._exit, which the test turns into
    # an exit it can see.
    monkeypatch.setattr(os, "_exit", sys.exit)
    run = run_flow(monkeypatch, capsys, tmp_path, HANDLER, session=CONFIG, self_signing=True, inputs=["a"],
                   later={"session.output.0": [(CONTROL, "transfer")]})
    assert run.exit_code == 0 and "Service transferred; exiting without a result" in run.messages
    assert_of_the_row(run, (SESSION | outputs(1)) - {"result.trustedzone", "result_code.trustedzone"})


def test_a_bucket_the_store_does_not_hold_is_made_once_before_the_first_put(monkeypatch, capsys, tmp_path):
    run = run_flow(monkeypatch, capsys, tmp_path, standing=())
    assert run.code == "0"
    assert_of_the_row(run, PLAIN, made=1)
    calls = [call for call, _, _ in run.client.calls]
    assert calls.index("make_bucket") < calls.index("put_object")


# ------------------------------------------------------------------ the saved states

ESR = "0x" + "e5" * 20
BACKEND = """
from ecld_state import StateRegistry


def save_two():
    StateRegistry().commit("a", lambda s: {"n": 1})
    StateRegistry().commit("b", lambda s: {"n": 1})
    return "done"


def read_a():
    return StateRegistry().get("a")


def on_input(data):
    return StateRegistry().commit("a", lambda s: {"n": s["n"] + 1})
"""


def _with_states(monkeypatch, capsys, tmp_path, payload, pointer=(0, bytes(32), 0), backend=BACKEND, **options):
    """run_flow of a start that names a state registry whose getState answers
    `pointer` (kind, digest, version) of every key."""
    return run_flow(monkeypatch, capsys, tmp_path, payload, chain={ESR: {"getState": lambda enclave, key: [*pointer, 0]}},
                    environment={"ESR_CONTRACT_ADDRESS": ESR}, backend=backend, **dict({"declared": (8, 8)}, **options))


def test_a_task_that_saves_puts_one_output_a_save(monkeypatch, capsys, tmp_path):
    run = _with_states(monkeypatch, capsys, tmp_path, "ecld.result(save_two())")
    assert run.code == "0"
    assert_of_the_row(run, PLAIN | outputs(2))


@pytest.fixture
def earlier(monkeypatch, capsys, tmp_path):
    """The state of the key "a" an earlier order saved: its CID, its object's
    bytes and the registry's pointer of it at version 1."""
    directory = tmp_path / "earlier"
    directory.mkdir()
    run = _with_states(monkeypatch, capsys, directory, "ecld.result(save_two())")
    saved = json.loads(run.opened("session.output.0"))["esr"]
    cid = saved["commits"][0]["cid"]
    kind, digest = sys.modules["ecld_state"].cid_pointer(cid)
    monkeypatch.undo()
    return SimpleNamespace(cid=cid, object=base64.b64decode(saved["objects"][cid]), pointer=(kind, digest, 1),
                           want=f"state.want.{cid}")


def test_a_task_that_reads_an_earlier_order_s_state_asks_for_its_object_by_one_name(monkeypatch, capsys, tmp_path,
                                                                                    earlier):
    run = _with_states(monkeypatch, capsys, tmp_path, "ecld.result(read_a())", earlier.pointer,
                       staged={earlier.want: {f"state.{earlier.cid}.enc": earlier.object}})
    assert run.code == "0" and json.loads(run.result)["data"] == {"n": 1}
    assert_of_the_row(run, PLAIN | {earlier.want})
    assert dict((name, data) for name, data, _ in run.store.puts)[earlier.want] == earlier.cid.encode("ascii")


def test_a_session_that_reads_and_saves_a_state_at_each_input_puts_the_want_and_an_output_an_input(
        monkeypatch, capsys, tmp_path, earlier):
    run = _with_states(monkeypatch, capsys, tmp_path, "ecld.on_input = on_input", earlier.pointer,
                       session=dict(CONFIG, max_messages=3), inputs=["a", "b", "c"],
                       staged={earlier.want: {f"state.{earlier.cid}.enc": earlier.object}})
    assert run.code == "0"
    assert_of_the_row(run, SESSION | outputs(3) | {earlier.want})
    answers = [json.loads(run.opened(f"session.output.{n}"))["data"] for n in range(3)]
    assert [json.loads(answer) for answer in answers] == [{"n": 2}, {"n": 3}, {"n": 4}]


# ------------------------------------------------------------------ the flows over a store that is ending

# What a run draws anew: the CID of a state object it seals, the object and
# the record's signature.
DRAWN = ((r"b[a-z2-7]{58}", "<cid>"), (r'"<cid>":"[A-Za-z0-9+/]+=*"', '"<cid>":"<object>"'),
         (r'"signature":"0x[0-9a-f]+"', '"signature":"<signature>"'))


def _drawn_apart(text):
    for form, name in DRAWN:
        text = re.sub(form, name, text)
    return text


def _objects(run):
    """The objects the store holds of those the securelock put: each back
    object's text and counter as the trustedzone opens it, a want's bytes,
    and of the ready object and the beat, whose key is the run's own, that
    they stand."""
    objects = {}
    for name in run.client.put_names():
        data = run.store._store.get(f"{BUCKET}/{name}")
        if data is None or name in ("securelock.ready", BEAT) or name.startswith("state.want."):
            objects[name] = data if name.startswith("state.want.") else data is not None
        else:
            text, counter = run.back(name)
            objects[name] = (_drawn_apart(text), counter)
    return objects


def _positions(run):
    """The gets, the puts and the presence checks of a run, as (call, name,
    number of such calls of the name before it): every get, every put of a
    name but the beat's, the first beat's, and the first check of each name.
    How many beats and checks follow those is a matter of the run's time."""
    seen = {}
    for call, _, name in run.client.calls:
        if name is None:
            continue
        number = seen.get((call, name), 0)
        seen[call, name] = number + 1
        if number == 0 or (call != "stat_object" and name != BEAT):
            yield call, name, number


LABELS = {"get_object": "the read of", "stat_object": "the presence check of", "put_object": "the put of"}


def _not_answered(run):
    """The names of the calls logged as not answered, in their order, but
    the beat's."""
    forms = [re.fullmatch(r"(the .+) not answered \(attempt [0-9]+\): NoAnswer", message) for message in run.messages]
    return [form[1] for form in forms if form]


def _wrong_at_first(call, name, number):
    """A wrong answer of the first call of each presence check and of every
    other get and put of a name, so that each made again gets the right one:
    of a put TAKEN or ENDING, of an output by the last digit of its number; of
    a get ENDING, 499, 500 and 503 by the number of an input, or in turn."""
    if number % 2 or (call == "stat_object" and number):
        return None
    if call == "put_object":
        return TAKEN if re.fullmatch(r"session\.output\.[0-9]*[13579]", name) else ENDING
    numbered = re.search(r"[0-9]+", name)
    return (ENDING, 499, 500, 503)[(int(numbered[0]) if numbered else number // 2) % 4]


def _over_each_wrong_answer(monkeypatch, tmp_path, flow):
    """flow(monkeypatch, tmp_path, wrong) run with every answer right, then
    once for each of _positions with ENDING given to that one call and once
    for each put the store took, a name's last, with TAKEN, and once with
    _wrong_at_first: each run comes to the objects, the code, the result and
    the exit of the first. A call answered wrongly alone is made again once
    and logged as not answered. The put of a beat is not made again: it is
    logged as not written, and the next beat is the next put."""
    def run(name, wrong=None):
        directory = tmp_path / name
        directory.mkdir()
        with monkeypatch.context() as patched:
            return flow(patched, directory, wrong)

    def ends_of(run):
        return run.exit_code, run.code, _drawn_apart(run.result or ""), _objects(run)

    right = run("right")
    ends = ends_of(right)
    positions = list(_positions(right))
    cases = [(position, ENDING) for position in positions]
    cases += [((call, name, number), TAKEN) for call, name, number in positions
              if call == "put_object" and (call, name, number + 1) not in positions]
    for index, (position, answer) in enumerate(cases):
        got = run(str(index), lambda *asked: answer if asked == position else None)
        assert got.client.answered_wrongly == [position]
        assert ends_of(got) == ends, (position, answer)
        call, name, _ = position
        logged = _not_answered(got)
        if name == BEAT:
            assert "heartbeat 1 not written: NoAnswer" in got.messages and logged == _not_answered(right), answer
        else:
            what = f"{LABELS[call]} {'the bucket .env' if name == '.env' else name}"
            logged.remove(what)
            assert logged == _not_answered(right), (position, answer)
    got = run("each at first", _wrong_at_first)
    assert {(call, name) for call, name, _ in got.client.answered_wrongly} >= {position[:2] for position in positions}
    assert ends_of(got) == ends
    return right, cases


@pytest.mark.parametrize("flow", sorted(FLOWS))
def test_a_flow_with_one_call_the_ending_store_answers_comes_to_the_same_objects_and_result(monkeypatch, capsys, tmp_path,
                                                                                          flow):
    options, code, names = FLOWS[flow]
    right, cases = _over_each_wrong_answer(monkeypatch, tmp_path, lambda patched, directory, wrong: run_flow(
        patched, capsys, directory, wrong=wrong, **options))
    assert right.code == code and set(_objects(right)) == names
    assert {name for (call, name, _), _ in cases if call == "put_object"} == names


def test_a_transfer_with_one_call_the_ending_store_answers_puts_the_same_objects_and_no_result(monkeypatch, capsys,
                                                                                             tmp_path):
    def flow(patched, directory, wrong):
        patched.setattr(os, "_exit", sys.exit)
        return run_flow(patched, capsys, directory, HANDLER, session=CONFIG, self_signing=True, inputs=["a"],
                        later={"session.output.0": [(CONTROL, "transfer")]}, wrong=wrong)
    right, _ = _over_each_wrong_answer(monkeypatch, tmp_path, flow)
    assert right.exit_code == 0 and right.code is None and right.result is None


def test_a_bucket_made_at_the_first_put_stands_for_the_same_objects_over_a_store_that_is_ending(monkeypatch, capsys,
                                                                                               tmp_path):
    right, _ = _over_each_wrong_answer(monkeypatch, tmp_path, lambda patched, directory, wrong: run_flow(
        patched, capsys, directory, standing=(), wrong=wrong))
    assert set(_objects(right)) == PLAIN


def test_the_saves_of_a_task_leave_once_each_over_a_store_that_is_ending(monkeypatch, capsys, tmp_path):
    right, _ = _over_each_wrong_answer(monkeypatch, tmp_path, lambda patched, directory, wrong: _with_states(
        patched, capsys, directory, "ecld.result(save_two())", wrong=wrong))
    assert set(_objects(right)) == PLAIN | outputs(2)


@pytest.mark.parametrize("payload, options, expected", [
    ("ecld.result(read_a())", {}, PLAIN),
    ("ecld.on_input = on_input", dict(session=dict(CONFIG, max_messages=3), inputs=["a", "b", "c"]),
     SESSION | outputs(3))], ids=["a task", "a session"])
def test_a_state_asked_for_is_taken_over_a_store_that_is_ending(monkeypatch, capsys, tmp_path, earlier, payload,
                                                                options, expected):
    right, cases = _over_each_wrong_answer(monkeypatch, tmp_path, lambda patched, directory, wrong: _with_states(
        patched, capsys, directory, payload, earlier.pointer,
        staged={earlier.want: {f"state.{earlier.cid}.enc": earlier.object}}, wrong=wrong, **options))
    assert right.code == "0" and set(_objects(right)) == expected | {earlier.want}
    assert {("put_object", earlier.want, 0), ("get_object", f"state.{earlier.cid}.enc", 0)} <= {
        position for position, _ in cases}


# ------------------------------------------------------------------ the number of an output

# The first input's answer starts a thread that makes 256 saves, one after
# another, once the store took that answer's output: no step is in hand while
# they are made, so each leaves in an output of its own. The last input's
# handler asks one save more.
SAVING_BETWEEN = """
import threading
from ecld_state import StateLimitError, StateRegistry


def save():
    first_output_taken.wait(60)
    for n in range(256):
        StateRegistry().commit("k", lambda s: {"n": n})


def on_input(data):
    if data == "first":
        threading.Thread(target=save, daemon=True).start()
    if data == "last":
        try:
            StateRegistry().commit("k", lambda s: {"n": 256})
        except StateLimitError:
            return "no save more"
    return "answered"
"""


@pytest.mark.parametrize("wrong", [None, _wrong_at_first], ids=["a store that answers", "a store that is ending"])
def test_the_greatest_number_of_an_output_is_511_with_256_messages_and_256_saves(monkeypatch, capsys, tmp_path, wrong):
    messages = times_figure("maxMessages")
    texts = ["first"] + ["next"] * (messages - 2) + ["last"]
    later = [entry for seq, text in enumerate(texts) if seq
             for entry in ((CLOCK_OBJECT, CLOCK), (f"session.input.{seq}.securelock", text))]
    first_output_taken = threading.Event()
    monkeypatch.setattr(builtins, "first_output_taken", first_output_taken, raising=False)
    # The inputs after the first are there once the 256 saves left.
    run = _with_states(monkeypatch, capsys, tmp_path, "ecld.on_input = on_input", backend=SAVING_BETWEEN,
                       declared=(256, 1), session=dict(CONFIG, close_after_seconds=600, max_messages=messages),
                       inputs=texts[:1], later={"session.output.256": later}, wrong=wrong,
                       taken=lambda name: name == "session.output.0" and first_output_taken.set())
    assert run.code == "0"
    met = {(call, name) for call, name, _ in run.client.answered_wrongly}
    assert met == (set() if wrong is None else {(call, name) for call, _, name in run.client.calls if name})
    assert json.loads(run.result) == {"session": "v1", "reason": "MESSAGE_CAP", "seen": messages,
                                      "processed": messages, "emitted": messages, "unprocessed": []}
    state = sys.modules["ecld_state"]
    assert (messages, state.MAX_COMMITS_PER_TASK) == (256, 256)
    assert_of_the_row(run, SESSION | outputs(messages + state.MAX_COMMITS_PER_TASK))
    greatest = max(int(name.rsplit(".", 1)[1]) for name in run.client.put_names() if name.startswith("session.output."))
    assert greatest == 511
    last = json.loads(run.opened("session.output.511"))
    assert (last["ack"], last["code"], last["data"], last["esr"]["commits"]) == (255, 0, "no save more", [])


# ------------------------------------------------------------------ the sources

def test_the_store_service_calls_five_methods_of_the_client_and_no_other_module_reaches_it():
    tree = ast.parse((SRC / "swift_stream_service.py").read_text(encoding="utf-8"))
    called = [node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call)
              and isinstance(node.func, ast.Attribute) and ast.unparse(node.func.value) == "self.client"]
    assert sorted(called) == sorted(CALLS)
    named = [node for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "client"]
    assert len(named) == len(called) + 1, "beside those calls it is named where it is made alone"
    for path in sorted(p for p in SRC.iterdir() if p.is_file() and p.suffix in (".py", ".tmpl")):
        if path.name == "swift_stream_service.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        named = {ast.unparse(node) for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "client"}
        assert named <= {"http.client"}, path.name
        imported = [alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names]
        imported += [node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
        assert "minio" not in {str(name).split(".")[0] for name in imported}, path.name
