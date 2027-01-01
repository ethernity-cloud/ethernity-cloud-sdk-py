"""The securelock's calls of the store and of the chain made again until they
answer (pox-smart-contract-litvm spec handover.json securelock, at
SOURCE_COMMIT): answered.until_answered and the store's answers; every
caller of the template over calls that give no answer twice and then one,
over an answer that refuses, and a put taken at the third attempt with the
same bytes; the back objects sealed once (handover.json objects.backSealed);
the CAS check's three attempts five seconds apart, its endpoints' answers
and its two ends, CasRefused and CasUnanswered, a debug-signed CAS refused on
every build that bakes a ValidatorRegistry; the process's exit status at
each end; the heartbeat's beat that the store does not take; the chain's
provider over a loopback server, each request made once and ended at its
deadline whether its answer is whole or not; an https URL dialled with
certifi's roots, which the freeze stage installs; the store's client, one
attempt a request on a connection of its own, ended once its idle bound
passes; the read of the bucket's .env of a run with no store on its network.
The seconds, the attempts and the bytes are spec session-rows.json's
times.figures, the exit statuses those handover.json securelock states."""
import ast
import base64
import hashlib
import http.server
import importlib
import json
import logging
import os
import re
import secrets
import socket
import ssl
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from eth_abi import encode
from web3 import Web3

from tests.cas_answers import CAS, CERT_HASH, ENV_NONCE, MRENCLAVE, SESSION
from tests.cas_answers import Member as _Member
from tests.cas_answers import environment as cas_environment
from tests.cas_answers import environment_quote as _environment_quote
from tests.cas_answers import quote as _quote
from tests.f_session_support import LOCAL, BUCKET, CHALLENGE, ORDER_ID, FakeApp, load_modules, recording_swift
from tests.litvm_checkout import suite2_spec, times_figure
from tests.securelock_main import CERT_FILE, KEY_FILE, POX, REGISTRY, SL_CERT, run_main
from tests.test_f_securelock_boot import (KB, KF, _Chain, _class, _compile, _key_reader, _NoData, _Revert,
                                          _StoreError, _Swift, _Time)
from tests.validators_rpc import NO_TEXT, ValidatorsRpc

SRC = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py/commands/pynithy/build/securelock/src"


def _raise(error):
    raise error


def _class_constant(name):
    """The value of the class attribute `name` of the template's
    EtnySecureLock."""
    node = next(n for n in _class().body if isinstance(n, ast.Assign)
                and [getattr(t, "id", None) for t in n.targets] == [name])
    return eval(compile(ast.Expression(node.value), "securelock.py.tmpl", "eval"), {"re": re})


@pytest.fixture
def mods(monkeypatch):
    """answered, bounded_http, chain_rpc, swift_stream_service and the
    suite-2 modules loaded anew, and esr_local of the local emulation;
    answered's sleeps kept in `clock`."""
    monkeypatch.syspath_prepend(str(LOCAL))
    monkeypatch.syspath_prepend(str(SRC))
    names = ("log_text", "answered", "bounded_http", "chain_rpc", "swift_stream_service", "suite2_key_set",
             "suite2_kem", "suite2_hpke", "suite2_handover", "securelock_probe", "esr_local", "etny_exec")
    for name in names:
        monkeypatch.delitem(sys.modules, name, raising=False)
    modules = SimpleNamespace(**{name: importlib.import_module(name) for name in names})
    modules.clock = _Time()
    monkeypatch.setattr(modules.answered, "time", modules.clock)
    return modules


class _Scripted(_Swift):
    """_Swift whose calls answer, for a name, the scripted answers first,
    each an exception raised or a pair returned: `reads`, `checks` and
    `puts` of reads, presence checks and puts; every put's bytes kept in
    `put_data`."""

    def __init__(self, store=None, reads=None, checks=None, puts=None):
        super().__init__(ok=True, store=store)
        self.scripts = {"read": dict(reads or {}), "check": dict(checks or {}), "put": dict(puts or {})}
        self.put_data = []

    def _scripted(self, kind, name):
        answers = self.scripts[kind].get(name)
        if not answers:
            return None
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def get_file_content_bytes(self, bucket, name):
        return self._scripted("read", name) or super().get_file_content_bytes(bucket, name)

    def is_object_in_bucket(self, bucket, name):
        answer = self._scripted("check", name)
        if answer is not None:
            return answer
        return (True, "") if name in self.store else (False, _StoreError("NoSuchKey"))

    def put_file_content(self, bucket, name, prefix, data):
        self.put_data.append((name, data.getvalue()))
        answer = self._scripted("put", name)
        return answer or super().put_file_content(bucket, name, prefix, data)


UNANSWERED = [ConnectionError("no answer"), (False, _StoreError("SlowDown"))]


# ------------------------------------------------------------------ the one function

def test_a_call_is_made_again_every_second_until_it_answers(mods):
    answers = [ConnectionError("no answer"), mods.answered.NoAnswer("the read of x"), 7]

    def call():
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    assert mods.answered.until_answered(call, "a call") == 7
    assert mods.clock.sleeps == [1, 1] and answers == []


def test_a_bounded_call_ends_unanswered_after_its_attempts(mods):
    calls = []

    def call():
        calls.append(1)
        raise ConnectionError("no answer")

    with pytest.raises(mods.answered.Unanswered, match="^a read$"):
        mods.answered.until_answered(call, "a read", attempts=3, pause=5)
    assert len(calls) == 3 and mods.clock.sleeps == [5, 5]


def test_the_store_s_one_absence_is_no_such_key_and_every_other_outcome_is_no_answer(mods):
    a = mods.answered
    store = _Scripted(store={"x": b"bytes"}, reads={"y": [(False, _StoreError("AccessDenied")), (False, None),
                                                          (False, b""), (None, None)]},
                      checks={"y": [(False, _StoreError("SlowDown")), (False, "y doesn't exist")]},
                      puts={"y": [(False, _StoreError("AccessDenied")), (False, "refused")]})
    assert a.stored(store, BUCKET, "x") == b"bytes" and a.stored(store, BUCKET, "z") is None
    for _ in range(4):
        with pytest.raises(a.NoAnswer, match="^the read of y$"):
            a.stored(store, BUCKET, "y")
    assert a.present(store, BUCKET, "x") is True and a.present(store, BUCKET, "z") is False
    for _ in range(2):
        with pytest.raises(a.NoAnswer, match="^the presence check of y$"):
            a.present(store, BUCKET, "y")
    for _ in range(2):
        with pytest.raises(a.NoAnswer, match="^the put of y$"):
            a.taken(store, BUCKET, "y", b"data")
    a.taken(store, BUCKET, "y", b"data")
    assert store.store["y"] == b"data"
    made = SimpleNamespace(create_bucket=lambda bucket: (False, f"Bucket, {bucket} already exists!"))
    a.bucket_made(made, BUCKET)
    refused = SimpleNamespace(create_bucket=lambda bucket: (False, _StoreError("AccessDenied")))
    with pytest.raises(a.NoAnswer, match="^the creation of the bucket"):
        a.bucket_made(refused, BUCKET)


def test_memswift_answers_in_the_forms_of_the_store_s_client(mods):
    swift = mods.esr_local.MemSwift()
    assert mods.answered.stored(swift, BUCKET, "x") is None and mods.answered.present(swift, BUCKET, "x") is False
    mods.answered.taken(swift, BUCKET, "x", b"data")
    assert mods.answered.stored(swift, BUCKET, "x") == b"data" and mods.answered.present(swift, BUCKET, "x") is True


def test_a_host_the_resolver_does_not_know_is_told_from_every_other_failure(mods):
    def chained():
        try:
            raise socket.gaierror(socket.EAI_NONAME, "getaddrinfo failed")
        except socket.gaierror as error:
            raise ConnectionError("no connection") from error

    with pytest.raises(ConnectionError) as error:
        chained()
    assert mods.answered.unresolved_host(error.value)
    assert mods.answered.unresolved_host(RuntimeError("wrapped", socket.gaierror(socket.EAI_NONAME,
                                                                                 "Name or service not known")))
    if hasattr(socket, "EAI_NODATA"):
        assert mods.answered.unresolved_host(socket.gaierror(socket.EAI_NODATA, "No address associated"))
    for code in (socket.EAI_AGAIN, socket.EAI_FAIL, socket.EAI_SERVICE):
        assert not mods.answered.unresolved_host(ConnectionError("no connection", socket.gaierror(code, "passing")))
    assert not mods.answered.unresolved_host(ConnectionRefusedError(111, "refused"))
    assert not mods.answered.unresolved_host(TimeoutError())


@pytest.mark.parametrize("code, ends", [(socket.EAI_AGAIN, False), (socket.EAI_NONAME, True)],
                         ids=["a passing failure", "no such name"])
def test_a_passing_failure_of_the_resolver_at_the_first_read_of_the_env_is_read_again_and_no_such_name_ends_the_start(
        monkeypatch, capsys, tmp_path, code, ends):
    error = ConnectionError("the store is not reached")
    error.__cause__ = socket.gaierror(code, "getaddrinfo failed")
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "", failing_reads={".env": [error]})
    assert run.store.gets.count(".env") == (1 if ends else 2)
    if ends:
        assert run.exit_code == 0 and run.code is None
        assert "No SwiftStream on this network; public key emitted, exiting (cert-harvest mode)" in run.messages
    else:
        assert run.code == "0" and "the read of the bucket .env not answered (attempt 1): ConnectionError" in run.messages


# ------------------------------------------------------------------ the store's callers

def _store_app(mods, store, methods, **fields):
    h = mods.suite2_handover
    cls = _compile(methods + ["forward_bytes", "__held_bytes", "__get_file_bytes", "__put", "__back", "present"],
                   namespace={"suite2_handover": h, "NAMES": h.NAMES, "answered": mods.answered, "time": mods.clock,
                              "text_bytes": mods.etny_exec.text_bytes})
    app = cls.__new__(cls)
    app.etny_bucket, app.swift_stream_service, app.sealed_back, app.taken_back = BUCKET, store, {}, set()
    app.back_lock = threading.RLock()
    app.directions = h.Directions(KF, KB)
    for name, value in fields.items():
        setattr(app, name, value)
    return app


@pytest.mark.parametrize("name", ["task.securelock", "payload.securelock", "input.securelock",
                                  "session.config.securelock", "session.input.0.securelock",
                                  "session.control.securelock", "task.clock.securelock"])
def test_a_read_of_a_trustedzone_object_not_answered_twice_is_made_again(mods, name):
    h = mods.suite2_handover
    sealed = h.seal_object(KF, h.FORWARD, name, 0, b"plaintext")
    store = _Scripted(store={name: sealed}, reads={name: list(UNANSWERED)})
    app = _store_app(mods, store, ["read_trustedzone_bytes"])
    assert app.read_trustedzone_bytes(name) == b"plaintext"
    assert mods.clock.sleeps == [1, 1]


def test_a_read_the_store_answers_with_no_such_key_is_an_absence_and_ends_the_read(mods):
    store = _Scripted()
    app = _store_app(mods, store, ["read_trustedzone_bytes"])
    with pytest.raises(ValueError, match="^the store holds no payload.securelock$"):
        app.read_trustedzone_bytes("payload.securelock")
    assert mods.clock.sleeps == []


def test_a_presence_check_not_answered_twice_is_made_again(mods):
    store = _Scripted(store={"session.config.securelock": b"x"},
                      checks={"session.config.securelock": list(UNANSWERED)})
    app = _store_app(mods, store, [])
    assert app.present("session.config.securelock") is True and mods.clock.sleeps == [1, 1]
    assert app.present("session.input.0.securelock") is False and mods.clock.sleeps == [1, 1]


@pytest.mark.parametrize("name", ["session.ready", "session.output.0", "result.trustedzone",
                                  "result_code.trustedzone", "run.started"])
def test_a_back_object_is_sealed_once_and_put_with_the_same_bytes_until_taken(mods, name):
    h = mods.suite2_handover
    store = _Scripted(puts={name: [ConnectionError("no answer"), (False, _StoreError("SlowDown"))]})
    app = _store_app(mods, store, ["push_to_trustedzone"])
    app.push_to_trustedzone("the text", name)
    puts = [data for put, data in store.put_data if put == name]
    assert len(puts) == 3 and len(set(puts)) == 1 and store.store[name] == puts[0]
    assert mods.clock.sleeps == [1, 1] and app.directions._counter == 1
    app.push_to_trustedzone("another text", name)
    assert store.store[name] == puts[0] and app.directions._counter == 1
    assert len([put for put, _ in store.put_data if put == name]) == 3, "once taken, nothing is put"
    assert app.sealed_back == {} and app.taken_back == {name}
    assert h.open_object(store.store[name], KB, h.BACK, name) == (b"the text", 0)


def test_a_result_saved_again_after_a_failure_report_is_not_sealed_again(mods):
    h = mods.suite2_handover
    store = _Scripted()
    app = _store_app(mods, store, ["push_to_trustedzone", "save_result"], task_result="done", task_code="0")
    app.save_result()
    first = dict(store.store)
    app.task_result, app.task_code = "ENCLAVE ERROR: after the result", 1
    app.save_result()
    assert store.store == first and app.directions._counter == 2
    assert h.open_object(store.store["result.trustedzone"], KB, h.BACK, "result.trustedzone") == (b"done", 0)


def test_the_ready_object_is_put_until_the_store_takes_it_with_the_bytes_of_its_one_sealing(mods):
    tz_private, tz_public = mods.suite2_kem.KEM.key_pair(bytes(range(32)))
    store = _Scripted(puts={"securelock.ready": [ConnectionError("no answer"), (False, "refused")]})
    app = _store_app(mods, store, ["write_ready"], trustedzone_key=tz_public, trustedzone_key_version=1,
                     order_id=ORDER_ID, psk=bytes(48), psk_id=b"id", chain_id=31337, smart_contract_address=POX)
    app.write_ready('{"order_id":4101,"key":"' + "ab" * 32 + '","seq0":1}')
    puts = [data for put, data in store.put_data if put == "securelock.ready"]
    assert len(puts) == 3 and len(set(puts)) == 1 and mods.clock.sleeps == [1, 1]
    assert app.psk is None and app.directions is not None


def test_a_put_whose_bucket_is_not_answered_is_made_again_from_the_bucket(mods):
    buckets = []
    answers = [ConnectionError("no answer"), (False, _StoreError("AccessDenied")), (True, "")]

    def create_bucket(name):
        buckets.append(name)
        answer = answers.pop(0)
        return _raise(answer) if isinstance(answer, Exception) else answer

    store = _Scripted()
    store.create_bucket = create_bucket
    app = _store_app(mods, store, ["push_to_trustedzone"])
    app.push_to_trustedzone("the text", "session.ready")
    assert buckets == [BUCKET] * 3 and mods.clock.sleeps == [1, 1]
    assert [put for put, _ in store.put_data] == ["session.ready"]


def test_the_certificate_is_logged_and_put_in_no_object_and_the_first_put_is_the_ready_object(monkeypatch, capsys,
                                                                                            tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "")
    assert run.code == "0"
    assert [message for message in run.messages if message.startswith("PUBLIC_CERT: ")] == [
        f"PUBLIC_CERT: {SL_CERT.decode('ascii')}"]
    assert run.store.puts[0][0] == "securelock.ready"
    assert not any(SL_CERT in data for data in run.store._store.values())


def test_the_session_s_checks_and_its_control_go_through_the_app(monkeypatch):
    m = load_modules(monkeypatch)
    swift = recording_swift(m["esr_local"].MemSwift)
    app = FakeApp(swift)
    asked = []
    app.present = lambda name: asked.append(name) or name == "session.control.securelock"
    app.stage("session.control.securelock", "close")
    session = m["etny_session_exec"].SecureLockSession.__new__(m["etny_session_exec"].SecureLockSession)
    session.app, session.control = app, None
    assert session._present("session.input.0.securelock") is False
    assert session._control_requested() == "close"
    assert asked == ["session.input.0.securelock", "session.control.securelock"]


def test_a_beat_the_store_does_not_take_is_passed_over_and_the_next_beat_is_made(mods, caplog):
    answers = [ConnectionError("no answer"), (False, "refused"), (True, None)]
    beats = []

    def put_file_content(bucket, name, prefix, data):
        beats.append(data.getvalue())
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    app = SimpleNamespace(etny_bucket=BUCKET, swift_stream_service=SimpleNamespace(put_file_content=put_file_content))
    probe = mods.securelock_probe.SecurelockProbe(app, CHALLENGE, ORDER_ID)
    with caplog.at_level(logging.ERROR):
        assert [probe.beat(), probe.beat(), probe.beat()] == [1, 2, 3]
    assert "heartbeat 1 not written: ConnectionError" in caplog.messages
    assert "heartbeat 2 not written: refused" in caplog.messages
    assert len(beats) == 3 and len(set(beats)) == 3


# ------------------------------------------------------------------ the key set's views

def test_each_view_of_the_key_set_not_answered_twice_is_made_again(mods):
    ks = mods.suite2_key_set
    _, tz_public = mods.suite2_kem.KEM.key_pair(bytes(range(32)))
    value = ks.build_value(tz_public, 1)
    chain = _Chain(value, "tz-session", (1, hashlib.sha256(value).digest()))
    failures = {name: list(UNANSWERED[:1]) * 2 for name in ("getLatestTrustedZoneImageCertPublicKey",
                                                            "trustedZoneImageKeySet", "getTrustedZoneImageSession",
                                                            "keyStore", "identityKey")}
    answer = chain.answer

    def failing(name, *args):
        if failures.get(name):
            raise failures[name].pop(0)
        return answer(name, *args)

    chain.answer = failing
    s2 = SimpleNamespace(suite2_key_set=ks, answered=mods.answered)
    app = _key_reader(s2, chain, "0xVALIDATORS")
    app._EtnySecureLock__read_trustedzone_key()
    assert app.trustedzone_key == tz_public and mods.clock.sleeps == [1] * 10


def test_a_revert_or_no_data_of_a_view_of_the_key_set_is_an_answer(mods):
    ks = mods.suite2_key_set
    s2 = SimpleNamespace(suite2_key_set=ks, answered=mods.answered)
    _, tz_public = mods.suite2_kem.KEM.key_pair(bytes(range(32)))
    value = ks.build_value(tz_public, 1)
    for failing, why in (("getLatestTrustedZoneImageCertPublicKey", "K1"), ("trustedZoneImageKeySet", "K1"),
                         ("getTrustedZoneImageSession", "K6"), ("keyStore", "K7a"), ("identityKey", "K7a")):
        for error in (_Revert("execution reverted"), _NoData("no data")):
            chain = _Chain(value, "tz-session", (1, hashlib.sha256(value).digest()))
            answer = chain.answer
            chain.answer = lambda name, *args, answer=answer, failing=failing, error=error: (
                _raise(error) if name == failing else answer(name, *args))
            app = _key_reader(s2, chain, "0xVALIDATORS")
            with pytest.raises(ValueError, match=rf"is refused \({why}\)"):
                app._EtnySecureLock__read_trustedzone_key()
    assert mods.clock.sleeps == []


# ------------------------------------------------------------------ the CAS check

# The template's figures of the check by their names in spec
# session-rows.json times.figures.
CAS_FIGURES = {"CAS_READ_ATTEMPTS": "casReadAttempts", "CAS_READ_PAUSE_SECONDS": "casReadPauseSeconds",
               "CAS_CHALLENGE_SECONDS": "casChallengeSeconds", "CAS_ANSWER_MAX_BYTES": "memberAnswerMaxBytes"}


def _cas_app(mods, monkeypatch, member, registry_answers=None, multiaddrs=None, debug=False, environment=True):
    """EtnySecureLock with its CAS check over a stand-in ValidatorRegistry
    (isValidator and validators answer `registry_answers` in turn, then the
    member's record), key store (multiaddrsOf answers `multiaddrs`, each as
    the bytes the template declares) and member (`member`, a _Member)."""
    monkeypatch.setattr(mods.bounded_http, "exchange", member.exchange)
    registry_answers = list(registry_answers or [])
    record = (MRENCLAVE, CERT_HASH, True, 1, 1, 1, "0x" + "0e" * 20)

    def scripted(answer):
        if registry_answers:
            failure = registry_answers.pop(0)
            if isinstance(failure, Exception):
                raise failure
        return answer

    def contract(address, abi):
        calls = {"isValidator": lambda a: scripted(a.lower() == CAS), "validators": lambda a: record,
                 "keyStore": lambda: "0xKEYSTORE",
                 "multiaddrsOf": lambda a: [ma.encode("utf-8") for ma in (
                     multiaddrs if multiaddrs is not None else ["/ip4/10.0.0.5/tcp/19767"])]}
        return SimpleNamespace(caller=lambda: SimpleNamespace(**calls))

    refused = type("CasRefused", (ValueError,), {})
    unanswered = type("CasUnanswered", (Exception,), {})
    cls = _compile(["verify_cas_attestation", "challenge_cas", "_challenge_answer", "_cas_endpoints_from_chain",
                    "__cas_read"],
                   namespace={"answered": mods.answered, "bounded_http": mods.bounded_http, "json": json,
                              "hashlib": hashlib, "base64": base64, "secrets": secrets, "os": os,
                              "CasRefused": refused, "CasUnanswered": unanswered})
    for name in (*CAS_FIGURES, "QUOTE_FORM"):
        setattr(cls, name, _class_constant(name))
    app = cls.__new__(cls)
    app.validator_registry_address = "0x" + "be" * 20
    app.w3 = SimpleNamespace(to_checksum_address=lambda a: a.lower(), eth=SimpleNamespace(contract=contract))
    monkeypatch.setenv("ECAS_CAS_QUOTE", base64.b64encode(_environment_quote(debug)).decode())
    if environment:
        monkeypatch.setenv("ECAS_ATTEST_SESSION", SESSION)
        monkeypatch.setenv("ECAS_ENCLAVE_NONCE", ENV_NONCE)
    else:
        monkeypatch.delenv("ECAS_ATTEST_SESSION", raising=False)
        monkeypatch.delenv("ECAS_ENCLAVE_NONCE", raising=False)
    return app, refused, unanswered


def test_the_cas_check_s_figures_are_the_file_s():
    assert {name: _class_constant(name) for name in CAS_FIGURES} == {
        name: times_figure(figure) for name, figure in CAS_FIGURES.items()}


def test_the_cas_check_passes_on_the_member_s_answer(mods, monkeypatch):
    member = _Member(["quote"])
    app, _, _ = _cas_app(mods, monkeypatch, member)
    assert app.verify_cas_attestation() is None
    assert member.urls == [("http://10.0.0.5:9083/attest/session", times_figure("casChallengeSeconds"),
                            times_figure("memberAnswerMaxBytes"))]


def test_a_registry_read_not_answered_twice_is_made_again_five_seconds_later(mods, monkeypatch):
    app, _, _ = _cas_app(mods, monkeypatch, _Member(["quote"]),
                         registry_answers=[ConnectionError("no answer"), TimeoutError()])
    assert app.verify_cas_attestation() is None
    assert mods.clock.sleeps == [times_figure("casReadPauseSeconds")] * 2


def test_a_registry_no_attempt_of_three_answers_ends_the_check_unanswered(mods, monkeypatch):
    member, attempts = _Member([]), times_figure("casReadAttempts")
    unread = [ConnectionError("no answer")] * (attempts + 1)
    app, _, unanswered = _cas_app(mods, monkeypatch, member, registry_answers=unread)
    with pytest.raises(unanswered):
        app.verify_cas_attestation()
    assert mods.clock.sleeps == [times_figure("casReadPauseSeconds")] * (attempts - 1) and member.urls == []


@pytest.mark.parametrize("answer", [(400, b'{"error":"malformed"}'), (403, b"no such open attestation session"),
                                    (404, b""), (503, b"not minting"), (500, b""), (200, b"no json"),
                                    (200, b'["quote"]'), (200, b'{"address":"0x"}'), (200, b'{"quote":"xyz"}'),
                                    (200, b'{"quote":7}'), (200, b"\xff\xfe"),
                                    "no answer"])
def test_an_endpoint_that_gives_no_answer_of_the_form_is_passed_over_for_the_next(mods, monkeypatch, answer):
    from_answer = mods.bounded_http.NoAnswer("url", "no answer") if answer == "no answer" else answer
    member = _Member([from_answer, "quote"])
    app, _, _ = _cas_app(mods, monkeypatch, member, multiaddrs=["/dns4/cas.example/tcp/19766",
                                                                "/ip4/10.0.0.5/tcp/19767"])
    assert app.verify_cas_attestation() is None
    assert [url for url, _, _ in member.urls] == ["http://cas.example:9082/attest/session",
                                                  "http://10.0.0.5:9083/attest/session"]


def test_a_challenge_no_endpoint_answers_ends_the_check_unanswered(mods, monkeypatch):
    member = _Member([(503, b""), mods.bounded_http.NoAnswer("url", "no answer"), (403, b"")])
    app, _, unanswered = _cas_app(mods, monkeypatch, member,
                                  multiaddrs=["/onion3/abc/tcp/19765", "/dns4/a/tcp/19766", "/ip4/10.0.0.5/tcp/19767"])
    with pytest.raises(unanswered):
        app.verify_cas_attestation()
    assert [url for url, _, _ in member.urls] == ["http://a:9082/attest/session", "http://10.0.0.5:9083/attest/session",
                                                  "http://abc.onion:9081/attest/session"]


def test_a_member_that_publishes_ip6_and_dns4_gives_one_origin_the_dns4_one(mods, monkeypatch):
    member = _Member([(503, b"")])
    app, _, unanswered = _cas_app(mods, monkeypatch, member,
                                  multiaddrs=["/ip6/fd00::5/tcp/19766", "/dns4/cas.example/tcp/19767"])
    with pytest.raises(unanswered):
        app.verify_cas_attestation()
    assert [url for url, _, _ in member.urls] == ["http://cas.example:9083/attest/session"]
    assert app._cas_endpoints_from_chain(CAS) == ["http://cas.example:9083"]


def test_the_key_store_s_string_list_has_the_encoding_of_a_bytes_list():
    texts = ["/ip4/10.0.0.5/tcp/19767", "", "/dns4/" + "h" * 40 + "/tcp/19767"]
    assert encode(["string[]"], [texts]) == encode(["bytes[]"], [[text.encode("utf-8") for text in texts]])


def test_an_endpoint_that_is_no_utf_8_text_is_passed_over_the_cas_s_others_and_the_next_member_s_stand(mods,
                                                                                                       monkeypatch):
    member = _Member(["quote"])
    app, _, _ = _cas_app(mods, monkeypatch, member)
    rpc = ValidatorsRpc([(CAS, [*NO_TEXT, b"/onion3/abc/tcp/19765", b"/ip4/10.0.0.5/tcp/19767", NO_TEXT[0]]),
                         ("0x" + "c5" * 20, [NO_TEXT[1], b"/dns4/cas.example/tcp/19766"])])
    app.w3 = Web3(rpc)
    assert app.verify_cas_attestation() is None
    assert [url for url, _, _ in member.urls] == ["http://10.0.0.5:9083/attest/session"]
    assert [name for name, *_ in rpc.calls].count("multiaddrsOf") == 1 and mods.clock.sleeps == []
    assert app._cas_endpoints_from_chain(CAS) == ["http://10.0.0.5:9083", "http://abc.onion:9081"]
    assert app._cas_endpoints_from_chain("0x" + "c5" * 20) == ["http://cas.example:9082"]


def test_a_cas_whose_endpoints_are_all_no_utf_8_text_is_refused_as_one_that_publishes_none(mods, monkeypatch):
    sentences = []
    for endpoints in ([], NO_TEXT):
        member = _Member([])
        app, refused, _ = _cas_app(mods, monkeypatch, member)
        app.w3 = Web3(ValidatorsRpc([(CAS, endpoints)]))
        with pytest.raises(refused) as ended:
            app.verify_cas_attestation()
        sentences.append(str(ended.value))
        assert member.urls == [] and mods.clock.sleeps == []
    assert sentences[0] == sentences[1] and "no dialable endpoint on chain" in sentences[0]


def test_the_endpoints_read_not_answered_is_made_again_and_no_answer_of_three_ends_the_check(mods, monkeypatch):
    member = _Member(["quote"])
    app, _, unanswered = _cas_app(mods, monkeypatch, member)
    contract = app.w3.eth.contract
    failures = [ConnectionError("no answer")] * 2

    def store_contract(address, abi):
        if address == "0xKEYSTORE" and failures:
            error = failures.pop(0)
            return SimpleNamespace(caller=lambda: SimpleNamespace(multiaddrsOf=lambda a: _raise(error)))
        return contract(address, abi)

    app.w3.eth.contract = store_contract
    assert app.verify_cas_attestation() is None and mods.clock.sleeps == [5, 5]
    failures[:] = [ConnectionError("no answer")] * 3
    with pytest.raises(unanswered):
        app.verify_cas_attestation()


@pytest.mark.parametrize("case", ["no quote", "a debug CAS", "no session id", "no endpoint on chain",
                                  "a commitment of another nonce"])
def test_a_refusing_answer_ends_the_check_refused(mods, monkeypatch, case):
    member = _Member([(200, json.dumps({"quote": _quote(bytes(32) + bytes.fromhex(CAS[2:]) + bytes(12)).hex()})
                       .encode())] if case == "a commitment of another nonce" else ["quote"])
    app, refused, _ = _cas_app(mods, monkeypatch, member, debug=case == "a debug CAS",
                               multiaddrs=[] if case == "no endpoint on chain" else None,
                               environment=case != "no session id")
    if case == "no quote":
        monkeypatch.delenv("ECAS_CAS_QUOTE")
    with pytest.raises(refused):
        app.verify_cas_attestation()


def test_a_debug_cas_is_refused_whatever_network_type_the_build_bakes():
    source = (SRC / "securelock.py.tmpl").read_text(encoding="utf-8")
    check = next(line for line in source.splitlines() if "attributes[0] & 0x02" in line)
    assert check.strip() == "if attributes[0] & 0x02:"
    assert "CAS_ATTESTATION_FAULT" not in source and "cas_attestation_fault" not in source


# ------------------------------------------------------------------ the process's ends

# The sentences of spec handover.json securelock that state the exit status
# of an end the securelock makes itself.
STATUSES = {
    "unanswered": "with a read or the challenge not answered the securelock's process ends with status ([0-9]+) "
                  "before the ready object, nothing written",
    "refused": "A CAS refused by an answer ends it with status ([0-9]+), nothing written",
    "other": "every other end the securelock makes itself is status ([0-9]+)",
}


def stated_status(end):
    """The exit status the file states of `end`, a name of STATUSES."""
    (status,) = re.findall(STATUSES[end], " ".join(suite2_spec("handover.json")["securelock"]))
    return int(status)


def test_a_cas_an_answer_refuses_ends_with_status_0_and_nothing_written(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "", validator_registry="0x" + "be" * 20,
                   cas=False)
    assert run.exit_code == 0 == stated_status("refused")
    assert ("CAS ATTESTATION INVALID: no ECAS_CAS_QUOTE in the session environment (unattested CAS)"
            in run.messages)
    assert run.store.puts == []


def test_a_cas_check_no_attempt_answered_ends_with_status_1_and_nothing_written(monkeypatch, capsys, tmp_path):
    quote = base64.b64encode(_environment_quote()).decode()
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "", validator_registry="0x" + "be" * 20,
                   cas=False, environment={"ECAS_CAS_QUOTE": quote, "ECAS_ATTEST_SESSION": SESSION,
                                           "ECAS_ENCLAVE_NONCE": ENV_NONCE})
    assert run.exit_code == 1 == stated_status("unanswered")
    assert run.store.puts == []


CAS_CHECK_ENV = ("ECAS_CAS_QUOTE", "ECAS_ATTEST_SESSION", "ECAS_ENCLAVE_NONCE")
# Each end of the CAS check: (the run's options, its exit code, its task code).
CAS_ENDS = {
    "a check that passed": (dict(), None, "0"),
    "a check a refusing answer ended": (
        dict(environment={"ECAS_CAS_QUOTE": base64.b64encode(_environment_quote(debug=True)).decode()}), 0, None),
    "a check no attempt answered": (dict(cas=False, validator_registry="0x" + "be" * 20,
                                         environment=cas_environment()), 1, None),
    "a build that bakes no ValidatorRegistry": (dict(self_signing=True, environment=cas_environment()), None, "0"),
}


@pytest.mark.parametrize("end", sorted(CAS_ENDS))
def test_once_the_cas_check_ended_the_environment_holds_none_of_its_three_variables(monkeypatch, capsys, tmp_path,
                                                                                   end):
    options, exit_code, code = CAS_ENDS[end]
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "", **options)
    assert (run.exit_code, run.code) == (exit_code, code)
    assert [name for name in CAS_CHECK_ENV if name in os.environ] == []


@pytest.mark.parametrize("absent", [KEY_FILE, CERT_FILE], ids=["no key", "no certificate"])
def test_a_start_whose_session_placed_no_key_or_no_certificate_ends_with_status_0_and_nothing_written(
        monkeypatch, capsys, tmp_path, absent):
    def before_start(mods):
        exists = os.path.exists
        monkeypatch.setattr(os.path, "exists", lambda path: path != absent and exists(path))
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "", before_start=before_start)
    assert run.exit_code == 0 == stated_status("other")
    assert "Invalid encalve session or network type" in run.messages
    assert run.store.gets == [] and run.store.puts == [] and run.secret_opens == []


def test_the_main_block_s_one_end_of_another_status_than_0_is_a_cas_check_not_answered():
    guard = next(node for node in ast.parse((SRC / "securelock.py.tmpl").read_text(encoding="utf-8")).body
                 if isinstance(node, ast.If) and getattr(node.test.left, "id", "") == "__name__")
    ends = [node for node in ast.walk(guard) if isinstance(node, ast.Call)
            and ast.unparse(node.func) in ("exit", "os._exit", "sys.exit", "quit")]
    assert sorted(ast.unparse(end) for end in ends) == ["exit(0)"] * 5 + ["exit(1)", "os._exit(0)"]
    (unanswered,) = [node for node in ast.walk(guard) if isinstance(node, ast.If)
                     and [ast.unparse(statement) for statement in node.body] == ["exit(1)"]]
    assert ast.unparse(unanswered.test) == "isinstance(e, CasUnanswered)"


def test_a_key_set_that_fails_its_checks_ends_with_status_0_and_no_ready_object(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "",
                   chain={REGISTRY: {"trustedZoneImageKeySet": lambda image_hash, suite: b""}})
    assert run.exit_code == 0 == stated_status("other")
    assert run.store.puts == []


def test_a_failure_after_the_ready_object_ends_with_status_0_after_its_report(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "", flip=("payload.securelock",))
    assert run.exit_code == 0 == stated_status("other")
    assert (run.code, run.result) == ("20", "INVALID PAYLOAD SIGNATURE")


def test_a_result_ends_the_process_with_no_status_of_its_own(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "")
    # The template's last line is reached: the interpreter's status, 0.
    assert run.exit_code is None and run.code == "0" and stated_status("other") == 0


def test_a_presence_check_the_store_does_not_answer_twice_is_made_again_and_the_run_goes_on(monkeypatch, capsys,
                                                                                         tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "",
                   failing_checks={"task.securelock": 2, "payload.securelock": 2})
    assert run.exit_code is None and run.code == "0"
    assert "the presence check of task.securelock not answered (attempt 2): ConnectionError" in run.messages


# ------------------------------------------------------------------ the chain's provider

class _Server:
    """A loopback HTTP server on a port of its own: `handle(handler, body)`
    answers each POST; the requests' bodies and headers are kept."""

    def __init__(self, handle):
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                outer.requests.append((self.path, dict(self.headers), body))
                handle(self, body)

            def do_GET(self):
                outer.requests.append((self.path, dict(self.headers), b""))
                handle(self, b"")

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def serve():
    servers = []

    def start(handle):
        server = _Server(handle)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


def _answer(handler, status, body, length=None):
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body) if length is None else length))
    handler.end_headers()
    handler.wfile.write(body)


def test_a_chain_read_is_answered_through_the_provider(mods, serve):
    from web3 import Web3

    def handle(handler, body):
        request = json.loads(body)
        _answer(handler, 200, json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": "0x1c9c380"}).encode())

    server = serve(handle)
    w3 = Web3(mods.chain_rpc.ChainProvider(server.url))
    assert w3.eth.block_number == 30000000
    assert server.requests[0][1]["Connection"] == "close"


@pytest.mark.parametrize("case", ["a status of 500", "a body that is no JSON", "an answer to another id",
                                  "an answer of no result and no error"])
def test_a_chain_request_without_an_answer_of_its_form_is_made_once(mods, serve, case):
    from web3 import Web3

    def handle(handler, body):
        request = json.loads(body)
        answers = {"a status of 500": (500, b"{}"), "a body that is no JSON": (200, b"<html>"),
                   "an answer to another id": (200, json.dumps({"jsonrpc": "2.0", "id": request["id"] + 1,
                                                                "result": "0x1"}).encode()),
                   "an answer of no result and no error": (200, json.dumps({"jsonrpc": "2.0",
                                                                            "id": request["id"]}).encode())}
        _answer(handler, *answers[case])

    server = serve(handle)
    w3 = Web3(mods.chain_rpc.ChainProvider(server.url))
    with pytest.raises(mods.chain_rpc.ChainCallError):
        w3.eth.block_number
    assert len(server.requests) == 1


def test_a_revert_is_an_answer_web3_raises(mods, serve):
    from web3 import Web3
    from web3.exceptions import ContractLogicError

    def handle(handler, body):
        request = json.loads(body)
        if request["method"] == "eth_call":
            answer = {"error": {"code": 3, "message": "execution reverted", "data": "0x"}}
        else:
            answer = {"result": "0x7a69"}
        _answer(handler, 200, json.dumps(dict(answer, jsonrpc="2.0", id=request["id"])).encode())

    server = serve(handle)
    w3 = Web3(mods.chain_rpc.ChainProvider(server.url))
    contract = w3.eth.contract(address="0x" + "11" * 20, abi=[{"name": "keyStore", "type": "function",
                                                               "stateMutability": "view", "inputs": [],
                                                               "outputs": [{"type": "address"}]}])
    with pytest.raises(ContractLogicError):
        contract.caller().keyStore()
    assert [json.loads(body)["method"] for _, _, body in server.requests].count("eth_call") == 1


@pytest.mark.parametrize("case", ["silent", "dripping"])
def test_a_chain_request_ends_at_its_deadline_whole_or_not_and_is_made_once(mods, serve, case):
    from web3 import Web3
    stop = threading.Event()

    def handle(handler, body):
        if case == "silent":
            stop.wait(5)
            return
        handler.send_response(200)
        handler.send_header("Content-Length", "100")
        handler.end_headers()
        for _ in range(100):
            if stop.wait(0.1):
                return
            handler.wfile.write(b" ")
            handler.wfile.flush()

    server = serve(handle)
    w3 = Web3(mods.chain_rpc.ChainProvider(server.url, deadline_seconds=0.6))
    started = time.monotonic()
    with pytest.raises(mods.chain_rpc.ChainCallError, match="no whole answer within the deadline"):
        w3.eth.block_number
    elapsed = time.monotonic() - started
    stop.set()
    assert 0.5 <= elapsed < 3 and len(server.requests) == 1
    assert mods.chain_rpc.CHAIN_CALL_SECONDS == times_figure("chainCallSeconds")
    assert mods.chain_rpc.ChainProvider(server.url).deadline_seconds == times_figure("chainCallSeconds")


def test_the_securelock_s_web3_is_built_over_the_provider_of_one_attempt():
    source = (SRC / "securelock.py.tmpl").read_text(encoding="utf-8")
    assert "self.w3 = Web3(chain_rpc.ChainProvider(self.web3_provider))" in source
    assert "HTTPProvider" not in source and "urllib.request" not in source


def _tls_files(directory):
    """A root certificate and a server certificate for 127.0.0.1 it signs,
    with the server's key, as PEM files under `directory`: (root, server
    certificate, server key)."""
    import datetime
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    root_key, server_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "a root of the test")])
    root = (x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name)
            .public_key(root_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
            .sign(root_key, hashes.SHA256()))
    server = (x509.CertificateBuilder()
              .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")]))
              .issuer_name(root_name).public_key(server_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
              .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
              .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                             critical=False)
              .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
                             critical=False)
              .sign(root_key, hashes.SHA256()))
    files = directory / "root.pem", directory / "server.pem", directory / "server-key.pem"
    files[0].write_bytes(root.public_bytes(serialization.Encoding.PEM))
    files[1].write_bytes(server.public_bytes(serialization.Encoding.PEM))
    files[2].write_bytes(server_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    return files


@pytest.fixture
def tls_server(tmp_path):
    """A loopback HTTPS server whose certificate the root of _tls_files
    signs, answering every POST 200 with the body {"ok": 1}: (its URL, the
    root's file)."""
    root, certificate, key = _tls_files(tmp_path)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            _answer(self, 200, b'{"ok": 1}')

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"https://127.0.0.1:{server.server_address[1]}/", root
    server.shutdown()
    server.server_close()


def test_an_https_url_is_dialled_with_certifi_s_roots(mods, monkeypatch, tls_server):
    import certifi

    url, root = tls_server
    bundle = certifi.where()
    monkeypatch.setattr(mods.bounded_http.certifi, "where", lambda: str(root))
    assert mods.bounded_http.exchange(url, "POST", {}, b"{}", 10) == (200, b'{"ok": 1}')
    monkeypatch.setattr(mods.bounded_http.certifi, "where", lambda: bundle)
    with pytest.raises(mods.bounded_http.NoAnswer) as refused:
        mods.bounded_http.exchange(url, "POST", {}, b"{}", 10)
    assert refused.value.detail == "SSLCertVerificationError"
    # The context holds the bundle's roots and no root of the host's own store.
    with open(bundle, encoding="ascii") as roots:
        count = roots.read().count("-----BEGIN CERTIFICATE-----")
    assert mods.bounded_http.tls_context().cert_store_stats()["x509_ca"] == count


def test_the_freeze_stage_installs_certifi_whose_roots_bounded_http_dials_with():
    listing = (SRC.parent / "requirements.txt").read_text(encoding="utf-8")
    assert [word for word in listing.split() if word.startswith("certifi==")] == ["certifi==2026.11.20"]


# ------------------------------------------------------------------ the store's client

def test_the_store_s_client_makes_one_attempt_on_a_connection_of_its_own(mods, serve):
    def handle(handler, body):
        handler.send_response(503)
        handler.send_header("Content-Type", "application/xml")
        error = (b'<?xml version="1.0" encoding="UTF-8"?><Error><Code>SlowDown</Code><Message>m</Message>'
                 b'<Resource>/b</Resource><RequestId>r</RequestId><HostId>h</HostId></Error>')
        handler.send_header("Content-Length", str(len(error)))
        handler.end_headers()
        handler.wfile.write(error)

    server = serve(handle)
    store = mods.swift_stream_service.SwiftStreamService(server.url[len("http://"):], "access", "secret")
    with pytest.raises(Exception):
        mods.answered.stored(store, BUCKET, "task.securelock")
    assert len(server.requests) == 1 and server.requests[0][1]["Connection"] == "close"


def test_a_store_call_ends_once_its_idle_bound_passes_without_a_byte(mods, serve, monkeypatch):
    stop = threading.Event()
    server = serve(lambda handler, body: stop.wait(5))
    monkeypatch.setattr(mods.swift_stream_service, "STORE_IDLE_SECONDS", 0.5)
    store = mods.swift_stream_service.SwiftStreamService(server.url[len("http://"):], "access", "secret")
    started = time.monotonic()
    with pytest.raises(Exception) as error:
        mods.answered.stored(store, BUCKET, "task.securelock")
    elapsed = time.monotonic() - started
    stop.set()
    assert 0.4 <= elapsed < 3 and len(server.requests) == 1
    assert not mods.answered.unresolved_host(error.value)


def test_a_store_whose_host_the_resolver_does_not_know_is_told_by_its_error(mods, monkeypatch):
    def unresolved(*args, **kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "getaddrinfo failed")

    monkeypatch.setattr(socket, "getaddrinfo", unresolved)
    store = mods.swift_stream_service.SwiftStreamService("etny-swift-stream:9000", "access", "secret")
    with pytest.raises(Exception) as error:
        mods.answered.stored(store, BUCKET, ".env")
    assert mods.answered.unresolved_host(error.value)


def test_the_store_s_client_ends_a_request_after_the_file_s_idle_seconds(mods):
    idle = times_figure("storeIdleSeconds")
    assert mods.swift_stream_service.STORE_IDLE_SECONDS == idle
    client = mods.swift_stream_service.SwiftStreamService("etny-swift-stream:9000", "access", "secret").client
    bound = client._http.connection_pool_kw["timeout"]
    assert (bound.connect_timeout, bound.read_timeout) == (idle, idle)
