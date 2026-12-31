"""The pynithy securelock's store user on a MinIO: what the securelock's own
client (src/swift_stream_service.py, made of the credential
src/store_credential.py reads of the user's file) is given and what it is
refused.

The tests of the user skip unless ECLD_TEST_STORE_ENDPOINT names the MinIO's
host:port. They read beside it ECLD_TEST_STORE_CREDENTIAL, the path of the
credential file of a user the node agent made, ECLD_TEST_STORE_BUCKET, the
bucket that user is of, which holds a `.env`, and ECLD_TEST_STORE_ROLE, the
user's role, `securelock`: a user of another role is another program's, and
the tests skip. The client they run is the image's: an installed minio of
another version than requirements.txt pins fails them.

The user puts every name of tests/test_store_names.py's ROW, one of more
than 5,242,880 bytes in parts among them, reads each back, finds it by a
presence check, reads and finds the bucket's `.env`, and is told an absent
object by NoSuchKey. It is refused, each time with
AccessDenied, the put of a name the trustedzone or the node agent writes, in
one request and in parts, the removal of an object, alone and in a list, the
creation of a bucket, and every call on another bucket. No text of a refused
request, and no line the securelock logs of one, holds a key."""
import importlib
import importlib.metadata
import io
import logging
import os
import re
import sys
from types import SimpleNamespace

import pytest
from minio.deleteobjects import DeleteObject
from minio.error import S3Error

from tests.f_session_support import CHALLENGE, ORDER_ID, SRC
from tests.securelock_main import store_service
from tests.test_store_names import BEAT, CIDS, ROW, row_form

OTHER_BUCKET = "etny-bucket-integration"
# The most bytes minio-py puts in one request.
ONE_REQUEST_BYTES = 5 * 1024 * 1024
DIGEST = "ab" * 32

# A name of each entry of ROW, an output's number of one digit to four, a
# want's CID of each form.
SAMPLES = {"<n>": ("0", "10", "511", "9999"), "<cid>": CIDS}
OWN_NAMES = [name for entry in ROW for name in
             next(([entry.replace(token, sample) for sample in samples] for token, samples in SAMPLES.items()
                   if token in entry), [entry])]
# The names of a result and of an output, whose bytes the program decides.
LARGE_NAMES = ["result.trustedzone", "session.output.7"]
# The names the trustedzone writes, of both stacks' securelocks, then the
# node agent's.
OTHERS_NAMES = [
    "session.wallet.proof", "task.securelock", "task.clock.securelock", "session.config.securelock",
    "session.control.securelock", "payload.etny.securelock", "payload.securelock", "input.txt.securelock",
    "input.securelock", "session.input.0.securelock", *(f"state.{cid}.enc" for cid in CIDS), "session.output.0.bin",
    "session.output.0.commits", "session.output.0.proof", "transaction.txt", "transaction.call", "result.txt",
    ".env", "payload.etny", "input.txt", f"session.input.data.{DIGEST}", "session.replay.0",
]
# Names of no program's list.
NO_PROGRAM_S_NAMES = ["cert.pem", "session.output.12345", "state.0.enc", "other"]


def _setting(name):
    value = os.environ.get(name, "")
    if not value:
        pytest.fail(f"{name} is not set: the store tests read it beside ECLD_TEST_STORE_ENDPOINT")
    return value


def pinned(package):
    """The version of `package` the securelock's requirements.txt pins."""
    listing = (SRC.parent / "requirements.txt").read_text(encoding="utf-8")
    (version,) = re.findall(rf"^{re.escape(package)}==(\S+)", listing, re.M)
    return version


def assert_the_image_s_client():
    installed = importlib.metadata.version("minio")
    if installed != pinned("minio"):
        pytest.fail(f"minio {installed} is installed and the securelock's requirements.txt pins minio "
                    f"{pinned('minio')}: the store tests run the client of the image")


def _service_of(credential, endpoint):
    """The securelock's own store service at `endpoint`, made of the
    reader's answer for the file `credential`, and holds_key(text), whether a
    text holds one of the file's two keys. The service's client and that
    function hold the keys and no value of the tests does, so that what
    pytest prints of a failed test holds none."""
    lines = []
    access_key, secret_key, source = importlib.import_module("store_credential").load(path=credential,
                                                                                      log=lines.append)
    if source != "file":
        pytest.fail(f"no credential is read of ECLD_TEST_STORE_CREDENTIAL: {lines}")
    return store_service(endpoint, access_key, secret_key), lambda text: access_key in text or secret_key in text


@pytest.fixture
def user(monkeypatch):
    """The store as the securelock reaches it: its own service, made of the
    reader's answer for the user's file, the bucket, and holds_key, which
    tells whether a text holds one of the user's keys. The calling test skips
    without a MinIO."""
    endpoint = os.environ.get("ECLD_TEST_STORE_ENDPOINT", "")
    if not endpoint:
        pytest.skip("ECLD_TEST_STORE_ENDPOINT names no MinIO (host:port)")
    role = _setting("ECLD_TEST_STORE_ROLE")
    if role != "securelock":
        pytest.skip(f"the credential's user is of the role {role}")
    assert_the_image_s_client()
    bucket, credential = _setting("ECLD_TEST_STORE_BUCKET"), _setting("ECLD_TEST_STORE_CREDENTIAL")
    monkeypatch.syspath_prepend(str(SRC))
    for name in ("store_credential", "answered", "securelock_probe"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    service, holds_key = _service_of(credential, endpoint)
    return SimpleNamespace(service=service, bucket=bucket, holds_key=holds_key,
                           answered=importlib.import_module("answered"),
                           probe=importlib.import_module("securelock_probe"))


def _error(user, call):
    """The S3 error `call` ends in, raised by the client or answered by the
    service; its text and what the store wrote of it hold neither key."""
    try:
        answer = call()
        assert isinstance(answer, tuple) and answer[0] is False, "the call is refused"
        error = answer[1]
    except S3Error as raised:
        error = raised
    held = user.holds_key(f"{error} {error!r} {vars(error)}")
    assert not held, "no key in the text of a refused request"
    return error.code


def _put(user, bucket, name, size=10):
    return user.service.put_file_content(bucket, name, "", io.BytesIO(b"\0" * size))


def test_the_names_of_these_tests_are_of_the_row_or_of_another_program():
    form = row_form()
    assert [name for name in OWN_NAMES + LARGE_NAMES if not form.fullmatch(name)] == []
    assert [name for name in OTHERS_NAMES + NO_PROGRAM_S_NAMES if form.fullmatch(name)] == []


def test_a_client_of_another_version_than_the_image_s_is_named_with_the_pin(monkeypatch):
    monkeypatch.setattr(importlib.metadata, "version", lambda package: {"minio": pinned("minio")}[package])
    assert_the_image_s_client()
    monkeypatch.setattr(importlib.metadata, "version", lambda package: {"minio": "0.0.1"}[package])
    with pytest.raises(pytest.fail.Exception) as failed:
        assert_the_image_s_client()
    assert str(failed.value) == (f"minio 0.0.1 is installed and the securelock's requirements.txt pins minio "
                                 f"{pinned('minio')}: the store tests run the client of the image")


def test_the_user_puts_reads_and_stats_each_of_the_securelock_s_names(user):
    for name in OWN_NAMES:
        user.answered.taken(user.service, user.bucket, name, name.encode("ascii"))
        read = user.answered.stored(user.service, user.bucket, name)
        # The securelock of a running order puts its beat under the same name
        # each second: the object is there, its bytes this put's or a beat's.
        assert read is not None if name == BEAT else read == name.encode("ascii"), name
        assert user.answered.present(user.service, user.bucket, name) is True, name


@pytest.mark.parametrize("name", LARGE_NAMES)
def test_the_user_puts_an_object_of_more_than_one_request_in_parts(user, name):
    data = os.urandom(ONE_REQUEST_BYTES + 1)
    user.answered.taken(user.service, user.bucket, name, data)
    read = user.answered.stored(user.service, user.bucket, name)
    assert read == data
    # The ETag of an object put in parts names their number.
    assert user.service.client.stat_object(user.bucket, name).etag.strip('"').endswith("-2")


def test_the_user_reads_another_program_s_object_of_its_bucket_and_is_told_an_absent_one(user):
    assert user.answered.present(user.service, user.bucket, ".env") is True
    assert user.answered.stored(user.service, user.bucket, ".env") is not None
    for name in (f"session.input.{os.urandom(4).hex()}.securelock", f"state.want.{os.urandom(4).hex()}"):
        assert user.answered.stored(user.service, user.bucket, name) is None, name
        assert user.answered.present(user.service, user.bucket, name) is False, name


@pytest.mark.parametrize("size", [10, ONE_REQUEST_BYTES + 1], ids=["one request", "parts"])
def test_the_user_is_refused_the_put_of_every_name_that_is_not_the_securelock_s(user, size):
    names = OTHERS_NAMES + NO_PROGRAM_S_NAMES
    codes = {name: _error(user, lambda: _put(user, user.bucket, name, size)) for name in names}
    assert codes == dict.fromkeys(names, "AccessDenied")


def test_the_user_removes_no_object_alone_or_in_a_list(user):
    own = "run.started"
    user.answered.taken(user.service, user.bucket, own, b"x")
    client = user.service.client
    for name in (".env", own):
        assert _error(user, lambda: client.remove_object(user.bucket, name)) == "AccessDenied", name
    # The store answers a list's removal with an answer for each name.
    refused = list(client.remove_objects(user.bucket, [DeleteObject(".env"), DeleteObject(own)]))
    assert sorted((error.name, error.code) for error in refused) == [(".env", "AccessDenied"), (own, "AccessDenied")]
    assert all(user.answered.present(user.service, user.bucket, name) for name in (".env", own))


def test_the_user_makes_no_bucket_and_removes_none(user):
    client = user.service.client
    assert _error(user, lambda: client.make_bucket(f"ecld-store-test-{os.urandom(4).hex()}")) == "AccessDenied"
    assert _error(user, lambda: client.remove_bucket(user.bucket)) == "AccessDenied"
    user.answered.bucket_made(user.service, user.bucket)


def test_every_call_of_the_user_on_another_bucket_is_refused(user):
    assert user.bucket != OTHER_BUCKET
    service, client = user.service, user.service.client
    calls = {
        "a bucket's creation": lambda: service.create_bucket(OTHER_BUCKET),
        "a read": lambda: service.get_file_content_bytes(OTHER_BUCKET, ".env"),
        "a presence check": lambda: service.is_object_in_bucket(OTHER_BUCKET, ".env"),
        "a put": lambda: _put(user, OTHER_BUCKET, "run.started"),
        "a put in parts": lambda: _put(user, OTHER_BUCKET, "result.trustedzone", ONE_REQUEST_BYTES + 1),
        "a removal": lambda: client.remove_object(OTHER_BUCKET, ".env"),
        "a listing": lambda: list(client.list_objects(OTHER_BUCKET)),
    }
    assert {name: _error(user, call) for name, call in calls.items()} == dict.fromkeys(calls, "AccessDenied")


def test_what_the_securelock_logs_of_a_refused_request_holds_no_key(user, caplog):
    answered = user.answered
    with caplog.at_level(logging.DEBUG):
        for what, call in (
                ("the put", lambda: answered.taken(user.service, user.bucket, "task.securelock", b"x")),
                ("the read", lambda: answered.stored(user.service, OTHER_BUCKET, ".env")),
                ("the presence check", lambda: answered.present(user.service, OTHER_BUCKET, ".env"))):
            with pytest.raises(answered.Unanswered):
                answered.until_answered(call, what, attempts=1)
        app = SimpleNamespace(etny_bucket=OTHER_BUCKET, swift_stream_service=user.service)
        assert user.probe.SecurelockProbe(app, CHALLENGE, ORDER_ID).beat() == 1
    beats = [line for line in caplog.messages if line.startswith("heartbeat 1 not written: ")]
    assert len(beats) == 1 and "code: AccessDenied" in beats[0]
    held = user.holds_key("\n".join(caplog.messages))
    assert not held, "no key in a log line"
