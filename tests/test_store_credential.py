"""The credential of the pynithy securelock's object store: the reader
(src/store_credential.py) and the template's use of it. The node agent
mounts the credential of the securelock's store user read-only at
/run/ecld/store.json.

  - store_credential.py is the reader's text, by the SHA-256 and the length
    of its bytes, whose line ends .gitattributes gives as LF.
  - The reader's answers: VECTORS (a file's content; the two keys, or the
    reason it gives none), BYTE_FILES, a directory at the path, nothing at the
    path, a regular file as the path's parent, eight MiB read as one read of
    4097 bytes, and the call with no argument. Each answer comes with one log
    line, through a `log` of the test's own and through logging.info, which
    names the path and the reason and holds neither key and nothing of the
    file.
  - The reader's own pair stands in no other file of the securelock's tree.
    The template imports the reader once, calls load() once with no argument
    in the statement before the one that makes its one SwiftStreamService,
    gives it the two keys and names them in one statement more, which drops
    them; no other module of src/ imports the reader.
  - A start through the template's main block (tests/securelock_main.py): the
    store's client is made once, after the reader's one line, with the file's
    keys, or with the reader's own pair where there is no file or one it
    refuses; neither key stands in a log line, the program's globals, the
    environment, the bucket or, once the client is made, a place of the
    securelock's modules. Through the securelock's own store service over
    loopback servers: every request is signed under the file's keys, a store
    that refuses them is asked under no other, and what is logged of a refused
    request, or of one not answered, holds neither key."""
import ast
import builtins
import hashlib
import http.server
import importlib
import inspect
import json
import logging
import os
import re
import socketserver
import sys
import threading
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from tests.f_session_support import BUCKET, CHALLENGE, ORDER_ID, SRC
from tests.securelock_main import TEMPLATE, places_of, run_main, store_service
from tests.test_securelock_env import run_main as env_run_main, store_with

SECURELOCK = SRC.parent
READER = SRC / "store_credential.py"
READER_SHA256 = "471fad84c57cded9db21e14aab7f3edabbc69ad5a269c53351916b9ce7974089"
READER_BYTES = 1905
CREDENTIAL_PATH = "/run/ecld/store.json"
MAX_BYTES = 4096
# The template's store.
STORE_ENDPOINT = "etny-swift-stream:9000"
# Stands in a vector for the reader's own pair, one value for both keys, which
# the tests take from the reader (_own).
OWN = "@OWN@"

# content: the file's text, whose UTF-8 encoding is its bytes; the two keys
# the reader answers, or the reason it logs.
VECTORS = json.loads(r'''[
 {"id":"V01","content":"{\"accessKey\":\"ecldtz0123456789abcd\",\"secretKey\":\"0123456789abcdef0123456789abcdef01234567\"}\n","accessKey":"ecldtz0123456789abcd","secretKey":"0123456789abcdef0123456789abcdef01234567"},
 {"id":"V02","content":"{\"accessKey\":\"@OWN@\",\"secretKey\":\"@OWN@\"}\n","accessKey":"@OWN@","secretKey":"@OWN@"},
 {"id":"V03","content":"{\"accessKey\":\"abc\",\"secretKey\":\"12345678\"}","accessKey":"abc","secretKey":"12345678"},
 {"id":"V04","content":" {\r\n\t\"accessKey\" : \"abc\" ,\r\n\t\"secretKey\" : \"12345678\"\r\n}\r\n","accessKey":"abc","secretKey":"12345678"},
 {"id":"V05","content":"{\"accessKey\":\"zzz\",\"accessKey\":\"abc\",\"secretKey\":\"12345678\"}\n","reason":"malformed"},
 {"id":"V06","content":"","reason":"malformed"},
 {"id":"V07","content":"accessKey=abc\n","reason":"malformed"},
 {"id":"V08","content":"\f{\"accessKey\":\"abc\",\"secretKey\":\"12345678\"}\n","reason":"malformed"},
 {"id":"V09","content":"[]","reason":"malformed"},
 {"id":"V10","content":"null","reason":"malformed"},
 {"id":"V11","content":"{\"accessKey\":\"abc\"}","reason":"malformed"},
 {"id":"V12","content":"{\"accessKey\":\"abc\",\"secretKey\":\"12345678\",\"bucket\":\"other-v3\"}","reason":"malformed"},
 {"id":"V13","content":"{\"accessKey\":123,\"secretKey\":\"12345678\"}","reason":"malformed"},
 {"id":"V14","content":"{\"accessKey\":\"ab\",\"secretKey\":\"12345678\"}","reason":"malformed"},
 {"id":"V15","content":"{\"accessKey\":\"abcdefghijklmnopqrstu\",\"secretKey\":\"12345678\"}","reason":"malformed"},
 {"id":"V16","content":"{\"accessKey\":\"abc-def\",\"secretKey\":\"12345678\"}","reason":"malformed"},
 {"id":"V17","content":"{\"accessKey\":\"abc\\n\",\"secretKey\":\"12345678\"}","reason":"malformed"},
 {"id":"V18","content":"{\"accessKey\":\"abc\",\"secretKey\":\"1234567\"}","reason":"malformed"},
 {"id":"V19","content":"{\"accessKey\":\"abc\",\"secretKey\":\"12345678901234567890123456789012345678901\"}","reason":"malformed"},
 {"id":"V20","content":"{\"accessKey\":\"abc\",\"secretKey\":\"1234/678\"}","reason":"malformed"},
 {"id":"V21","content":"{\"secretKey\":\"12345678\",\"accessKey\":\"abc\"}\n","reason":"malformed"},
 {"id":"V22","content":"{\"accessKey\":\"\\u0061bc\",\"secretKey\":\"12345678\"}\n","reason":"malformed"},
 {"id":"V23","content":"{\"accessKey\":\"abc\",\"secretKey\":\"12345678\"}\n\n{}","reason":"malformed"},
 {"id":"V24","content":"{\"accessKey\":\"abc\",\"secretKey\":\"12345678\"}\u0000","reason":"malformed"},
 {"id":"V25","content":"{\"accessKey\":\"abc\",\"secretKey\":\"12345678\"}\u000b","reason":"malformed"},
 {"id":"V26","content":"{\"accessKey\":\"abc\",\"secretKey\":\"12345678\u00e9\"}","reason":"malformed"}
]''')
V03 = next(vector for vector in VECTORS if vector["id"] == "V03")["content"].encode("utf-8")

# The files given as bytes: the two keys the reader answers, or the reason.
BYTE_FILES = {
    "B01": (bytes.fromhex("fffe7b7d"), "malformed"),
    "B02": (V03 + b" " * (MAX_BYTES - len(V03)), ("abc", "12345678")),
    "B03": (V03 + b" " * (MAX_BYTES + 1 - len(V03)), "too large"),
    "B07": (V03.decode("ascii").encode("utf-16-le"), "malformed"),
    "B09": (bytes.fromhex("efbbbf") + V03, "malformed"),
}

# The credential file of a run through the template's main block.
ACCESS_KEY = "ecldslzq9ACCESSkey01"
SECRET_KEY = "zq9STOREsecret0123456789abcdef01234567ab"
CREDENTIAL = f'{{"accessKey":"{ACCESS_KEY}","secretKey":"{SECRET_KEY}"}}\n'.encode("ascii")
KEYS = {"the access key": ACCESS_KEY.encode("ascii"), "the secret key": SECRET_KEY.encode("ascii")}
RUNNING = "record_program_start()\necld.result('done')\n"


@pytest.fixture
def reader(monkeypatch):
    """src/store_credential.py, imported anew."""
    monkeypatch.syspath_prepend(str(SRC))
    monkeypatch.delitem(sys.modules, "store_credential", raising=False)
    return importlib.import_module("store_credential")


def _own(reader):
    """The reader's own pair, the one value of both keys. No assertion below
    compares it in place: a failure names the comparison alone."""
    return reader._LITERAL


def _answers(reader, caplog, path):
    """The reader's answer for `path`, the same through a `log` of the
    test's own and through logging.info with one record at INFO, and the one
    line it logged."""
    lines = []
    answer = reader.load(path=str(path), log=lines.append)
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        same = reader.load(path=str(path)) == answer
    assert same and len(lines) == 1
    assert [(record.levelno, record.getMessage()) for record in caplog.records] == [(logging.INFO, lines[0])]
    return answer, lines[0]


def _assert_file(answer, line, path, access_key, secret_key):
    given = answer == (access_key, secret_key, "file")
    assert given, "the answer is the file's two keys"
    assert line == f"store credential: file ({path})"


def _assert_own(reader, answer, line, path, reason):
    given = answer == (_own(reader), _own(reader), "literal")
    assert given, "the answer is the reader's own pair"
    assert line == f"store credential: literal ({path}: {reason})"


# ------------------------------------------------------------------ the reader

def test_the_reader_is_one_text_of_1905_bytes():
    text = READER.read_bytes()
    measured = len(text), hashlib.sha256(text).hexdigest()
    assert measured == (READER_BYTES, READER_SHA256)


def test_the_vectors_are_twenty_six_four_of_them_a_credential():
    assert [vector["id"] for vector in VECTORS] == [f"V{number:02d}" for number in range(1, 27)]
    assert [vector["id"] for vector in VECTORS if "reason" not in vector] == ["V01", "V02", "V03", "V04"]


@pytest.mark.parametrize("vector", VECTORS, ids=[vector["id"] for vector in VECTORS])
def test_a_vector_gives_its_answer_and_one_log_line_with_nothing_of_the_file(reader, caplog, tmp_path, vector):
    given = {name: text.replace(OWN, _own(reader)) for name, text in vector.items()}
    path = tmp_path / "ecld" / "store.json"
    path.parent.mkdir()
    path.write_bytes(given["content"].encode("utf-8"))
    answer, line = _answers(reader, caplog, path)
    if "reason" in given:
        _assert_own(reader, answer, line, path, given["reason"])
    else:
        _assert_file(answer, line, path, given["accessKey"], given["secretKey"])
    # Every run of letters and digits of the file, and both keys answered.
    written = line.replace(str(path), "")
    held = [text in written for text in re.findall(r"[A-Za-z0-9/-]{3,}", given["content"]) + list(answer[:2])]
    assert not any(held), "nothing of the file and neither key is in the line"


@pytest.mark.parametrize("case", sorted(BYTE_FILES))
def test_a_file_of_these_bytes_gives_its_answer(reader, caplog, tmp_path, case):
    data, expected = BYTE_FILES[case]
    path = tmp_path / "store.json"
    path.write_bytes(data)
    answer, line = _answers(reader, caplog, path)
    if isinstance(expected, tuple):
        _assert_file(answer, line, path, *expected)
    else:
        _assert_own(reader, answer, line, path, expected)


def test_b04_a_directory_at_the_path_is_unreadable(reader, caplog, tmp_path):
    path = tmp_path / "store.json"
    path.mkdir()
    _assert_own(reader, *_answers(reader, caplog, path), path, "unreadable")


def test_b05_nothing_at_the_path_is_absent(reader, caplog, tmp_path):
    path = tmp_path / "ecld" / "store.json"
    _assert_own(reader, *_answers(reader, caplog, path), path, "absent")
    path.parent.mkdir()
    _assert_own(reader, *_answers(reader, caplog, path), path, "absent")


def test_b06_a_regular_file_as_the_path_s_parent_is_absent(reader, caplog, tmp_path):
    (tmp_path / "ecld").write_bytes(V03)
    path = tmp_path / "ecld" / "store.json"
    _assert_own(reader, *_answers(reader, caplog, path), path, "absent")


def test_b08_of_eight_mib_one_read_of_4097_bytes_is_made(reader, monkeypatch, tmp_path):
    path = tmp_path / "store.json"
    path.write_bytes(b" " * (8 * 1024 * 1024))
    reads = []

    class Counted:
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *raised):
            self.handle.close()

        def read(self, size=-1):
            data = self.handle.read(size)
            reads.append((size, len(data)))
            return data

    monkeypatch.setattr(reader, "open", lambda name, mode: Counted(builtins.open(name, mode, buffering=0)),
                        raising=False)
    lines = []
    answer = reader.load(path=str(path), log=lines.append)
    assert len(lines) == 1
    _assert_own(reader, answer, lines[0], path, "too large")
    assert reads == [(MAX_BYTES + 1, MAX_BYTES + 1)]


@pytest.mark.parametrize("raised, reason", [
    (FileNotFoundError(2, "no such file"), "absent"), (NotADirectoryError(20, "not a directory"), "absent"),
    (PermissionError(13, "no permission"), "unreadable"), (OSError(5, "an input or output error"), "unreadable"),
    (ValueError("embedded null byte"), "unreadable")], ids=lambda value: type(value).__name__)
@pytest.mark.parametrize("call", ["open", "read", "close"])
def test_an_error_of_the_open_the_read_or_the_close_is_a_reason_and_leaves_the_reader_never(reader, monkeypatch, call,
                                                                                           raised, reason):
    class Failing:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            if call == "close":
                raise raised

        def read(self, size):
            if call == "read":
                raise raised
            return V03

    def opened(path, mode):
        if call == "open":
            raise raised
        return Failing()

    monkeypatch.setattr(reader, "open", opened, raising=False)
    lines = []
    _assert_own(reader, reader.load(log=lines.append), lines[0], CREDENTIAL_PATH, reason)
    assert len(lines) == 1


def test_called_with_no_argument_the_reader_reads_the_baked_path(reader, caplog):
    assert reader.STORE_CREDENTIAL_PATH == CREDENTIAL_PATH
    parameters = inspect.signature(reader.load).parameters
    assert list(parameters) == ["path", "log"]
    assert parameters["path"].default == CREDENTIAL_PATH and parameters["log"].default is logging.info
    if os.path.lexists(CREDENTIAL_PATH):
        pytest.skip(f"{CREDENTIAL_PATH} is there on this host")
    with caplog.at_level(logging.DEBUG):
        answer = reader.load()
    (line,) = [record.getMessage() for record in caplog.records]
    _assert_own(reader, answer, line, CREDENTIAL_PATH, "absent")
    assert line == "store credential: literal (/run/ecld/store.json: absent)"


# ------------------------------------------------------------------ the sources

def _files(root):
    return sorted(path for path in root.rglob("*") if path.is_file() and "__pycache__" not in path.parts)


def test_the_reader_s_own_pair_stands_in_no_other_file_of_the_securelock(reader):
    own = _own(reader).encode("ascii")
    assert [path.relative_to(SECURELOCK).as_posix() for path in _files(SECURELOCK) if own in path.read_bytes()] == [
        "src/store_credential.py"]


def _calls(tree, function):
    return [node for node in ast.walk(tree) if isinstance(node, ast.Call) and ast.unparse(node.func) == function]


def test_the_template_makes_its_one_store_client_of_the_reader_s_answer_and_drops_the_two_names():
    tree = ast.parse(TEMPLATE.read_text(encoding="utf-8"))
    imported = [alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names]
    assert imported.count("store_credential") == 1
    assert "store_credential" not in [node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)]
    (load,), (client,) = _calls(tree, "store_credential.load"), _calls(tree, "SwiftStreamService")
    assert load.args == [] and load.keywords == []
    # The module is named in that call alone.
    assert [node for node in ast.walk(tree) if isinstance(node, ast.Name) and node.id == "store_credential"] == [
        load.func.value]
    main = next(node for node in tree.body if isinstance(node, ast.If)
                and getattr(getattr(node.test, "left", None), "id", "") == "__name__").body
    at = next(index for index, node in enumerate(main) if isinstance(node, ast.Assign) and node.value is load)
    read, construct, drop = main[at:at + 3]
    assert ast.unparse(read) == "access_key, secret_key, _ = store_credential.load()"
    assert construct.value is client
    assert ast.unparse(construct) == (
        f"swiftStreamClient = SwiftStreamService('{STORE_ENDPOINT}', access_key, secret_key)")
    assert ast.unparse(drop) == "access_key = secret_key = None"
    # The two keys are named in those three statements alone.
    named = [node for node in ast.walk(tree) if isinstance(node, ast.Name) and node.id in ("access_key", "secret_key")]
    assert len(named) == 6
    assert all(any(node is inner for statement in (read, construct, drop) for inner in ast.walk(statement))
               for node in named)


def test_no_other_module_of_the_securelock_imports_the_reader_or_names_its_path():
    for path in sorted(SRC.glob("*.py")):
        if path == READER:
            continue
        text = path.read_text(encoding="utf-8")
        assert "store_credential" not in text and "/run/ecld" not in text, path.name


# ------------------------------------------------------------------ a start of the securelock

def _credential_lines(messages):
    return [message for message in messages if message.startswith("store credential:")]


def _assert_client(run, access_key, secret_key, line):
    """The one store client of a run: made once, with the store's endpoint
    and the two keys, after the reader's one line."""
    (made,) = run.clients
    given = (made.args, made.kwargs) == ((STORE_ENDPOINT, access_key, secret_key), {})
    assert given, "the client is made of the endpoint and the two keys"
    assert _credential_lines(run.messages) == _credential_lines(made.messages) == [line]


def _assert_none_written(run, keys):
    """No key of `keys` ({name: bytes}) in what the run wrote to stdout,
    stderr and the logging module, in the environment or in an object of the
    bucket."""
    text = run.text.encode("utf-8", "surrogatepass")
    environment = "\n".join(f"{name}={value}" for name, value in os.environ.items()).encode("utf-8", "surrogatepass")
    assert [name for name, key in keys.items() if key in text or key in environment
            or any(key in data for data in run.store._store.values())] == []


# The payload's result is the texts of its globals.
GLOBALS = "ecld.result(repr(sorted(item for item in globals().items() if isinstance(item[1], str))))\n"


def test_a_start_with_a_credential_file_makes_the_client_of_its_keys_and_holds_them_nowhere_else(monkeypatch, capsys,
                                                                                                tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "record_program_start()\n" + GLOBALS, "the input", self_signing=True,
                   credential=CREDENTIAL, seek=lambda namespace: places_of(namespace, KEYS))
    assert run.code == "0"
    _assert_client(run, ACCESS_KEY, SECRET_KEY, "store credential: file (/run/ecld/store.json)")
    _assert_none_written(run, KEYS)
    assert run.sought == [("program", [])], "no place of the securelock's modules holds a key"
    context = json.loads(run.result)["data"]
    assert "the input" in context and ACCESS_KEY not in context and SECRET_KEY not in context
    assert b"accessKey" not in run.text.encode() and "secretKey" not in run.text


def test_a_start_with_no_credential_file_makes_the_client_of_the_reader_s_own_pair_and_logs_the_reason(
        monkeypatch, capsys, tmp_path, reader):
    own = {"the pair": _own(reader).encode("ascii")}
    run = run_main(monkeypatch, capsys, tmp_path, RUNNING, "", self_signing=True,
                   seek=lambda namespace: places_of(namespace, own))
    assert run.code == "0"
    _assert_client(run, _own(reader), _own(reader), "store credential: literal (/run/ecld/store.json: absent)")
    _assert_none_written(run, own)
    assert run.sought == [("program", ["store_credential['_LITERAL']: the pair"])]


def test_a_credential_file_of_another_form_is_logged_by_its_reason_and_nothing_of_it_is_taken(monkeypatch, capsys,
                                                                                             tmp_path, reader):
    named = CREDENTIAL.replace(b'"}', b'","bucket":"other-v3"}')
    run = run_main(monkeypatch, capsys, tmp_path, RUNNING, "", self_signing=True, credential=named)
    assert run.code == "0"
    _assert_client(run, _own(reader), _own(reader), "store credential: literal (/run/ecld/store.json: malformed)")
    _assert_none_written(run, dict(KEYS, bucket=b"other-v3", pair=_own(reader).encode("ascii")))


@pytest.mark.parametrize("credential, line", [(CREDENTIAL, "store credential: file (/run/ecld/store.json)"),
                                              (None, "store credential: literal (/run/ecld/store.json: absent)")],
                         ids=["a file", "no file"])
def test_a_session_s_start_and_a_start_that_holds_the_form_log_the_same_one_line(monkeypatch, capsys, tmp_path,
                                                                                credential, line):
    session = {"order_id": ORDER_ID, "close_after_seconds": 0, "max_messages": 8}
    runs = [run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "", credential=credential),
            run_main(monkeypatch, capsys, tmp_path, "ecld.on_input = lambda data: data\n", "", self_signing=True,
                     session=session, credential=credential)]
    for run in runs:
        assert run.code == "0" and _credential_lines(run.messages) == [line] and len(run.clients) == 1
        _assert_none_written(run, KEYS)


def test_the_harvest_s_start_prints_its_certificate_before_the_reader_s_line(monkeypatch, tmp_path, caplog):
    run = env_run_main(monkeypatch, tmp_path, caplog, store_with())
    lines = _credential_lines(run.messages)
    assert run.code == 0 and lines == ["store credential: literal (/run/ecld/store.json: absent)"]
    certificate = next(index for index, message in enumerate(run.messages) if message.startswith("PUBLIC_CERT: "))
    assert certificate < run.messages.index(lines[0]) < run.messages.index(
        "No .env in SwiftStream; public key emitted, exiting (cert-harvest mode)")


# ------------------------------------------------------------------ over the securelock's own store service

def _error(code, message):
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>{code}</Code><Message>{message}</Message>'
            f"<Resource>/</Resource><RequestId>17A9F3C2</RequestId><HostId>e3b0c442</HostId></Error>").encode("ascii")


# How a MinIO answers an access key it does not hold, and a call a user's
# policy does not admit.
REFUSALS = {
    "InvalidAccessKeyId": _error("InvalidAccessKeyId", "The Access Key Id you provided does not exist in our records."),
    "AccessDenied": _error("AccessDenied", "Access Denied."),
}


class _Refusing(http.server.BaseHTTPRequestHandler):
    """A store that answers every request with the server's `refusal`; the
    server keeps each request's method, path and Authorization header."""

    def _refuse(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.requests.append((self.command, self.path, self.headers.get("Authorization", "")))
        self.send_response(403)
        self.send_header("Content-Type", "application/xml")
        self.send_header("Content-Length", str(len(self.server.refusal)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(self.server.refusal)

    do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = _refuse

    def log_message(self, format, *args):
        pass


class _Closing(socketserver.BaseRequestHandler):
    """A store that ends every connection without an answer; the server
    counts them in `requests`."""

    def handle(self):
        self.server.requests.append(None)


@contextmanager
def _serving(server_class, handler, refusal=None):
    """A server of `handler` on the loopback interface while the block
    runs."""
    server = server_class(("127.0.0.1", 0), handler)
    server.requests, server.refusal = [], refusal
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def _service(server, access_key, secret_key):
    """The securelock's own store service for the two keys, at the address
    of `server`."""
    host, port = server.server_address
    return store_service(f"{host}:{port}", access_key, secret_key)


# The reads of the bucket's .env a run below makes before the test ends it.
READS = 4


def _over(server):
    """run_main's `client`: the securelock's own service at `server`, whose
    read after the READS-th ends the run."""
    def client(store, endpoint, access_key, secret_key):
        service = _service(server, access_key, secret_key)
        read, made = service.get_file_content_bytes, []

        def get_file_content_bytes(bucket, name):
            made.append(name)
            if len(made) > READS:
                raise SystemExit("ended by the test")
            return read(bucket, name)
        service.get_file_content_bytes = get_file_content_bytes
        return service
    return client


@pytest.mark.parametrize("code", sorted(REFUSALS))
def test_a_store_that_refuses_the_file_s_keys_is_asked_again_under_them_and_under_no_other(monkeypatch, capsys,
                                                                                           tmp_path, reader, code):
    with _serving(http.server.ThreadingHTTPServer, _Refusing, REFUSALS[code]) as server:
        run = run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "", credential=CREDENTIAL,
                       client=_over(server))
    assert run.exit_code == "ended by the test"
    _assert_client(run, ACCESS_KEY, SECRET_KEY, "store credential: file (/run/ecld/store.json)")
    _assert_none_written(run, KEYS)
    assert [message for message in run.messages if message.startswith("the read of the bucket .env")] == [
        f"the read of the bucket .env not answered (attempt {attempt}): NoAnswer" for attempt in range(1, READS + 1)]
    assert len(server.requests) >= READS and run.store.puts == []
    own = _own(reader)
    for method, path, authorization in server.requests:
        assert f"Credential={ACCESS_KEY}/" in authorization, (method, path)
        other = own in authorization or SECRET_KEY in authorization
        assert not other, (method, path)


def test_a_store_that_does_not_answer_is_logged_by_the_error_s_class_with_neither_key(monkeypatch, capsys, tmp_path):
    with _serving(socketserver.ThreadingTCPServer, _Closing) as server:
        run = run_main(monkeypatch, capsys, tmp_path, "ecld.result('done')", "", credential=CREDENTIAL,
                       client=_over(server))
    assert run.exit_code == "ended by the test" and len(server.requests) >= READS
    _assert_client(run, ACCESS_KEY, SECRET_KEY, "store credential: file (/run/ecld/store.json)")
    _assert_none_written(run, KEYS)
    logged = [message for message in run.messages if message.startswith("the read of the bucket .env")]
    assert len(logged) == READS
    assert all(re.fullmatch(r"the read of the bucket \.env not answered \(attempt [1-4]\): \w+", line) for line in logged)


@pytest.mark.parametrize("code", sorted(REFUSALS))
def test_a_refused_put_and_a_refused_beat_are_logged_with_neither_key(monkeypatch, caplog, code):
    monkeypatch.syspath_prepend(str(SRC))
    for name in ("answered", "securelock_probe"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    answered, securelock_probe = importlib.import_module("answered"), importlib.import_module("securelock_probe")
    with _serving(http.server.ThreadingHTTPServer, _Refusing, REFUSALS[code]) as server, \
            caplog.at_level(logging.DEBUG):
        service = _service(server, ACCESS_KEY, SECRET_KEY)
        with pytest.raises(answered.Unanswered):
            answered.until_answered(lambda: answered.taken(service, BUCKET, "securelock.ready", b"x" * 64), "the put",
                                    attempts=2, pause=0)
        app = SimpleNamespace(etny_bucket=BUCKET, swift_stream_service=service)
        assert securelock_probe.SecurelockProbe(app, CHALLENGE, ORDER_ID).beat() == 1
    assert [line for line in caplog.messages if line.startswith("the put")] == [
        "the put not answered (attempt 1): NoAnswer", "the put not answered (attempt 2): NoAnswer"]
    (beat,) = [line for line in caplog.messages if line.startswith("heartbeat 1 not written: ")]
    assert f"code: {code}" in beat
    text = "\n".join(caplog.messages)
    assert ACCESS_KEY not in text and SECRET_KEY not in text
