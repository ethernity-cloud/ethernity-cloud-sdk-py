"""ecld-test serve's local API answers this machine alone, over the served
port: an Origin whose host is localhost, 127.0.0.1 or [::1], at any port,
http or https, passes and is echoed; every other Origin, `null` among them,
is answered 403 before the body is read, and so is a Host that is not
loopback and a request from a peer whose address is not a loopback address
(the server's own stand-in of the peer, _PeerServer), its Host and its
Origin loopback ones; a request without an Origin, a program's, passes from
a loopback peer with a loopback Host. The payload of a refused request
writes nothing. A refused request's
body is sent only once its answer has come (_answered_before_its_body): the
answer comes before the body is read, or not at all. No chain."""
import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest

from tests.f_session_support import load_modules


class _PeerServer(ThreadingHTTPServer):
    """The server, each connection's peer address reported as `peer` (the
    test's stand-in of a request from that address); the connection is the
    loopback one the test makes."""
    peer = None

    def get_request(self):
        connection, address = super().get_request()
        return connection, ((self.peer, *address[1:]) if self.peer is not None else address)


@pytest.fixture
def served(monkeypatch, tmp_path):
    """The local API's Handler on 127.0.0.1 at a port the system gives, its
    executor told that a script runs (load_modules); answers (port, the
    file a payload writes). The fixture's server is `served.server`, whose
    peer the test may set."""
    local_api = load_modules(monkeypatch, scripts=True)["local_api"]
    server = _PeerServer(("127.0.0.1", 0), local_api.Handler)
    monkeypatch.setattr(local_api.Handler, "log_message", lambda self, fmt, *args: None)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield _Served(server.server_address[1], tmp_path / "written.txt", server, local_api)
    server.shutdown()
    server.server_close()


class _Served(tuple):
    """(port, the file a payload writes), with the server and the module."""

    def __new__(cls, port, written, server, module):
        served = super().__new__(cls, (port, written))
        served.server, served.module = server, module
        return served


def _ask(port, method, path, host=None, origin=None, body=None, content_type="application/json"):
    """One request with exactly the Host and the Origin given (none where
    None); answers (status, headers, body)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    if host is not None:
        conn.putheader("Host", host)
    if origin is not None:
        conn.putheader("Origin", origin)
    data = b"" if body is None else body.encode("utf-8")
    if body is not None:
        conn.putheader("Content-Type", content_type)
    conn.putheader("Content-Length", str(len(data)))
    conn.endheaders(data)
    answer = conn.getresponse()
    status, headers, text = answer.status, dict(answer.getheaders()), answer.read()
    conn.close()
    return status, headers, text


def _answered_before_its_body(port, method, path, host=None, origin=None, body="", content_type="application/json"):
    """A request whose headers announce `body` (Content-Length) and which
    sends it only once the answer has come: a server that reads a body
    before it answers waits for it until the client's timeout, and a server
    that answers first closes a connection that holds no unread byte, which
    the client then reads whole on every platform. Answers (status,
    headers)."""
    data = body.encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    if host is not None:
        conn.putheader("Host", host)
    if origin is not None:
        conn.putheader("Origin", origin)
    conn.putheader("Content-Type", content_type)
    conn.putheader("Content-Length", str(len(data)))
    conn.endheaders()
    answer = conn.getresponse()
    status, headers = answer.status, dict(answer.getheaders())
    answer.read()
    try:
        conn.sock.sendall(data)
    except (OSError, AttributeError):
        pass
    conn.close()
    return status, headers


def _writing_payload(path):
    return json.dumps({"payload": f"open({str(path)!r}, 'w').write('x')"})


@pytest.mark.parametrize("origin", ["http://localhost:3000", "https://localhost", "http://127.0.0.1:8080",
                                    "https://127.0.0.1:1", "http://[::1]:5173", "http://LOCALHOST:3000"])
def test_a_loopback_origin_passes_and_is_echoed(served, origin):
    port, written = served
    status, headers, _ = _ask(port, "POST", "/v1/task", f"127.0.0.1:{port}", origin, _writing_payload(written))
    assert status == 200 and written.read_text() == "x"
    assert headers["Access-Control-Allow-Origin"] == origin
    status, headers, _ = _ask(port, "OPTIONS", "/v1/task", f"localhost:{port}", origin)
    assert status == 204 and headers["Access-Control-Allow-Origin"] == origin


@pytest.mark.parametrize("origin", ["https://any-page.example", "null", "http://localhost.evil.example",
                                    "http://127.0.0.1.nip.io", "http://evil.example@127.0.0.1", "ftp://localhost",
                                    "file://", "http://localhost:x", "http://[::2]", ""])
def test_another_origin_is_refused_before_its_body_is_read_and_its_payload_writes_nothing(served, origin):
    port, written = served
    # A form a page posts as text/plain, which a browser sends without a preflight.
    status, headers = _answered_before_its_body(port, "POST", "/v1/task", f"127.0.0.1:{port}", origin,
                                                _writing_payload(written), content_type="text/plain")
    assert status == 403 and not written.exists()
    assert "Access-Control-Allow-Origin" not in headers
    for method in ("GET", "OPTIONS"):
        assert _ask(port, method, "/v1/health", f"127.0.0.1:{port}", origin)[0] == 403


@pytest.mark.parametrize("host", ["any-page.example", "any-page.example:8745", "10.0.0.5:8745", "localhost.example",
                                  "evil.example@127.0.0.1", "127.0.0.1:port", None])
def test_a_host_that_is_not_loopback_is_refused(served, host):
    port, written = served
    status, _ = _answered_before_its_body(port, "POST", "/v1/task", host, None, _writing_payload(written))
    assert status == 403 and not written.exists()
    assert _ask(port, "GET", "/v1/health", host)[0] == 403


@pytest.mark.parametrize("host", ["127.0.0.1:{port}", "localhost:{port}", "[::1]:{port}", "127.0.0.1", "localhost:1"])
def test_a_request_without_an_origin_passes_with_a_loopback_host(served, host):
    port, written = served
    status, headers, text = _ask(port, "GET", "/v1/health", host.format(port=port))
    assert status == 200 and json.loads(text)["status"] == "ok"
    assert "Access-Control-Allow-Origin" not in headers
    status, _, text = _ask(port, "POST", "/v1/task", host.format(port=port), None, _writing_payload(written))
    assert status == 200 and json.loads(text)["task_code"] == 0 and written.read_text() == "x"


@pytest.mark.parametrize("peer", ["10.0.0.5", "192.168.1.7", "fd00::5", "::ffff:10.0.0.5", "0.0.0.0", "not an address"])
@pytest.mark.parametrize("origin", [None, "http://localhost:3000"])
def test_a_request_from_a_peer_that_is_not_loopback_is_refused_with_a_loopback_host_and_origin(served, peer, origin):
    port, written = served
    served.server.peer = peer
    status, headers = _answered_before_its_body(port, "POST", "/v1/task", f"127.0.0.1:{port}", origin,
                                                _writing_payload(written))
    assert status == 403 and not written.exists()
    for method in ("GET", "OPTIONS"):
        status, _, text = _ask(port, method, "/v1/health", f"localhost:{port}", origin)
        assert status == 403 and json.loads(text) == {"error": "this server answers this machine's loopback alone"}


@pytest.mark.parametrize("peer", ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"])
def test_the_same_request_from_a_loopback_peer_passes(served, peer):
    port, written = served
    served.server.peer = peer
    status, _, text = _ask(port, "POST", "/v1/task", f"127.0.0.1:{port}", "http://localhost:3000",
                           _writing_payload(written))
    assert status == 200 and json.loads(text)["task_code"] == 0 and written.read_text() == "x"


def test_loopback_peer_holds_the_loopback_addresses_alone(served):
    loopback_peer = served.module.loopback_peer
    assert [loopback_peer(a) for a in ("127.0.0.1", "127.255.255.254", "::1", "::ffff:127.0.0.1", "::1%lo")] == [True] * 5
    assert [loopback_peer(a) for a in ("10.0.0.5", "::", "0.0.0.0", "fe80::1%eth0", "localhost", "", None)] == \
        [False] * 7
