"""One HTTP/1.1 exchange of the securelock with a host outside it: the
chain's RPC (chain_rpc) and a member's REST port (the CAS check's challenge).

The request goes out on a connection of its own (Connection: close) and its
answer is taken whole within `deadline_seconds`, counted from the call: a
timer shuts the connection down once the deadline passes, whatever the host
sends. The status line and the headers are read by http.client's parser,
the body up to `max_body_bytes` where one is given. The outcome is an
answer, (status, body) at any status, whose meaning is the caller's, or a
CallError: OutOfForm for bytes that are no HTTP/1.1 answer or a body above
max_body_bytes; NoAnswer for no connection, a host name that is not
resolved, a connection that ended before the answer was whole, and the
deadline. A CallError's message names the exchange and the class of the
failure, never a byte the host sent. An https URL is dialled with certifi's
roots, a file of site-packages: the enclave's root holds no certificate store
of OpenSSL's own, and its OpenSSL configuration is an empty file
(fixed-start/securelock.h)."""

import http.client
import socket
import ssl
import threading
import urllib.parse

import certifi


def tls_context():
    """The context an https URL is dialled with: certifi's roots alone, the
    host's name and certificate checked."""
    return ssl.create_default_context(cafile=certifi.where())


class CallError(Exception):
    """An exchange that gave no answer."""

    def __init__(self, what, detail):
        super().__init__(f"{what}: {detail}")
        self.detail = detail


class OutOfForm(CallError):
    """Bytes that are no HTTP/1.1 answer, or a body above its bound."""


class NoAnswer(CallError):
    """No answer whole within the deadline."""


def exchange(url, method, headers, body, deadline_seconds, max_body_bytes=None, what=None):
    """(status, body bytes) of the answer to one request of `method` to
    `url` with `headers` and `body` (bytes), taken whole within
    `deadline_seconds`; raises OutOfForm or NoAnswer."""
    what = what or url
    try:
        target = urllib.parse.urlsplit(url)
        port = target.port
    except ValueError:
        raise NoAnswer(what, "not a URL") from None
    if target.scheme not in ("http", "https") or not target.hostname:
        raise NoAnswer(what, "not an http or https URL")
    payload = b"" if body is None else bytes(body)
    path = (target.path or "/") + (f"?{target.query}" if target.query else "")
    if target.scheme == "https":
        connection = http.client.HTTPSConnection(target.hostname, port or 443, timeout=deadline_seconds,
                                                 context=tls_context())
    else:
        connection = http.client.HTTPConnection(target.hostname, port or 80, timeout=deadline_seconds)
    passed = threading.Event()
    # The connection's socket, held apart from the connection: http.client
    # drops its own reference once it has read the head of an answer that
    # closes the connection, and the body is read from the same socket.
    held = []

    def cut():
        passed.set()
        for sock in held or [connection.sock]:
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    timer = threading.Timer(deadline_seconds, cut)
    timer.daemon = True
    timer.start()
    try:
        connection.connect()
        held.append(connection.sock)
        if passed.is_set():
            cut()
        connection.request(method, path, body=payload,
                           headers={**headers, "Connection": "close", "Content-Length": str(len(payload))})
        response = connection.getresponse()
        data = response.read() if max_body_bytes is None else response.read(max_body_bytes + 1)
        if max_body_bytes is not None and len(data) > max_body_bytes:
            raise OutOfForm(what, f"a body above {max_body_bytes} bytes")
        if passed.is_set():
            raise NoAnswer(what, "no whole answer within the deadline")
        return response.status, data
    except CallError:
        raise
    except Exception as error:
        if passed.is_set() or isinstance(error, TimeoutError):
            raise NoAnswer(what, "no whole answer within the deadline") from None
        if isinstance(error, http.client.HTTPException) and not isinstance(
                error, (http.client.RemoteDisconnected, http.client.IncompleteRead)):
            raise OutOfForm(what, error.__class__.__name__) from None
        raise NoAnswer(what, error.__class__.__name__) from None
    finally:
        timer.cancel()
        connection.close()
