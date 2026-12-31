"""A stand-in of the node's object store on a loopback port: one bucket, its
objects and its open uploads in parts. It answers the requests the
securelock's client makes as a MinIO does (a bucket's location, presence and
creation; an object's get, head and put; an upload's start, parts, end and
abort), every right answer of an object with its ETag, and holds an upload's
end to the ETags of its parts.

`wrong` maps a kind of request (KINDS) to the answers its next requests get in
the place of the right one, in turn:

  Ending(etag)            what a store that is ending answers: 200 over an
                          empty body, no server header, no ETag (or the
                          header `etag`), the request not done;
  Error(status, code, done)  an S3 error of that status and code as XML, the
                          request done before it where `done`;
  Text(status, text)      that text with that status, the request not done;
  Cut(length)             the right answer's headers and the first `length`
                          bytes of its body, then the connection's end.

`requests` keeps the kind and the object's name of each request."""
import hashlib
import http.server
import re
import threading
from contextlib import contextmanager
from typing import NamedTuple, Optional
from urllib.parse import parse_qs, unquote, urlsplit
from xml.etree import ElementTree

KINDS = ("location", "bucket", "creation", "get", "stat", "put", "start", "part", "end", "abort")


class Ending(NamedTuple):
    etag: Optional[str] = None


class Error(NamedTuple):
    status: int
    code: str
    done: bool = False


class Text(NamedTuple):
    status: int
    text: str


class Cut(NamedTuple):
    length: int


def _kind(method, name, query):
    if not name:
        return {"GET": "location", "HEAD": "bucket", "PUT": "creation"}[method]
    if "uploads" in query:
        return "start"
    if "partNumber" in query:
        return "part"
    if "uploadId" in query:
        return {"POST": "end", "DELETE": "abort"}[method]
    return {"GET": "get", "HEAD": "stat", "PUT": "put"}[method]


def _etag(data):
    return hashlib.md5(data).hexdigest()


def _xml(text):
    return f'<?xml version="1.0" encoding="UTF-8"?>\n{text}'.encode("ascii")


def _error(status, code):
    return status, {"Content-Type": "application/xml"}, _xml(
        f"<Error><Code>{code}</Code><Message>the store's message</Message><Resource>/</Resource>"
        f"<RequestId>17A9F3C2</RequestId><HostId>e3b0c442</HostId></Error>")


class _Requests(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        parts = urlsplit(self.path)
        bucket, _, name = unquote(parts.path).lstrip("/").partition("/")
        query = {key: values[0] for key, values in parse_qs(parts.query, keep_blank_values=True).items()}
        kind = _kind(self.command, name, query)
        store = self.server
        with store.lock:
            store.requests.append((kind, name))
            scripted = store.wrong.get(kind)
            wrong = scripted.pop(0) if scripted else None
            if isinstance(wrong, Ending):
                headers = {"x-amz-request-id": "17A9F3C2", "Vary": "Origin"}
                return self._write(200, dict(headers, **({} if wrong.etag is None else {"ETag": wrong.etag})), b"")
            if isinstance(wrong, Text):
                return self._write(wrong.status, {"Content-Type": "text/plain; charset=utf-8"}, wrong.text.encode())
            if isinstance(wrong, Error) and not wrong.done:
                return self._write(*_error(wrong.status, wrong.code))
            right = store.right(kind, bucket, name, query, body)
            if isinstance(wrong, Error):
                return self._write(*_error(wrong.status, wrong.code))
            status, headers, answer = right
            self._write(status, dict(headers, Server="MinIO"), answer, wrong.length if wrong else None)

    do_GET = do_HEAD = do_PUT = do_POST = do_DELETE = _answer

    def _write(self, status, headers, body, length=None):
        """The status line and the headers with the body's length, then the
        body, or its first `length` bytes, and the connection's end. A head's
        answer has no body, and states a length where its headers do."""
        self.send_response_only(status)
        for name, value in dict(headers, Connection="close").items():
            self.send_header(name, value)
        if self.command != "HEAD":
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body[:length])
        self.close_connection = True

    def log_message(self, format, *args):
        pass


class StoreServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, bucket, objects=None, standing=True):
        super().__init__(("127.0.0.1", 0), _Requests)
        self.lock = threading.Lock()
        self.bucket = bucket
        self.standing = standing
        self.objects = dict(objects or {})
        self.uploads = {}
        self.wrong = {}
        self.requests = []

    @property
    def endpoint(self):
        host, port = self.server_address
        return f"{host}:{port}"

    def right(self, kind, bucket, name, query, body):
        """(status, headers, body) of the right answer of a request, which
        is done."""
        if kind == "creation" and bucket == self.bucket:
            self.standing = True
            return 200, {}, b""
        if not self.standing or bucket != self.bucket:
            return _error(404, "NoSuchBucket")
        return getattr(self, f"_{kind}")(name, query, body)

    def _location(self, name, query, body):
        return 200, {"Content-Type": "application/xml"}, _xml(
            '<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></LocationConstraint>')

    def _bucket(self, name, query, body):
        return 200, {}, b""

    def _get(self, name, query, body):
        if name not in self.objects:
            return _error(404, "NoSuchKey")
        return 200, {"ETag": f'"{_etag(self.objects[name])}"'}, self.objects[name]

    def _stat(self, name, query, body):
        status, headers, data = self._get(name, query, body)
        return status, headers if status != 200 else dict(headers, **{"Content-Length": str(len(data))}), b""

    def _put(self, name, query, body):
        self.objects[name] = body
        return 200, {"ETag": f'"{_etag(body)}"'}, b""

    def _start(self, name, query, body):
        upload = f"upload-{len(self.requests)}"
        self.uploads[upload] = {}
        return 200, {"Content-Type": "application/xml"}, _xml(
            f"<InitiateMultipartUploadResult><Bucket>{self.bucket}</Bucket><Key>{name}</Key>"
            f"<UploadId>{upload}</UploadId></InitiateMultipartUploadResult>")

    def _part(self, name, query, body):
        if query["uploadId"] not in self.uploads:
            return _error(404, "NoSuchUpload")
        self.uploads[query["uploadId"]][int(query["partNumber"])] = body
        return 200, {"ETag": f'"{_etag(body)}"'}, b""

    def _end(self, name, query, body):
        if query["uploadId"] not in self.uploads:
            return _error(404, "NoSuchUpload")
        held = self.uploads[query["uploadId"]]
        listed = [(int(part.find("PartNumber").text), part.find("ETag").text.strip('"'))
                  for part in ElementTree.fromstring(re.sub(rb' xmlns="[^"]*"', b"", body)).findall("Part")]
        if listed != sorted((number, _etag(data)) for number, data in held.items()):
            return _error(400, "InvalidPart")
        self.objects[name] = b"".join(data for _, data in sorted(held.items()))
        del self.uploads[query["uploadId"]]
        etag = f'"{_etag(self.objects[name])}-{len(listed)}"'
        return 200, {"Content-Type": "application/xml", "ETag": etag}, _xml(
            f"<CompleteMultipartUploadResult><Bucket>{self.bucket}</Bucket><Key>{name}</Key>"
            f"<ETag>{etag}</ETag></CompleteMultipartUploadResult>")

    def _abort(self, name, query, body):
        if self.uploads.pop(query["uploadId"], None) is None:
            return _error(404, "NoSuchUpload")
        return 204, {}, b""


@contextmanager
def serving(bucket, objects=None, standing=True):
    """A StoreServer while the block runs."""
    server = StoreServer(bucket, objects, standing)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
