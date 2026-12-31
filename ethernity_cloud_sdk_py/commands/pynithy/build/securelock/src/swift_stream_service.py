"""The securelock's one client of the node's object store.

Each call of SwiftStreamService ends in one of three ways: the store's
answer; the S3 error of its refusal (403), of an absence (404) or of another
status below 499; or an exception, the store not having answered. That last
is the client's own exception where the connection failed, where the bytes of
an object ended before the length its answer names, or where the answer is of
no form the client reads. It is answered.NoAnswer where the answer's status is
499, or 500 or above, whatever its body says, and where the answer of a put,
of a read or of a presence check of an object carries no ETag: a store that is
ending answers 200 so, without having taken the put or looked for the object.
A bucket's answers carry no ETag."""

import urllib3
from minio import Minio
from minio.error import S3Error

from answered import NoAnswer

# One request to the store ends once this long passed without a byte of it,
# connecting or reading.
STORE_IDLE_SECONDS = 30
# The most bytes of a read of the store's answer.
PIECE_BYTES = 1024 * 1024
# The S3 error codes a put in parts ends in after a request of its upload that
# was no answer: an end the store took and answered 499 leaves the client's
# abort no upload, and a part answered without an ETag is one the end names by
# none.
AFTER_NO_ANSWER = ("NoSuchUpload", "InvalidPart")


def _refusal(error, call):
    """The S3 error `error` the store answered the call named `call` with;
    raises NoAnswer(call) where the answer's status is 499, or 500 or
    above."""
    status = error.response.status
    if status == 499 or status >= 500:
        raise NoAnswer(call) from None
    return error


class OneConnectionPerRequest(urllib3.PoolManager):
    """The client's pool, every request of it on a connection of its own
    (Connection: close, a header minio does not sign)."""

    def urlopen(self, method, url, redirect=True, **kw):
        kw["headers"] = {**(kw.get("headers") or {}), "Connection": "close"}
        return super().urlopen(method, url, redirect=redirect, **kw)


class SwiftStreamService:

    def __init__(self, endpoint: str, access_key: str, secret_key: str):
        """The MinIO client at `endpoint`: one attempt a request, on a
        connection of its own, ended once STORE_IDLE_SECONDS pass without a
        byte. The securelock makes a call again (answered.until_answered);
        the client repeats none."""
        idle = urllib3.Timeout(connect=STORE_IDLE_SECONDS, read=STORE_IDLE_SECONDS)
        self.client = Minio(endpoint=endpoint,
                            access_key=access_key,
                            secret_key=secret_key,
                            secure=False,
                            http_client=OneConnectionPerRequest(timeout=idle, retries=False))

    def create_bucket(self, bucket_name: str) -> (bool, str):
        """(True, a message) once the store made the bucket, (False, a
        message) where it holds it, or (False, the S3 error)."""
        try:
            if not self.client.bucket_exists(bucket_name):
                self.client.make_bucket(bucket_name)
            else:
                return False, f"Bucket, {bucket_name} already exists!"
        except S3Error as err:
            return False, _refusal(err, f"the creation of the bucket {bucket_name}")

        return True, f"Bucket, {bucket_name} successfully created!"

    def get_file_content_bytes(self, bucket_name: str, file_name: str) -> (bool, bytes):
        """(True, the object's bytes, joined once the store's answer ended),
        or (False, the S3 error)."""
        return self.read_object(bucket_name, file_name, lambda stated, pieces: b"".join(pieces))

    def read_object(self, bucket_name: str, object_name: str, take):
        """take(stated, pieces) over the store's one answer of the object:
        `stated` the length its headers state (None where they state none
        in decimal digits), `pieces` its bytes in reads of at most
        PIECE_BYTES, whose reading raises where they end before that
        length; (True, what take answers), or (False, the S3 error). Over
        an answer without an ETag take is not called."""
        call = f"the read of {object_name}"
        response = None
        try:
            response = self.client.get_object(bucket_name, object_name)
            if not response.headers.get("ETag", "").strip('"'):
                raise NoAnswer(call)
            length = response.headers.get("Content-Length")
            stated = int(length) if length is not None and length.isascii() and length.isdigit() else None
            return True, take(stated, response.stream(amt=PIECE_BYTES))
        except S3Error as err:
            return False, _refusal(err, call)
        finally:
            if response is not None:
                response.close()
                response.release_conn()

    def put_file_content(self, bucket_name: str, object_name: str, object_path: str,
                         object_data: object) -> (bool, str):
        """Puts the bytes of `object_data` (an io.BytesIO) as the object, in
        one request or, above the client's part size, in parts;
        `object_path` is not read. (True, a message) where the answer of the
        request, or of the upload's end, carries the object's ETag, or
        (False, the S3 error)."""
        call = f"the put of {object_name}"
        try:
            written = self.client.put_object(bucket_name,
                                             object_name,
                                             object_data,
                                             len(object_data.getbuffer()))
        except S3Error as err:
            if err.code in AFTER_NO_ANSWER:
                raise NoAnswer(call) from None
            return False, _refusal(err, call)
        if not written.etag:
            raise NoAnswer(call)

        return True, f"{object_name} is successfully uploaded to bucket {bucket_name}."

    def is_object_in_bucket(self, bucket_name: str, object_name: str) -> (bool, str):
        """(True, a message) where the store holds the object, or (False, the
        S3 error)."""
        call = f"the presence check of {object_name}"
        try:
            held = self.client.stat_object(bucket_name, object_name)
        except S3Error as err:
            return False, _refusal(err, call)
        if not held.etag:
            raise NoAnswer(call)

        return True, f"{object_name} exists inside {bucket_name}."
