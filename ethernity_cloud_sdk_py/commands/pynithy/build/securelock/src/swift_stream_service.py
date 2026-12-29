import urllib3
from minio import Minio
from minio.error import S3Error

# One request to the store ends once this long passed without a byte of it,
# connecting or reading.
STORE_IDLE_SECONDS = 30
# The most bytes of a read of the store's answer.
PIECE_BYTES = 1024 * 1024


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
        try:
            if not self.client.bucket_exists(bucket_name):
                self.client.make_bucket(bucket_name)
            else:
                return False, f"Bucket, {bucket_name} already exists!"
        except S3Error as err:
            return False, err

        return True, f"Bucket, {bucket_name} successfully created!"

    def get_file_content_bytes(self, bucket_name: str, file_name: str) -> (bool, bytes):
        """(True, the object's bytes, joined once the store's answer ended),
        or (False, the S3 error)."""
        return self.read_object(bucket_name, file_name, lambda stated, pieces: b"".join(pieces))

    def read_object(self, bucket_name: str, object_name: str, take):
        """take(stated, pieces) over the store's one answer of the object:
        `stated` the length its headers state (None where they state none
        in decimal digits), `pieces` its bytes in reads of at most
        PIECE_BYTES; (True, what take answers), or (False, the S3 error)."""
        response = None
        try:
            response = self.client.get_object(bucket_name, object_name)
            length = response.headers.get("Content-Length")
            stated = int(length) if length is not None and length.isascii() and length.isdigit() else None
            return True, take(stated, response.stream(amt=PIECE_BYTES))
        except S3Error as err:
            return False, err
        finally:
            if response is not None:
                response.close()
                response.release_conn()

    def put_file_content(self, bucket_name: str, object_name: str, object_path: str,
                         object_data: object) -> (bool, str):
        """Puts the bytes of `object_data` (an io.BytesIO) as the object;
        `object_path` is not read. (True, a message), or (False, the S3
        error)."""
        try:
            self.client.put_object(bucket_name,
                                   object_name,
                                   object_data,
                                   len(object_data.getbuffer()))
        except S3Error as err:
            return False, err

        return True, f"{object_name} is successfully uploaded to bucket {bucket_name}."

    def is_object_in_bucket(self, bucket_name: str, object_name: str) -> (bool, str):
        found = False
        try:
            result = self.client.stat_object(bucket_name, object_name)
            if result:
                found = True
        except S3Error as err:
            return False, err

        if found:
            return found, f"{object_name} exists inside {bucket_name}."
        else:
            return found, f"{object_name} doesn't exists inside {bucket_name}."
