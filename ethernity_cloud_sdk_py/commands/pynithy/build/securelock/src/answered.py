"""The securelock's calls of the store and of the chain, made again until
they answer (pox-smart-contract-litvm spec handover.json securelock: every
read and every put of its own, the CAS check's and the key set's among them,
is made again until answered; a presence check or a read the store does not
answer is no absence).

until_answered makes one call again every INTERVAL_SECONDS while it raises;
its first return is the answer. Each attempt ends on its own: the chain's
provider (chain_rpc) ends a request CHAIN_CALL_SECONDS after it was made,
the store's client (swift_stream_service) one in which STORE_IDLE_SECONDS
pass without a byte, and neither makes a request again below this module.

The answers of the store, of SwiftStreamService's calls: of a read its
bytes, whole or in the pieces of its answer, or the S3 error code
NoSuchKey, the one answer that is an absence;
of a presence check that the object is there, or NoSuchKey; of a put that
the store took the bytes; of a bucket's creation that the bucket was made
or was there. Every other outcome, another S3 error code or an exception of
the client, is no answer (NoAnswer)."""

import io
import logging
import socket
import time

from log_text import error_class

# The seconds from an attempt not answered to the next (spec handover.json
# securelock[0]).
INTERVAL_SECONDS = 1
# The S3 error code of an object the store does not hold.
ABSENT = "NoSuchKey"


class NoAnswer(Exception):
    """A store call whose outcome is no answer; the message names the call
    and the object, never a byte of the store's answer."""


class Unanswered(Exception):
    """A call that no attempt of a bounded number answered."""


def until_answered(call, what, attempts=None, pause=INTERVAL_SECONDS):
    """call() made again `pause` seconds after each attempt that raises an
    Exception, until one returns: that return. With `attempts`, raises
    Unanswered(what) once that many attempts raised. Each attempt that
    raises is logged with `what` and the class of its error."""
    attempt = 0
    while True:
        attempt += 1
        try:
            return call()
        except Exception as error:
            logging.warning(f"{what} not answered (attempt {attempt}): {error_class(error)}")
        if attempts is not None and attempt >= attempts:
            raise Unanswered(what)
        time.sleep(pause)


def _absent(answer):
    return getattr(answer, "code", None) == ABSENT


def stored(store, bucket, name):
    """One read of the object `name`: its bytes, None where the store
    answers NoSuchKey; raises NoAnswer for any other outcome."""
    status, answer = store.get_file_content_bytes(bucket, name)
    if status is True:
        return answer
    if status is False and _absent(answer):
        return None
    raise NoAnswer(f"the read of {name}")


def streamed(store, bucket, name, take):
    """One read of the object `name` whose bytes are handed to take(stated,
    pieces) as the store's answer comes (SwiftStreamService.read_object):
    what take answers, None where the store answers NoSuchKey; raises
    NoAnswer for any other outcome of the store. An error the answer's read
    raises leaves as it is: no answer."""
    status, answer = store.read_object(bucket, name, take)
    if status is True:
        return answer
    if status is False and _absent(answer):
        return None
    raise NoAnswer(f"the read of {name}")


def present(store, bucket, name):
    """One presence check of the object `name`: True where the store holds
    it, False where it answers NoSuchKey; raises NoAnswer for any other
    outcome."""
    status, answer = store.is_object_in_bucket(bucket, name)
    if status is True:
        return True
    if status is False and _absent(answer):
        return False
    raise NoAnswer(f"the presence check of {name}")


def bucket_made(store, bucket):
    """One creation of `bucket`, answered where the store made it or holds
    it; raises NoAnswer where it answers an S3 error."""
    status, answer = store.create_bucket(bucket)
    if status is not True and isinstance(answer, Exception):
        raise NoAnswer(f"the creation of the bucket {bucket}")


def taken(store, bucket, name, data):
    """One put of `data` (bytes) as the object `name` of `bucket`, the
    bucket made first (bucket_made); raises NoAnswer where the store does
    not take it."""
    bucket_made(store, bucket)
    status, _ = store.put_file_content(bucket, name, "", io.BytesIO(data))
    if status is not True:
        raise NoAnswer(f"the put of {name}")


# The codes of a socket.gaierror that are the resolver's answer that it
# knows no address of the host: EAI_NONAME, and EAI_NODATA where the
# platform defines it.
NO_ADDRESS_CODES = frozenset(code for code in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", None))
                             if code is not None)


def unresolved_host(error):
    """Whether `error`, or an error it holds (its cause, its context, the
    reason of urllib3's MaxRetryError and the errors among its arguments),
    is the resolver's answer that it knows no address of the host: a
    socket.gaierror of a code of NO_ADDRESS_CODES. Every other failure of
    the resolver is no answer."""
    pending, seen = [error], set()
    while pending:
        error = pending.pop()
        if not isinstance(error, BaseException) or id(error) in seen:
            continue
        if isinstance(error, socket.gaierror) and error.errno in NO_ADDRESS_CODES:
            return True
        seen.add(id(error))
        pending += [error.__cause__, error.__context__, getattr(error, "reason", None), *error.args]
    return False
