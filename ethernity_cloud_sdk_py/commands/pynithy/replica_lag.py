"""A read or a simulation ecld-publish makes directly after a mined send:
the RPC balances its requests over replicas that can answer from the state
before the send, so an answer that is one of that state is asked again
every CURRENT_POLL_SECONDS for up to CURRENT_WAIT_SECONDS before it is taken,
as ethernity-cloud-sdk-js registration.js untilCurrent makes it."""

import time

CURRENT_POLL_SECONDS = 15
CURRENT_WAIT_SECONDS = 600


def until_current(call, stale, sleep=time.sleep, now=time.monotonic):
    """call()'s answer. An exception for which stale(exception) is true is an
    answer from the state before a mined send: call() is made again every
    CURRENT_POLL_SECONDS, and once CURRENT_WAIT_SECONDS passed the exception
    is raised; any other exception is raised at once."""
    deadline = now() + CURRENT_WAIT_SECONDS
    while True:
        try:
            return call()
        except Exception as error:
            if not stale(error) or now() >= deadline:
                raise
        sleep(CURRENT_POLL_SECONDS)
