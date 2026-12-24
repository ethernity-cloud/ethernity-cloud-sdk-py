"""A read of a state another run saved (spec agent-objects.json states): the
securelock asks for its object by state.want.<cid>, its body the CID, and
looks for state.<cid>.enc once a second, each look made again until the
store answers; bytes that do not give the CID are not taken and the look
goes on; the read raises at the first look answered absent 120 s or more
after the want was taken. The chain and the store are esr_local's in-memory
stand-ins; the seconds are the test's own clock, which the run's pause and
its calls made again move on (tests/f_session_support.py StateEnv)."""
import base64
import io
import json
import time

import pytest

from tests.f_session_support import BUCKET, StateEnv


class Clock:
    """The test's seconds: `at` runs each scheduled call once its time is
    reached as the clock moves on."""

    def __init__(self):
        self.now = 1000.0
        self.start = self.now
        self.at = {}

    def monotonic(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds
        for when in sorted(t for t in self.at if t <= self.now - self.start):
            self.at.pop(when)()

    def answer(self, call, what):
        """The one function of calls made again, an attempt a second."""
        while True:
            try:
                return call()
            except Exception:
                self.advance(1)


def increment(state):
    return {"n": (state or {}).get("n", 0) + 1}


@pytest.fixture
def started(monkeypatch):
    """A run that saved the counter once, its record landed without its
    object in the store; then a run of its own whose read of the counter the
    test starts with read()."""
    env = StateEnv(monkeypatch)
    env.run(land=False).commit("counter", lambda state: {"n": 1})
    envelope = json.loads(env.unlanded[0])
    cid = envelope["esr"]["commits"][0]["cid"]
    blob = base64.b64decode(envelope["esr"]["objects"][cid])
    env.land(env.unlanded.pop(0), objects=False)
    clock = Clock()
    registry = env.run(land=False, answer=clock.answer, wait=clock.advance)

    def read():
        monkeypatch.setattr(time, "monotonic", clock.monotonic)
        try:
            return registry.get("counter")
        finally:
            monkeypatch.undo()

    def put(data):
        env.swift.put_file_content(BUCKET, f"state.{cid}.enc", "", io.BytesIO(data))
    return env, clock, cid, blob, read, put


def test_the_want_names_the_cid_a_state_object_put_after_it_is_taken_at_the_next_look(started):
    env, clock, cid, blob, read, put = started
    seen = {}

    def at_three():
        seen["want"] = env.swift.get_file_content_bytes(BUCKET, f"state.want.{cid}")[1]
        put(blob)
    clock.at[3] = at_three
    assert read() == {"n": 1}
    assert seen["want"] == cid.encode("ascii")
    assert clock.now - clock.start == 3


def test_a_state_object_that_does_not_come_the_read_raises_at_the_first_look_answered_absent_120_s_after_the_want(
        started):
    env, clock, cid, blob, read, put = started
    with pytest.raises(RuntimeError, match=f"the state object {cid} did not come within 120 s of its want"):
        read()
    assert clock.now - clock.start == 120


def test_bytes_that_do_not_give_the_cid_are_not_taken_and_the_look_goes_on_past_120_s_absent_then_the_read_raises(
        started):
    env, clock, cid, blob, read, put = started
    put(b"not the object")
    clock.at[130] = lambda: env.swift._store.pop(f"{BUCKET}/state.{cid}.enc")
    with pytest.raises(RuntimeError, match="did not come within 120 s"):
        read()
    assert clock.now - clock.start == 130


def test_a_look_the_store_does_not_answer_is_no_absence_made_again_until_it_answers(started):
    env, clock, cid, blob, read, put = started
    stored = env.swift.get_file_content_bytes

    class SlowDown(Exception):
        code = "SlowDown"
    env.swift.get_file_content_bytes = lambda bucket, name: (False, SlowDown(name))

    def at_130():
        env.swift.get_file_content_bytes = stored
        put(blob)
    clock.at[130] = at_130
    assert read() == {"n": 1}
    assert clock.now - clock.start == 130
