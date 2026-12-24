"""The securelock's state registry while the records of a run's saves have
not landed yet: a read in the same run gets the run's own state, a second
save is made on the first (its version and its pointer), a later run reads
the registry's state once they landed and the state they landed before that,
and a state object above one block saves under its UnixFS root and reads
back. The chain and the store are esr_local's in-memory stand-ins; a record
lands only when land_pending() runs, as the trustedzone puts its object and
the PoX sends it (tests/f_session_support.py StateEnv)."""
import base64
import json

import pytest

from tests.f_session_support import StateEnv


@pytest.fixture
def env(monkeypatch):
    return StateEnv(monkeypatch)


def increment(state):
    return {**(state or {}), "n": (state or {}).get("n", 0) + 1}


def test_a_read_after_a_save_in_the_same_run_gets_the_run_s_own_state(env):
    registry = env.run(land=False)
    registry.commit("counter", increment)
    assert len(env.unlanded) == 1
    assert registry.get("counter") == {"n": 1}
    assert registry.get_nonce("counter") == 1


def test_a_second_save_in_the_same_run_is_made_on_the_first_its_version_and_its_pointer(env):
    registry = env.run(land=False)
    registry.commit("counter", increment)
    registry.commit("counter", increment)
    first, second = env.records()
    assert (first["expectedVersion"], first["previous"]) == (0, "")
    assert (second["expectedVersion"], second["previous"]) == (1, first["cid"])
    env.land_pending()
    assert env.run(land=False).get("counter") == {"n": 2}


def test_a_later_run_reads_the_state_that_landed_before_the_run_s_saves_land_the_one_before_them(env):
    env.run(land=False).commit("counter", increment)
    env.land_pending()
    env.run(land=False).commit("counter", increment)
    assert env.run(land=False).get("counter") == {"n": 1}
    env.land_pending()
    assert env.run(land=False).get("counter") == {"n": 2}


def test_a_run_whose_read_saw_its_own_save_landed_keeps_its_own_newest_state(env):
    registry = env.run(land=False)
    registry.commit("counter", increment)
    registry.commit("counter", increment)
    env.land_pending()
    assert registry.get("counter") == {"n": 2}
    registry.commit("counter", increment)
    assert registry.get("counter") == {"n": 3}


def test_a_state_object_above_one_block_saves_under_its_unixfs_root_and_reads_back(env):
    payload = {"payload": "x" * 300000}
    env.run(land=False).commit("big", lambda state: payload)
    envelope = json.loads(env.unlanded[0])
    record = envelope["esr"]["commits"][0]
    blob = base64.b64decode(envelope["esr"]["objects"][record["cid"]])
    assert len(blob) > env.ecld_state.BLOCK_SIZE
    assert record["cid"].startswith("bafybei")
    assert env.ecld_state.unixfs_cid(blob) == record["cid"]
    env.land_pending()
    assert f"state.{record['cid']}.enc" in env.names("state.")
    assert env.run(land=False).get("big") == payload


def test_a_read_neither_reads_nor_writes_state_key_enc_or_state_key_cid(env):
    reads = []
    get = env.swift.get_file_content_bytes
    env.swift.get_file_content_bytes = lambda bucket, name: reads.append(name) or get(bucket, name)
    env.run(land=False).commit("counter", increment)
    env.land_pending()
    env.run(land=False).get("counter")
    assert [n for n in env.names("state.") if n.startswith("state.counter.")] == []
    assert [n for n in reads if n.startswith("state.counter.")] == []
