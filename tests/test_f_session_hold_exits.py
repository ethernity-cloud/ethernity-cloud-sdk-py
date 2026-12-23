"""The step hold on the session's exits (PHASE-D-PLAN.md A25, F.2): the
boot commits held by the payload's initial run are staged as a plain
task's esr.commit.<key16>.<relayNonce>.json, with the ledger rewritten,
when the session ends with a result before any output (a payload that
could not set up), the hold closed; discard_step_commits restores
_task_ledger with the other memos, so ledger_snapshot reports no state of
a discarded commit."""
import json

from tests.f_session_support import CALLER, FakeApp, content, names, session_env

BOOT = 'from ecld_state import StateRegistry\nStateRegistry().commit("boot", lambda s: {"booted": True})\n'


def _staged_boot_commit(env):
    files = names(env.swift, "esr.commit.")
    assert len(files) == 1 and files[0].endswith(".0.json") and names(env.swift, "session.commit.") == []
    record = json.loads(content(env.swift, files[0]))
    assert record["callerUsed"] == CALLER
    assert json.loads(content(env.swift, "esr.authorizations.json")) == [record]
    assert env.ecld_state.ledger_attestation()["commits"] == [record]
    assert env.ecld_state._held is None and env.reg.commit_seq() == 1


def test_a_payload_that_cannot_set_up_leaves_its_boot_commits_staged(monkeypatch):
    env = session_env(monkeypatch)
    app = FakeApp(env.swift, caller=CALLER, payload=BOOT + 'raise RuntimeError("no handler today")\n')
    session = env.exec_mod.SecureLockSession(app, env.config())
    code, result = session.run()
    assert int(code) == int(env.exec_mod.TaskStatus.BASE_EXCEPTION) and "no handler today" in result
    assert session.reason == "PAYLOAD_SETUP_FAILED"
    _staged_boot_commit(env)


def test_discard_step_commits_restores_the_task_ledger(monkeypatch):
    env = session_env(monkeypatch)
    ecld_state = env.ecld_state
    registry = ecld_state.StateRegistry()
    registry.commit("kept", lambda s: {"v": 1})
    kept = dict(ecld_state._task_ledger)
    ecld_state.begin_step()
    registry.commit("dropped", lambda s: {"v": 2})
    assert set(ecld_state._task_ledger) == {"kept", "dropped"}
    ecld_state.discard_step_commits()
    assert ecld_state._task_ledger == kept
    assert [e["key"] for e in ecld_state.ledger_snapshot()["entries"]] == ["kept"]
    assert ecld_state._held == [] and "dropped" not in ecld_state._task_writes
