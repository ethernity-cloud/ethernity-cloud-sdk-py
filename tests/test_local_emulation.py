"""The local emulation of ecld-test stands beside the securelock's sources and
outside its image: local_api.py and esr_local.py in commands/local, no hook
of theirs in ecld_state; esr_local applies each authorization ecld_state
stages, a plain task's and a session step's, to its registry, and an
install made again wraps ecld_state's own staging functions anew. ecld-test
and the local test API name a task code by one table, the sixteen codes the
trustedzones adopt of a securelock; the executor prints nothing of the
payload's globals. No chain."""
import importlib
import json
import sys
from pathlib import Path

import pytest

from ethernity_cloud_sdk_py.commands import test as ecld_test
from tests.f_session_support import LOCAL, SRC, load_modules

CALLER = "0x" + "11" * 20


def test_the_emulation_stands_outside_the_securelock_s_sources_and_ecld_state_holds_no_hook_of_it():
    assert sorted(p.name for p in LOCAL.glob("*.py")) == ["esr_local.py", "local_api.py"]
    assert not (SRC / "local_api.py").exists() and not (SRC / "esr_local.py").exists()
    source = (SRC / "ecld_state.py").read_text(encoding="utf-8")
    assert "esr_local" not in source and "local_commit_apply" not in source and "_apply_locally" not in source
    assert Path(ecld_test.LOCAL_DIR).resolve() == LOCAL.resolve()


@pytest.fixture
def state(monkeypatch):
    monkeypatch.syspath_prepend(str(LOCAL))
    monkeypatch.syspath_prepend(str(SRC))
    for name in ("ecld_state", "esr_local"):
        sys.modules.pop(name, None)
    ecld_state = importlib.import_module("ecld_state")
    esr_local = importlib.import_module("esr_local")
    return ecld_state, esr_local


def test_install_applies_a_plain_task_s_commit_to_the_registry_as_it_is_staged(state):
    ecld_state, esr_local = state
    wired = esr_local.install(ecld_state, caller=CALLER, file_prefix=None)
    registry = ecld_state.StateRegistry()
    registry.commit("counter", lambda s: {"n": 1})
    assert registry.get_version("counter") == 1
    assert registry.get("counter") == {"n": 1}
    held, ledger = wired["swift"].get_file_content_bytes("ecld-local", "esr.authorizations.json")
    assert held and len(json.loads(ledger)) == 1


def test_a_relay_given_again_takes_the_place_of_the_one_before_and_stages_once(state):
    ecld_state, esr_local = state
    stage_commit, stage_step = ecld_state._stage_commit, ecld_state.stage_step_commits
    esr_local.install(ecld_state, caller=CALLER, file_prefix=None)
    first, second = [], []
    esr_local.apply_as_staged(ecld_state, lambda *a: first.append(a))
    esr_local.apply_as_staged(ecld_state, lambda *a: second.append(a))
    assert ecld_state._stage_commit.esr_local_staging is stage_commit
    assert ecld_state.stage_step_commits.esr_local_staging is stage_step
    ecld_state.StateRegistry().commit("k", lambda s: {"v": 1})
    assert first == [] and len(second) == 1
    enclave, key_hash, cid, expected_version, nonce = second[0]
    assert key_hash == ecld_state._key_hash("k") and expected_version == 0


def test_a_session_step_s_commits_are_handed_to_the_relay_after_they_are_staged(state):
    ecld_state, esr_local = state
    esr_local.install(ecld_state, caller=CALLER, file_prefix=None)
    relayed = []
    esr_local.apply_as_staged(ecld_state, lambda *a: relayed.append(a))
    ecld_state.begin_step()
    ecld_state.StateRegistry().commit("s", lambda s: {"v": 1})
    assert relayed == []
    names, records, _ = ecld_state.stage_step_commits(1, CALLER)
    assert len(names) == len(records) == len(relayed) == 1
    assert relayed[0][1] == bytes.fromhex(records[0]["keyHash"][2:])


def test_one_table_names_the_sixteen_codes_the_trustedzones_adopt(monkeypatch):
    assert ecld_test.TASK_STATUS_NAMES == {
        0: "SUCCESS", 1: "SYSTEM_ERROR", 2: "KEY_ERROR", 3: "SYNTAX_WARNING", 4: "BASE_EXCEPTION",
        5: "PAYLOAD_NOT_DEFINED", 6: "PAYLOAD_CHECKSUM_ERROR", 7: "INPUT_CHECKSUM_ERROR", 20: "SIGNATURE_ERROR",
        28: "IMPORT_ERROR", 32: "CONFIG_ERROR", 34: "ESR_GAS_LIMIT_EXCEEDED", 35: "SECURITY_VIOLATION",
        36: "ESR_NONCE_VIOLATION", 38: "ESR_COMMIT_LIMIT_EXCEEDED", 61: "CONTENT_TOO_LARGE"}
    modules = load_modules(monkeypatch)
    assert modules["local_api"].TASK_STATUS_NAMES is ecld_test.TASK_STATUS_NAMES
    status = modules["etny_exec"].TaskStatus
    held = {name: value for name, value in vars(status).items() if name.isupper()}
    assert set(held.values()) <= set(ecld_test.TASK_STATUS_NAMES)
    assert all(ecld_test.TASK_STATUS_NAMES[value] == name for name, value in held.items())


def test_the_executor_prints_nothing_of_the_payload_s_globals(monkeypatch, capsys):
    etny_exec = load_modules(monkeypatch)["etny_exec"]
    code, _ = etny_exec.Exec("___etny_result___('ok')", None, {"___etny_result___": lambda v: v, "execve": 1})
    assert capsys.readouterr().out == ""
