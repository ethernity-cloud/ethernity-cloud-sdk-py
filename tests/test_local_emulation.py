"""The local emulation of ecld-test stands beside the securelock's sources and
outside its image: local_api.py and esr_local.py in commands/local, no hook
of theirs in ecld_state. The three places outside the securelock's sources
that load its state module keep loading it: ecld-info by the file's path
(pointer_cid), esr_local by name, and ecld-test and the local test API,
which begin a run of the module for each task over the store and the
registry the process holds (esr_local.install), its records landed as the
PoX lands them; the local test API runs one task at a time. ecld-test and
the local test API name a task code by one table, the sixteen codes the
trustedzones adopt of a securelock; the executor prints nothing of the
payload's globals. No chain."""
import importlib
import json
import sys
import threading
from pathlib import Path

import pytest

from ethernity_cloud_sdk_py.commands import info
from ethernity_cloud_sdk_py.commands import test as ecld_test
from tests.esr_local_logs import logging_side
from tests.f_session_support import LOCAL, SRC, load_modules

CALLER = "0x" + "11" * 20
OTHER_CALLER = "0x" + "22" * 20
COUNTING = ("from ecld_state import StateRegistry\n"
            "ecld_result(StateRegistry().commit('counter', lambda s: {'n': (s or {}).get('n', 0) + 1}))\n")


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


def test_install_lands_a_plain_task_s_save_as_the_pox_lands_it_and_writes_no_file_of_a_commit(state):
    ecld_state, esr_local = state
    wired = esr_local.install(ecld_state, caller=CALLER, file_prefix=None)
    registry = ecld_state.StateRegistry()
    registry.commit("counter", lambda s: {"n": 1})
    assert registry.get_version("counter") == 1
    assert registry.get("counter") == {"n": 1}
    names = sorted(n.split("/", 1)[1] for n in wired["swift"]._store)
    cid = wired["registry"].state(registry.wallet_address, ecld_state._key_hash("counter"))[0]
    assert names == [f"state.{cid}.enc"]
    assert ecld_state._run.chain_id == esr_local.LOCAL_CHAIN_ID and ecld_state._run.order_id == esr_local.LOCAL_ORDER_ID


def test_ecld_info_loads_the_state_module_by_its_path_and_spells_a_pointer_s_cid(state):
    ecld_state, _ = state
    cid = ecld_state.cidv1_raw(b"read by ecld-info")
    assert info._pointer_cid(*ecld_state.cid_pointer(cid)) == cid
    assert info._pointer_cid(0, bytes(32)) is None
    assert info._STATE.__file__ == str(SRC / "ecld_state.py")


def test_two_tasks_through_the_local_api_each_a_run_of_its_own_the_second_with_another_caller(monkeypatch):
    local_api = load_modules(monkeypatch, scripts=True)["local_api"]
    assert local_api._install_esr(default_caller=CALLER, persist=False)
    first = local_api.run_task(COUNTING, None)
    assert (first["task_code"], json.loads(first["result"])["data"]) == (0, {"n": 1})
    ecld_state = sys.modules["ecld_state"]
    assert ecld_state._run.closed and ecld_state._run.made == 1
    # Another caller: the key is the first caller's, so the save is refused
    # under 4; the first task's counts are gone.
    second = local_api.run_task(COUNTING, None, caller=OTHER_CALLER)
    assert second["task_code"] == 4 and "has no write permission" in second["result"]
    assert ecld_state.task_caller() == OTHER_CALLER and ecld_state._run.made == 0
    third = local_api.run_task(COUNTING, None)
    assert (third["task_code"], json.loads(third["result"])["data"]) == (0, {"n": 2})


def test_the_local_api_runs_one_task_at_a_time_each_task_s_records_its_own(monkeypatch):
    mods = load_modules(monkeypatch, scripts=True)
    local_api, esr_local = mods["local_api"], mods["esr_local"]
    # The registry the local API makes reads its logs (tests/esr_local_logs.py).
    monkeypatch.setattr(esr_local, "MemRegistry", logging_side(esr_local).Registry)
    assert local_api._install_esr(default_caller=CALLER, persist=False)
    ecld_state = sys.modules["ecld_state"]
    registry = local_api._ESR["handles"]["registry"]
    entered = threading.Event()
    release = threading.Event()
    seen = []
    slow = ("from ecld_state import StateRegistry\nimport builtins\n"
            "StateRegistry().commit('slow', lambda s: {'n': 1})\n"
            "builtins.SLOW_ENTERED.set()\nbuiltins.SLOW_RELEASE.wait(5)\necld_result('slow')\n")
    monkeypatch.setattr("builtins.SLOW_ENTERED", entered, raising=False)
    monkeypatch.setattr("builtins.SLOW_RELEASE", release, raising=False)
    answers = {}
    first = threading.Thread(target=lambda: answers.setdefault("slow", local_api.run_task(slow, None)))
    first.start()
    assert entered.wait(5)
    second = threading.Thread(target=lambda: answers.setdefault("fast", local_api.run_task(
        "from ecld_state import StateRegistry\nStateRegistry().commit('fast', lambda s: {'n': 1})\n"
        "ecld_result('fast')\n", None, caller=OTHER_CALLER)))
    second.start()
    second.join(0.3)
    assert second.is_alive(), "the second task waits for the first task's end"
    seen.append(ecld_state._run.made)
    release.set()
    first.join(5)
    second.join(5)
    assert answers["slow"]["task_code"] == 0 and answers["fast"]["task_code"] == 0
    wallet = ecld_state.StateRegistry().wallet_address
    logs = registry.logs(enclave=wallet, from_block=0)
    assert [log.args.key for log in logs] == [ecld_state._key_hash("slow"), ecld_state._key_hash("fast")]
    assert seen == [1]


def test_ecld_test_begins_a_run_for_its_task_and_its_state_persists_in_the_project(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    # A project of an unsafe network without saved state, which runs a script.
    (tmp_path / ".config.json").write_text(json.dumps({"BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET_UNSAFE"}),
                                           encoding="utf-8")
    monkeypatch.setenv("ECLD_TEST_CALLER", CALLER)
    for name in ("ecld_state", "esr_local", "answered", "etny_exec"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.setattr(sys, "path", list(sys.path))
    assert ecld_test.main([COUNTING, "--expect", '{"n":1}']) == 0
    for name in ("ecld_state", "esr_local", "answered"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    assert ecld_test.main([COUNTING, "--expect", '{"n":2}']) == 0
    assert sorted(p.name for p in tmp_path.glob(".ecld-esr-local.*.json")) == [
        ".ecld-esr-local.registry.json", ".ecld-esr-local.swift.json"]
    stored = json.loads((tmp_path / ".ecld-esr-local.swift.json").read_text())
    assert [name for name in stored if "esr.commit" in name or "authorizations" in name] == []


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
