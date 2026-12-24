"""The one answer of a start that keeps saved state (etny_exec
named_state_registry): ESR_CONTRACT_ADDRESS of the process's environment,
stripped, read at the first ask and the same at every later ask of the
process, whatever the environment holds then. The template's configuration
of the state module and its ESR_WALLET_ADDRESS line follow the first answer:
the template runs as its __main__ block over one order
(tests/securelock_main.py) with the answer asked before it starts and the
variable changed after the ask. No file of the securelock's sources but
etny_exec.py names the variable."""
import pytest

from tests.f_session_support import SRC, load_modules
from tests.securelock_main import run_main

ESR = "0x" + "e5" * 20
VARIABLE = "ESR_CONTRACT_ADDRESS"


@pytest.mark.parametrize("value, answer", [
    (ESR, ESR), (f"  {ESR}\n", ESR), ("\t \n", ""), ("", ""), (None, ""),
], ids=["an address", "an address in white space", "white space alone", "the empty value", "no variable"])
@pytest.mark.parametrize("later", ["taken away", "changed", "set"])
def test_the_answer_is_the_stripped_value_read_once_and_held(monkeypatch, value, answer, later):
    if value is None:
        monkeypatch.delenv(VARIABLE, raising=False)
    else:
        monkeypatch.setenv(VARIABLE, value)
    etny_exec = load_modules(monkeypatch)["etny_exec"]
    assert etny_exec.named_state_registry() == answer
    if later == "taken away":
        monkeypatch.delenv(VARIABLE, raising=False)
    elif later == "changed":
        monkeypatch.setenv(VARIABLE, "0x" + "a1" * 20)
    else:
        monkeypatch.setenv(VARIABLE, ESR if not answer else "")
    assert [etny_exec.named_state_registry() for _ in range(3)] == [answer] * 3


def test_modules_loaded_anew_read_the_variable_anew(monkeypatch):
    monkeypatch.setenv(VARIABLE, ESR)
    assert load_modules(monkeypatch)["etny_exec"].named_state_registry() == ESR
    monkeypatch.delenv(VARIABLE)
    assert load_modules(monkeypatch)["etny_exec"].named_state_registry() == ""


def _asked_then(monkeypatch, change):
    """A before_start that asks the answer, then makes `change` to the
    environment; the loaded modules and the answer are kept in `seen`."""
    seen = {}

    def before_start(mods):
        seen["mods"] = mods
        seen["answer"] = mods["etny_exec"].named_state_registry()
        change()
    return before_start, seen


def test_a_state_registry_named_at_the_first_ask_and_taken_away_after_it_configures_the_state_module(
        monkeypatch, capsys, tmp_path):
    before_start, seen = _asked_then(monkeypatch, lambda: monkeypatch.delenv(VARIABLE))
    run = run_main(monkeypatch, capsys, tmp_path, '___etny_result___("ok")', "", environment={VARIABLE: ESR},
                   before_start=before_start)
    assert seen["answer"] == ESR and run.code == "0"
    assert seen["mods"]["ecld_state"].configured() and seen["mods"]["ecld_state"]._run.address == ESR
    assert f"StateRegistry ready (ESR {ESR})" in run.messages
    assert any(message.startswith("ESR_WALLET_ADDRESS: 0x") for message in run.messages)


def test_no_state_registry_at_the_first_ask_and_one_set_after_it_configures_nothing(monkeypatch, capsys, tmp_path):
    before_start, seen = _asked_then(monkeypatch, lambda: monkeypatch.setenv(VARIABLE, ESR))
    run = run_main(monkeypatch, capsys, tmp_path, '___etny_result___("ok")', "", before_start=before_start)
    assert seen["answer"] == "" and run.code == "0"
    assert not seen["mods"]["ecld_state"].configured()
    assert not [message for message in run.messages if "ESR_WALLET_ADDRESS" in message or "StateRegistry" in message]


def test_no_file_of_the_securelock_s_sources_but_etny_exec_names_the_variable():
    naming = sorted(path.name for path in SRC.rglob("*") if path.is_file() and path.suffix in (".py", ".tmpl")
                    and VARIABLE in path.read_text(encoding="utf-8"))
    assert naming == ["etny_exec.py"]
