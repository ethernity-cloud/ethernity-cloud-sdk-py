"""What the securelock holds of its identity key on each start
(securelock.py.tmpl's __main__ block, __init__ and configure_state_registry):
on a start that names no state registry (etny_exec.named_state_registry) no
object of the process holds the key, from the start on: a build a CAS
provisions opens the key's file for writing and empties it unread, a build
that signs its own certificate binds the derived key to no name, the app is
made with none and the state module is not configured; on a start that names
one the key is read, held by the app until configure_state_registry and then
by the state module's run. The key's holding, the state module's
configuration and the payload's form follow one answer, asked first; on a
start that names none a payload is held to the form but where the build
signs its own certificate (build_road), where a script runs.
A file of a secret that cannot be emptied ends the start before anything is
read from the store, with and without saved state. The template runs as its
__main__ block over one order (tests/securelock_main.py)."""
import pytest

from tests.securelock_main import KEY_FILE, SEED_FILE, SL_KEY, run_main

ESR = "0x" + "e5" * 20
REFUSED = "PAYLOAD_NOT_DEFINED: the payload is not one call of a backend function with literal arguments"
SCRIPT = "record_program_start()\necld.result('done')\n"
BACKEND = "def save():\n    record_program_start()\n    return 'done'\n"
STATE = "ecld_state._run.identity_priv"


def _opens(run, path):
    """The opens of the file at `path` that empty it (for writing)."""
    return [opened for opened in run.secret_opens if opened.path == path and opened.args != ("rb",)]


def _read_again(run, path):
    """The opens of the file at `path` that read it once emptied."""
    return [opened for opened in run.secret_opens if opened.path == path and opened.args == ("rb",)]


def _none(names):
    return [name for name, value in names.items() if value is not None]


def test_on_a_start_that_names_no_state_registry_nothing_holds_the_identity_key_and_a_script_runs_where_the_build_signs_its_own_certificate_alone(
        monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", watch_key=True, self_signing=True)
    assert run.code == "0" and run.program_starts and _opens(run, KEY_FILE) == []
    assert [when for when, _, _ in run.held] == ["payload", "program", "result"]
    for when, names, _ in run.held:
        assert _none(names) == [], when
    (tmp_path / "script").mkdir()
    run = run_main(monkeypatch, capsys, tmp_path / "script", SCRIPT, "", watch_key=True)
    assert (run.code, run.result) == ("5", REFUSED) and run.program_starts == []
    (tmp_path / "call").mkdir()
    run = run_main(monkeypatch, capsys, tmp_path / "call", "save()", "", watch_key=True, backend=BACKEND)
    assert run.code == "0" and run.program_starts
    assert [when for when, _, _ in run.held] == ["payload", "program", "result"]
    for when, names, _ in run.held:
        assert _none(names) == [], when
    (opened,) = _opens(run, KEY_FILE)
    assert (opened.args, opened.reads, opened.truncates) == (("r+b",), [], [0]), "emptied, never read"
    assert (tmp_path / "call" / "key.pem").read_bytes() == b""
    assert not [message for message in run.messages if "ESR_WALLET_ADDRESS" in message]


def test_a_build_that_signs_its_own_certificate_holds_the_derived_key_by_nothing(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", self_signing=True, watch_key=True)
    assert run.code == "0" and _opens(run, KEY_FILE) == []
    assert len(run.derived) == 1 and run.derived[0].startswith(b"-----BEGIN PRIVATE KEY-----")
    assert [(when, holders) for when, holders in run.derived_held] == [
        ("payload", [[]]), ("program", [[]]), ("result", [[]])]
    assert all(_none(names) == [] for _, names, _ in run.held)


def test_with_a_state_registry_the_derived_key_reaches_the_state_module_alone(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result(save())", "", self_signing=True, watch_key=True,
                   environment={"ESR_CONTRACT_ADDRESS": ESR}, backend=BACKEND)
    assert run.code == "0"
    (_, at_program), = [(when, holders) for when, holders in run.derived_held if when == "program"]
    assert at_program != [[]], "the state module's run holds it"
    names = run.held[1][1]
    assert _none(names) == [STATE] and names[STATE] == run.derived[0]


def test_a_present_and_empty_state_registry_ends_32_and_the_key_s_file_was_emptied_unread(
        monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", watch_key=True, environment={"ESR_CONTRACT_ADDRESS": ""})
    assert run.code == "32" and run.result.startswith("ENCLAVE CONFIG ERROR: required value(s) empty inside the "
                                                      "enclave: ESR_CONTRACT_ADDRESS")
    (opened,) = _opens(run, KEY_FILE)
    assert (opened.reads, opened.truncates) == ([], [0])
    assert run.namespace["app"].private_key_pem is None and run.program_starts == []


def _asked_then(change):
    seen = {}

    def before_start(mods):
        seen["mods"] = mods
        seen["answer"] = mods["etny_exec"].named_state_registry()
        change()
    return before_start, seen


def test_a_variable_set_after_the_first_ask_holds_no_key_configures_nothing_and_runs_the_script_where_the_build_signs_its_own_certificate(
        monkeypatch, capsys, tmp_path):
    before_start, seen = _asked_then(lambda: monkeypatch.setenv("ESR_CONTRACT_ADDRESS", ESR))
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", watch_key=True, before_start=before_start,
                   self_signing=True)
    assert seen["answer"] == "" and run.code == "0" and run.program_starts
    assert not seen["mods"]["ecld_state"].configured()
    assert all(_none(names) == [] for _, names, _ in run.held)
    before_start, seen = _asked_then(lambda: monkeypatch.setenv("ESR_CONTRACT_ADDRESS", ESR))
    (tmp_path / "session").mkdir()
    run = run_main(monkeypatch, capsys, tmp_path / "session", SCRIPT, "", watch_key=True, before_start=before_start,
                   backend=BACKEND)
    assert seen["answer"] == "" and (run.code, run.result) == ("5", REFUSED) and run.program_starts == []
    assert _opens(run, KEY_FILE)[0].reads == [] and not seen["mods"]["ecld_state"].configured()
    assert all(_none(names) == [] for _, names, _ in run.held)


def test_a_variable_taken_away_after_the_first_ask_reads_the_key_configures_the_state_and_holds_the_form(
        monkeypatch, capsys, tmp_path):
    before_start, seen = _asked_then(lambda: monkeypatch.delenv("ESR_CONTRACT_ADDRESS"))
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", watch_key=True, environment={"ESR_CONTRACT_ADDRESS": ESR},
                   before_start=before_start, backend=BACKEND)
    assert seen["answer"] == ESR and (run.code, run.result) == ("5", REFUSED) and run.program_starts == []
    (opened,) = _opens(run, KEY_FILE)
    assert len(opened.reads) == 1 and opened.truncates == [0]
    assert seen["mods"]["ecld_state"]._run.identity_priv == SL_KEY
    assert run.namespace["app"].private_key_pem is None


def test_a_value_that_is_no_address_enforces_the_form_with_no_state_module_and_no_key_in_the_app(
        monkeypatch, capsys, tmp_path):
    before_start, seen = _asked_then(lambda: None)
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", watch_key=True, before_start=before_start,
                   environment={"ESR_CONTRACT_ADDRESS": "not-an-address"}, backend=BACKEND)
    assert (run.code, run.result) == ("5", REFUSED)
    assert not seen["mods"]["ecld_state"].configured() and run.namespace["app"].private_key_pem is None
    (_, at_result, _), = [entry for entry in run.held if entry[0] == "result"]
    assert _none(at_result) == []


@pytest.mark.parametrize("path", [KEY_FILE, SEED_FILE], ids=["the key's file", "the seed's file"])
@pytest.mark.parametrize("registry", [None, ESR], ids=["no state registry", "a state registry"])
def test_a_secret_s_file_that_cannot_be_emptied_ends_the_start_before_the_store_is_read(
        monkeypatch, capsys, tmp_path, path, registry):
    environment = {} if registry is None else {"ESR_CONTRACT_ADDRESS": registry}
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", environment=environment, unemptied=(path,),
                   uncaught=True)
    assert isinstance(run.uncaught, OSError) and run.exit_code is None
    assert run.store.gets == [] and run.store.puts == [] and run.program_starts == []
    assert _opens(run, path)[-1].truncates == [0]
    if path == KEY_FILE:
        assert len(_opens(run, KEY_FILE)[0].reads) == (0 if registry is None else 1)
        assert _opens(run, SEED_FILE) == []


@pytest.mark.parametrize("path", [KEY_FILE, SEED_FILE], ids=["the key's file", "the seed's file"])
@pytest.mark.parametrize("registry", [None, ESR], ids=["no state registry", "a state registry"])
def test_a_secret_s_file_that_reads_a_byte_once_emptied_ends_the_start_before_the_store_is_read(
        monkeypatch, capsys, tmp_path, path, registry):
    environment = {} if registry is None else {"ESR_CONTRACT_ADDRESS": registry}
    run = run_main(monkeypatch, capsys, tmp_path, "save()", "", environment=environment, kept=(path,),
                   uncaught=True, backend=BACKEND)
    assert isinstance(run.uncaught, OSError) and run.exit_code is None
    assert run.store.gets == [] and run.store.puts == [] and run.program_starts == []
    (emptied,), (again,) = _opens(run, path), _read_again(run, path)
    assert emptied.truncates == [0] and again.reads == [(1,)]
    if path == KEY_FILE:
        assert _opens(run, SEED_FILE) == []


def test_each_secret_s_file_emptied_is_read_again_and_answers_no_byte(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "save()", "", backend=BACKEND)
    assert run.code == "0"
    for path, name in ((KEY_FILE, "key.pem"), (SEED_FILE, "SUITE2_KEY")):
        (emptied,), (again,) = _opens(run, path), _read_again(run, path)
        assert emptied.truncates == [0] and again.reads == [(1,)] and (tmp_path / name).read_bytes() == b""
