"""The commands and the securelock's form of a payload: ecld-test and the
local test API (`ecld-test serve`) hold a payload to the form, naming the
local emulation's registry in ESR_CONTRACT_ADDRESS for their own process
where the project keeps saved state (.config.json ESR.enabled) and the
environment holds none, and run a script on a project of a network whose
securelock signs its own certificate that keeps no saved state
(BlockchainNetworks.runs_scripts) alone, and ecld-test says of a program
that fails that its order is paid as run; ecld-build prints, where the
payload is held to the form, the names of the backend's text a payload may
call, the SDK's calls and the form, a warning where the text gives none and
one for an ECLD_TEST_CODE outside the form; the form's module is the one
file src/payload_form.py the securelock's root and the commands load.
ecld-run's check is held in tests/test_run_task.py. No chain, no docker, no
port."""
import ast
import json
import os
import shutil
import sys

import pytest

from ethernity_cloud_sdk_py.commands import enums
from ethernity_cloud_sdk_py.commands import test as ecld_test
from ethernity_cloud_sdk_py.commands.config import Config
from ethernity_cloud_sdk_py.commands.pynithy import build
from tests.f_session_support import LOCAL, SRC

ROOT = SRC.parents[5]
TEMPLATE = ROOT / "ethernity_cloud_sdk_py" / "templates" / "src" / "serverless"
VARIABLE = "ESR_CONTRACT_ADDRESS"
CALLER = "0x" + "11" * 20
LOCAL_REGISTRY = "0x000000000000000000000000000000000000e5e5"
REFUSED = "PAYLOAD_NOT_DEFINED: the payload is not one call of a backend function with literal arguments"


@pytest.fixture
def project(monkeypatch, tmp_path):
    """A hello-world project in tmp_path, the CWD, the securelock's modules
    out of sys.modules, sys.path and ESR_CONTRACT_ADDRESS put back after the
    test; keeps(enabled, network) writes its .config.json, its
    BLOCKCHAIN_NETWORK `network` where one is given."""
    shutil.copytree(TEMPLATE, tmp_path / "src" / "serverless")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ECLD_TEST_CALLER", CALLER)
    monkeypatch.setenv(VARIABLE, "set and taken away under monkeypatch")
    monkeypatch.delenv(VARIABLE)
    monkeypatch.setattr(sys, "path", list(sys.path))
    for name in ("ecld_state", "esr_local", "answered", "etny_exec", "payload_form", "local_api", "serverless",
                 "serverless.backend"):
        monkeypatch.delitem(sys.modules, name, raising=False)

    def keeps(enabled, network=None):
        settings = {"PROJECT_NAME": "demo", "ESR": {"enabled": enabled}}
        if network is not None:
            settings["BLOCKCHAIN_NETWORK"] = network
        (tmp_path / ".config.json").write_text(json.dumps(settings), encoding="utf-8")
    return keeps


def _ecld_test(capsys, *argv):
    for name in ("ecld_state", "esr_local", "answered", "payload_form"):
        sys.modules.pop(name, None)
    status = ecld_test.main(list(argv))
    return status, capsys.readouterr().out


def test_ecld_test_holds_a_payload_to_the_form_where_saved_state_is_on(project, capsys):
    project(True)
    before = dict(os.environ)
    status, out = _ecld_test(capsys, 'hello("World")', "--expect", "Hello World")
    assert status == 0 and "expect   : matched" in out
    assert dict(os.environ) == dict(before, **{VARIABLE: LOCAL_REGISTRY}), "the one variable is set"
    for payload in ("import os\nhello('x')", "hello(open('f').read())", "ecld.on_input = hello"):
        status, out = _ecld_test(capsys, payload)
        assert status == 1 and "task code: 5 (PAYLOAD_NOT_DEFINED)" in out and repr(REFUSED) in out, payload


SCRIPT = "import os\n___etny_result___(hello('x'))"


def test_ecld_test_runs_a_script_on_a_project_of_an_unsafe_network_without_saved_state_alone(project, capsys,
                                                                                              tmp_path):
    project(False, "BLOXBERG_TESTNET_UNSAFE")
    before = dict(os.environ)
    status, out = _ecld_test(capsys, SCRIPT, "--expect", "Hello x")
    assert status == 0 and dict(os.environ) == before
    for network in ("BLOXBERG_TESTNET", None, "no .config.json"):
        if network == "no .config.json":
            (tmp_path / ".config.json").unlink()
        else:
            project(False, network)
        status, out = _ecld_test(capsys, SCRIPT)
        assert status == 1 and "task code: 5 (PAYLOAD_NOT_DEFINED)" in out and repr(REFUSED) in out, network
        status, out = _ecld_test(capsys, "___etny_result___(hello('x'))", "--expect", "Hello x")
        assert status == 0 and dict(os.environ) == before, network


def test_ecld_test_says_of_a_program_that_fails_that_its_order_is_paid_as_run(project, capsys, tmp_path):
    assert not (tmp_path / ".config.json").exists()
    status, out = _ecld_test(capsys, "hello(1)")
    assert status == 1 and "task code: 4 (BASE_EXCEPTION)" in out
    assert "an order whose\nprogram fails is paid as run. Fix locally, then submit." in out
    assert "paid in full" not in out
    project(False, "BLOXBERG_TESTNET_UNSAFE")
    status, out = _ecld_test(capsys, "raise RuntimeError('boom')")
    assert status == 1 and "task code: 4 (BASE_EXCEPTION)" in out
    assert "an order whose\nprogram fails is paid as run. Fix locally, then submit." in out


def test_a_shell_s_empty_state_registry_stands_and_ends_32(project, capsys, monkeypatch):
    project(True)
    monkeypatch.setenv(VARIABLE, "")
    status, out = _ecld_test(capsys, 'hello("x")')
    assert status == 1 and "task code: 32 (CONFIG_ERROR)" in out and os.environ[VARIABLE] == ""


class _Server:
    """ThreadingHTTPServer as local_api.serve makes it: serve_forever runs
    the tasks of `payloads` through the local API's run_task, the
    environment's state registry recorded first."""
    payloads = ()
    answers = []

    def __init__(self, address, handler):
        pass

    def serve_forever(self):
        local_api = sys.modules["local_api"]
        _Server.answers.append(os.environ.get(VARIABLE))
        _Server.answers.extend(local_api.run_task(payload) for payload in _Server.payloads)


@pytest.mark.parametrize("enabled, network", [(True, None), (False, None), (False, "BLOXBERG_TESTNET"),
                                              (True, "BLOXBERG_TESTNET_UNSAFE"), (False, "BLOXBERG_TESTNET_UNSAFE")],
                         ids=["saved state", "no saved state", "no saved state on an attested network",
                              "saved state on an unsafe network", "no saved state on an unsafe network"])
def test_the_local_api_holds_a_payload_to_the_form_but_on_a_project_that_runs_scripts(project, monkeypatch, enabled,
                                                                                      network):
    project(enabled, network)
    import http.server
    monkeypatch.setattr(http.server, "ThreadingHTTPServer", _Server)
    _Server.payloads, _Server.answers = (SCRIPT, 'hello("x")'), []
    assert ecld_test._serve(os.path.abspath("src"), "127.0.0.1", 0, caller=CALLER) == 0
    registry, script, call = _Server.answers
    assert registry == (LOCAL_REGISTRY if enabled else None)
    runs = network == "BLOXBERG_TESTNET_UNSAFE" and not enabled
    assert (script["task_code"], script["result"]) == ((0, script["result"]) if runs else (5, REFUSED))
    assert call["task_code"] == 0 and json.loads(call["result"])["data"] == "Hello x"


# ------------------------------------------------------------------ ecld-build

FIVE = ["A payload of this dApp is one call of one of these functions, with literal values.",
        "  of src/serverless/backend.py: {names}",
        "  of the SDK: ___etny_result___, ecld_result, ecld.result, esr_fetch, ecld.fetch, task_caller, esr_owner, "
        "esr_acl, esr_nonce",
        "Any other payload ends with task code 5 (PAYLOAD_NOT_DEFINED).",
        "A name that is bound again when the backend loads is not called."]
NO_NAME = ('WARNING: src/serverless/backend.py defines no function a payload can call. A function is called where '
           'the file defines it at its top with "def name(...)" or "async def name(...)" and its name does not '
           'begin with "_".')
SAMPLE_OUTSIDE = ('WARNING: ECLD_TEST_CODE is not a payload this dApp takes ("PAYLOAD_NOT_DEFINED: the payload is not '
                  'one call of a backend function with literal arguments"). The build goes on.')


@pytest.fixture
def build_project(monkeypatch, tmp_path):
    """The hello-world project in tmp_path, the CWD, without ECLD_BAKE and
    ECLD_TEST_CODE; copy(held, backend=None) copies its backend (or
    `backend` in its place) to the build directory, its payload held to the
    form where `held`, and answers the lines printed."""
    shutil.copytree(TEMPLATE, tmp_path / "src" / "serverless")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(build.BAKE_SETTING, raising=False)
    monkeypatch.delenv("ECLD_TEST_CODE", raising=False)

    def copy(capsys, held, backend=None):
        if backend is not None:
            (tmp_path / "src" / "serverless" / "backend.py").write_text(backend, encoding="utf-8")
        capsys.readouterr()
        assert build.copy_backend_to_build_dir(tmp_path / "build", held=held) is True
        return capsys.readouterr().out.splitlines()
    return copy


def test_ecld_build_where_the_payload_is_held_to_the_form_prints_the_five_lines_with_the_backend_s_names(
        build_project, capsys):
    lines = build_project(capsys, True)
    at = lines.index(FIVE[0])
    assert lines[at:at + 5] == [FIVE[0], FIVE[1].format(names="hello")] + FIVE[2:]
    assert NO_NAME not in lines and SAMPLE_OUTSIDE not in lines
    lines = build_project(capsys, True, backend="def b():\n    pass\n\nasync def a():\n    pass\n\ndef _c():\n    pass\n")
    assert FIVE[1].format(names="b, a") in lines


def test_a_backend_whose_text_gives_no_name_gets_the_warning_and_the_build_goes_on(build_project, capsys):
    lines = build_project(capsys, True, backend="import json\n\nlam = lambda: 1\n\ndef _private():\n    pass\n")
    assert FIVE[1].format(names="none") in lines and NO_NAME in lines


@pytest.mark.parametrize("sample, warned", [("import os", True), ("  hello('x')  ", False), ("   ", False),
                                            (None, False)])
def test_an_ecld_test_code_outside_the_form_gets_its_warning_and_the_build_goes_on(build_project, capsys, monkeypatch,
                                                                                  sample, warned):
    if sample is not None:
        monkeypatch.setenv("ECLD_TEST_CODE", sample)
    lines = build_project(capsys, True)
    assert (SAMPLE_OUTSIDE in lines) is warned


def test_on_a_project_that_runs_scripts_none_of_the_lines_is_printed(build_project, capsys, monkeypatch):
    monkeypatch.setenv("ECLD_TEST_CODE", "import os")
    lines = build_project(capsys, False, backend="x = 1\n")
    assert not [line for line in lines if line in FIVE or line.startswith(("WARNING: ECLD", "WARNING: src"))
                or line.startswith("  of ")]


class _Stop(Exception):
    pass


@pytest.mark.parametrize("enabled, network, held", [
    (True, "BLOXBERG_TESTNET", True), (False, "BLOXBERG_TESTNET", True), (False, "BLOXBERG_TESTNET_UNSAFE", False)])
def test_ecld_build_holds_the_payload_of_every_project_to_the_form_but_one_that_runs_scripts(
        build_project, monkeypatch, tmp_path, enabled, network, held):
    (tmp_path / ".config.json").write_text(json.dumps({
        "PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": network, "DAPP_TYPE": "Pynithy",
        "MEMORY_TO_ALLOCATE": "1G", "ESR": {"enabled": enabled}}), encoding="utf-8")
    cfg = Config(tmp_path / ".config.json")
    cfg.load()
    monkeypatch.setattr(build, "config", cfg)
    monkeypatch.setattr(build, "get_docker_server_info", lambda: True)
    # The unsafe row given the tag of the row beside it: this release
    # publishes no trustedzone of it.
    monkeypatch.setitem(enums.TRUSTEDZONE_TAGS, "BLOXBERG_TESTNET_UNSAFE", "bloxberg_testnet_pox20")
    seen = []

    def copied(build_dir, held=False):
        seen.append(held)
        raise _Stop
    monkeypatch.setattr(build, "copy_backend_to_build_dir", copied)
    with pytest.raises(_Stop):
        build.main()
    assert seen == [held]


# ------------------------------------------------------------------ one file

def test_the_form_s_module_is_the_one_file_the_securelock_s_root_and_the_commands_load(monkeypatch, tmp_path,
                                                                                       capsys):
    form_file = SRC / "payload_form.py"
    assert os.path.samefile(ecld_test.load_payload_form().__file__, form_file)
    loaded = []
    real = ecld_test.load_payload_form
    monkeypatch.setattr(ecld_test, "load_payload_form", lambda: loaded.append(True) or real())
    from ethernity_cloud_sdk_py.commands import run
    monkeypatch.chdir(tmp_path)
    assert run._outside_the_form("import os") is True and run._outside_the_form("esr_fetch()") is False
    build.print_payload_form("def hello():\n    pass\n")
    assert loaded == [True, True, True]
    monkeypatch.setattr(sys, "path", list(sys.path))
    for name in ("etny_exec", "payload_form", "serverless", "serverless.backend"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    executor = ecld_test._load_enclave_executor(str(tmp_path))
    assert os.path.samefile(executor.payload_form.__file__, form_file)
    assert build.copy_from_module_to_build_dir(tmp_path / "build") is True
    assert (tmp_path / "build" / "securelock" / "src" / "payload_form.py").read_bytes() == form_file.read_bytes()


def test_no_other_file_of_the_repository_defines_the_three_constants():
    names = {"PAYLOAD_REFUSED_TEXT", "PAYLOAD_TEXT_MAX_BYTES", "PAYLOAD_NESTING_MAX"}
    defining = []
    for path in ROOT.rglob("*.py"):
        parts = path.relative_to(ROOT).parts
        if parts[0] in (".git", "build", "dist") or "__pycache__" in parts or parts[:2] == ("tests", "spec"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(
                node, (ast.AnnAssign, ast.AugAssign)) else []
            if any(isinstance(t, ast.Name) and t.id in names for t in targets):
                defining.append(path.relative_to(ROOT).as_posix())
    assert sorted(set(defining)) == ["ethernity_cloud_sdk_py/commands/pynithy/build/securelock/src/payload_form.py"]
    assert LOCAL.is_dir()
