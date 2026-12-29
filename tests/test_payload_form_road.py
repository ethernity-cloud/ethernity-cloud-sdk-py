"""Where the securelock holds a payload to the form of payload_form
(securelock.py.tmpl build_road; etny_exec form_held and let_scripts_run):
every build but one that signs its own certificate holds every payload to
it, with or without saved state; a build that signs its own certificate
(network type testnet, no ValidatorRegistry baked) runs the payload of a
start that keeps no saved state as a script, and holds a start's that keeps
saved state to the form. build_road answers from the two values the build
bakes into the template alone: no variable of the environment and no line
of the bucket's .env moves it. An executor loaded alone and told nothing
holds the form. On a start that holds the form and keeps no saved state the
backend's table is built and the read calls answer as the state module
answers where it is not configured. The template runs as its __main__ block
over one order (tests/securelock_main.py); build_road and its two values are
compiled from the template's source."""
import ast
import json
import sys

import pytest

from tests import cas_answers
from tests.f_session_support import SRC, load_modules, stage_backend
from tests.securelock_main import ORDER_ID, run_main

TEMPLATE = SRC / "securelock.py.tmpl"
REFUSED = "PAYLOAD_NOT_DEFINED: the payload is not one call of a backend function with literal arguments"
ESR = "0x" + "e5" * 20
SCRIPT = "record_program_start()\necld.result('ran')\n"
BACKEND = '''CALLS = []


def hello(msg="World"):
    CALLS.append(msg)
    record_program_start()
    return "Hello " + msg


def handler(data):
    return "answer to " + data


async def later(data):
    return {"later": data}
'''
SESSION = {"order_id": ORDER_ID, "close_after_seconds": 1, "max_messages": 8}
# The template's module-level names build_road is made of.
ROAD_NAMES = ("NETWORK_TYPE", "VALIDATOR_REGISTRY_ADDRESS", "ROAD_SESSION", "ROAD_SELF_SIGNED", "build_road")


def _build_road(network_type, registry):
    """build_road of the template rendered with the network type
    `network_type` and the ValidatorRegistry `registry`, its two values and
    the function compiled from the template's source."""
    source = TEMPLATE.read_text(encoding="utf-8").replace("__NETWORK_TYPE__", network_type).replace(
        "__VALIDATOR_REGISTRY_ADDRESS__", registry)
    body = [node for node in ast.parse(source).body
            if (isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets][0] in ROAD_NAMES)
            or (isinstance(node, ast.FunctionDef) and node.name in ROAD_NAMES)]
    assert sorted({getattr(node, "name", None) or node.targets[0].id for node in body}) == sorted(ROAD_NAMES)
    namespace = {}
    exec(compile(ast.Module(body, type_ignores=[]), str(TEMPLATE), "exec"), namespace)
    return namespace["build_road"]


ROADS = [("testnet", "", "self-signed"), ("testnet", cas_answers.VALIDATORS, "session"),
         ("testnet_cas", cas_answers.VALIDATORS, "session"), ("testnet_cas", "", None),
         ("mainnet", "", None), ("mainnet", cas_answers.VALIDATORS, "session")]


@pytest.mark.parametrize("network_type, registry, road", ROADS,
                         ids=[f"{t} {'with' if r else 'without'} a ValidatorRegistry" for t, r, _ in ROADS])
def test_the_build_s_road_is_answered_from_the_two_values_the_build_bakes_alone(monkeypatch, network_type, registry,
                                                                                road):
    build_road = _build_road(network_type, registry)
    assert build_road() == road
    other = {"NETWORK_TYPE": "testnet_cas" if network_type == "testnet" else "testnet",
             "VALIDATOR_REGISTRY_ADDRESS": "" if registry else cas_answers.VALIDATORS,
             "ESR_CONTRACT_ADDRESS": ESR}
    for name, value in other.items():
        monkeypatch.setenv(name, value)
    assert build_road() == road


def test_a_build_that_signs_no_certificate_of_its_own_and_keeps_no_saved_state_refuses_a_script_and_runs_the_form(
        monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", backend=BACKEND)
    assert (run.code, run.result) == ("5", REFUSED) and run.program_starts == []
    assert not run.namespace["app"].private_key_pem
    for name, payload in (("call", 'hello("World")'), ("result", '___etny_result___(hello("World"))')):
        (tmp_path / name).mkdir()
        run = run_main(monkeypatch, capsys, tmp_path / name, payload, "", backend=BACKEND)
        assert run.code == "0" and json.loads(run.result)["data"] == "Hello World" and len(run.program_starts) == 1
        assert sys.modules["etny_exec"]._table is not None, "the backend's table is built"


@pytest.mark.parametrize("payload, answer", [("ecld.on_input = handler", "answer to q"),
                                             ("ecld.on_input = later", '{"later": "q"}')])
def test_a_session_of_a_build_that_signs_no_certificate_of_its_own_without_saved_state_takes_the_assignment(
        monkeypatch, capsys, tmp_path, payload, answer):
    run = run_main(monkeypatch, capsys, tmp_path, payload, "", session=SESSION, inputs=["q"], backend=BACKEND)
    assert json.loads(run.opened("session.ready")) == {"ready": True, "handler": True}
    output = json.loads(run.opened("session.output.0"))
    assert (output["code"], output["data"]) == (0, answer)
    (tmp_path / "script").mkdir()
    run = run_main(monkeypatch, capsys, tmp_path / "script", "def h(data):\n    return data\necld.on_input = h\n", "",
                   session=SESSION, inputs=["q"], backend=BACKEND)
    assert (run.code, run.result) == ("5", REFUSED)
    assert "session.ready" not in [name for name, _, taken in run.store.puts if taken]


def test_a_build_that_signs_its_own_certificate_runs_a_script_without_saved_state_and_holds_the_form_with_it(
        monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", self_signing=True)
    assert run.code == "0" and json.loads(run.result)["data"] == "ran" and len(run.program_starts) == 1
    (tmp_path / "saved").mkdir()
    run = run_main(monkeypatch, capsys, tmp_path / "saved", SCRIPT, "", self_signing=True, backend=BACKEND,
                   environment={"ESR_CONTRACT_ADDRESS": ESR})
    assert (run.code, run.result) == ("5", REFUSED) and run.program_starts == []


def test_neither_the_environment_nor_the_bucket_s_env_moves_the_road(monkeypatch, capsys, tmp_path):
    lines = ("NETWORK_TYPE=testnet", "VALIDATOR_REGISTRY_ADDRESS=")
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", backend=BACKEND, env_lines=lines,
                   environment={"NETWORK_TYPE": "testnet", "VALIDATOR_REGISTRY_ADDRESS": ""})
    assert (run.code, run.result) == ("5", REFUSED) and run.program_starts == []
    (tmp_path / "self-signed").mkdir()
    lines = ("NETWORK_TYPE=testnet_cas", f"VALIDATOR_REGISTRY_ADDRESS={cas_answers.VALIDATORS}")
    run = run_main(monkeypatch, capsys, tmp_path / "self-signed", SCRIPT, "", self_signing=True, env_lines=lines,
                   environment={"NETWORK_TYPE": "testnet_cas", "VALIDATOR_REGISTRY_ADDRESS": cas_answers.VALIDATORS})
    assert run.code == "0" and json.loads(run.result)["data"] == "ran"


def test_a_testnet_cas_build_without_a_validator_registry_ends_its_start_with_status_0_nothing_read_or_written(
        monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", network_type="testnet_cas", validator_registry="")
    assert run.exit_code == 0 and "Invalid encalve session or network type" in run.messages
    assert run.store.gets == [] and run.store.puts == [] and run.secret_opens == []


def test_an_executor_loaded_alone_and_told_nothing_holds_a_script_to_the_form(monkeypatch, tmp_path):
    stage_backend(monkeypatch, tmp_path, BACKEND.replace("    record_program_start()\n", ""))
    monkeypatch.delenv("ESR_CONTRACT_ADDRESS", raising=False)
    etny_exec = load_modules(monkeypatch)["etny_exec"]
    assert etny_exec.execute_task_v3("import os\nhello('x')\n", "") == (5, REFUSED)
    assert etny_exec.execute_task_v3("hello('x')", "")[0] == 0
    etny_exec.let_scripts_run()
    assert etny_exec.execute_task_v3("import os\nhello('x')\n", "") == (5, REFUSED), "the first answer stands"
    told = load_modules(monkeypatch, scripts=True)["etny_exec"]
    assert told.execute_task_v3("import os\nhello('x')\n", "")[0] == 0


def test_the_read_calls_and_the_fetch_of_a_start_that_holds_the_form_without_saved_state(monkeypatch, tmp_path):
    stage_backend(monkeypatch, tmp_path, BACKEND)
    monkeypatch.delenv("ESR_CONTRACT_ADDRESS", raising=False)
    etny_exec = load_modules(monkeypatch)["etny_exec"]
    code, text = etny_exec.execute_task_v3("task_caller()", "")
    assert (code, json.loads(text)["data"]) == (0, "")
    for payload in ("esr_owner('k')", "esr_acl('k')", "esr_nonce('k')", "esr_fetch('k')", "ecld.fetch('k')"):
        code, text = etny_exec.execute_task_v3(payload, "")
        assert code == 4 and text.startswith("BASE_EXCEPTION: RuntimeError('ESR is not enabled"), payload
    code, text = etny_exec.execute_task_v3("ecld.result('done')", "")
    assert code == 0 and json.loads(text)["esr"] is None
