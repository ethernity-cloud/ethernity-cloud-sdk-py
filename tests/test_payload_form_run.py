"""The executor and the session's executor on a start that keeps saved state
(etny_exec.named_state_registry): the payload is held to the form of
payload_form after the tests of 32 and 28 and after the mark of the
program's start; the executor makes the one call itself with the values the
tree gives, runs a coroutine to its end, and ends as program_end ends; a
payload outside the form ends under 5 over PAYLOAD_REFUSED_TEXT and runs
nothing; a session's assignment sets the handler's slot. Backends are staged
for the executor (stage_backend); "runs nothing" is held by functions that
record their calls and by payloads that would leave a trace in builtins
were any of them evaluated. The executor runs over esr_local's emulation of
the state module; the whole securelock as its __main__ block over one order
(tests/securelock_main.py)."""
import builtins
import json
import sys
import warnings

import pytest

from tests.f_session_support import SRC, load_modules, stage_backend
from tests.securelock_main import ORDER_ID, run_main
from tests.test_payload_form import MANAGEMENT, NO_TEXT, OUTSIDE

ROOT = SRC.parents[5]
TEMPLATE_BACKEND = (ROOT / "ethernity_cloud_sdk_py" / "templates" / "src" / "serverless" / "backend.py").read_text(
    encoding="utf-8")
EXAMPLE_BACKEND = (ROOT / "examples" / "esr-counter" / "src" / "serverless" / "backend.py").read_text(
    encoding="utf-8")
REFUSED = "PAYLOAD_NOT_DEFINED: the payload is not one call of a backend function with literal arguments"
ESR = "0x" + "e5" * 20
CALLER = "0x" + "11" * 20
TRACE = "ECLD_FORM_TRACE"
# A backend whose functions record each call they get.
RECORDING = '''CALLS = []


def hello(msg="World"):
    CALLS.append(("hello", msg))
    return "Hello " + msg


def handler(data):
    CALLS.append(("handler", data))
    return data


def esr_increment(key="e2e-counter"):
    CALLS.append(("esr_increment", key))
    return {"n": 1}


def record(*args, **kwargs):
    CALLS.append((args, kwargs))
    return "recorded"
'''


def _executor(monkeypatch, directory, source, registry=ESR, state=True):
    """The securelock's modules loaded anew over a backend of `source`
    staged under `directory`, with ESR_CONTRACT_ADDRESS `registry` (none
    where None), and with esr_local's emulation of the state module
    installed where `state`."""
    stage_backend(monkeypatch, directory, source)
    if registry is None:
        monkeypatch.delenv("ESR_CONTRACT_ADDRESS", raising=False)
    else:
        monkeypatch.setenv("ESR_CONTRACT_ADDRESS", registry)
    mods = load_modules(monkeypatch)
    if state:
        mods["esr_local"].install(mods["ecld_state"], caller=CALLER, file_prefix=None)
    return mods


def _ran(mods, payload, input_data=""):
    code, text = mods["etny_exec"].execute_task_v3(payload, input_data)
    mods["ecld_state"].finish()
    return int(code), text


def _calls():
    return sys.modules["serverless.backend"].CALLS


@pytest.fixture
def fixed_nonces(monkeypatch):
    """The state's encryption with nonces of zeros, so that two runs over
    the same state give the same objects."""
    import Crypto.Random
    monkeypatch.setattr(Crypto.Random, "get_random_bytes", lambda n: bytes(n))


DOCUMENTED = [
    (TEMPLATE_BACKEND, 'hello("World")'), (TEMPLATE_BACKEND, 'hello("Env")'), (TEMPLATE_BACKEND, 'hello("x")'),
    (TEMPLATE_BACKEND, "hello('World!')"), (TEMPLATE_BACKEND, 'hello("Hello, Python World!")'),
    (EXAMPLE_BACKEND, "esr_selftest()"), (EXAMPLE_BACKEND, "esr_address()"), (EXAMPLE_BACKEND, "esr_increment()"),
    (EXAMPLE_BACKEND, "esr_increment('e2e-counter')"), (EXAMPLE_BACKEND, "esr_read('e2e-counter')"),
    (TEMPLATE_BACKEND, "esr_fetch('profile')"), (EXAMPLE_BACKEND, "ecld.fetch('k1', 'k2')"),
    (TEMPLATE_BACKEND, "ecld.result('done', keys=['profile'])"), (EXAMPLE_BACKEND, '___etny_result___("ok")'),
]


@pytest.mark.parametrize("source, payload", DOCUMENTED, ids=[p for _, p in DOCUMENTED])
def test_a_documented_payload_inside_the_form_runs_as_the_script_of_the_same_text_runs(
        monkeypatch, tmp_path, fixed_nonces, source, payload):
    formed = _ran(_executor(monkeypatch, tmp_path / "form", source), payload)
    script = _ran(_executor(monkeypatch, tmp_path / "script", source, registry=None), payload)
    assert formed == script and formed[0] == 0


def test_the_function_is_called_with_the_literal_values_and_nothing_of_the_payload_is_evaluated(
        monkeypatch, tmp_path):
    mods = _executor(monkeypatch, tmp_path, RECORDING)
    monkeypatch.setattr(mods["etny_exec"], "session_base_globals",
                        lambda: pytest.fail("a plain task's call is given no payload globals"))
    code_text = f"setattr(__import__('builtins'), '{TRACE}', 1)"
    assert _ran(mods, f'record(True, 1e3, -7, None, "{code_text}", [1, {{"a": False}}], k=ecld.input)',
                "the input")[0] == 0
    ((args, kwargs),) = _calls()
    assert [type(value) for value in args] == [bool, float, int, type(None), str, list]
    assert args == (True, 1000.0, -7, None, code_text, [1, {"a": False}]) and kwargs == {"k": "the input"}
    assert not hasattr(builtins, TRACE)


TRACES = [
    f'setattr(__import__("builtins"), "{TRACE}", 1)',
    f'hello(setattr(__import__("builtins"), "{TRACE}", 1))',
    f'ecld.result("x", setattr(__import__("builtins"), "{TRACE}", 1))',
    f'import builtins; builtins.{TRACE} = 1',
    "CALLS.append(1)",
    'hello("x"); hello("y")',
]


@pytest.mark.parametrize("payload", OUTSIDE + NO_TEXT + MANAGEMENT + TRACES, ids=repr)
def test_each_form_outside_the_grammar_ends_5_over_the_text_and_runs_nothing(monkeypatch, tmp_path, payload):
    mods = _executor(monkeypatch, tmp_path, RECORDING)
    assert _ran(mods, payload) == (5, REFUSED)
    assert _calls() == [] and not hasattr(builtins, TRACE)


# A backend that holds each way a name stays outside the table: a private
# name, imports, a name defined twice or bound again, a class, a lambda, a def
# inside an if, a name a for loop binds to another module's function.
OUTSIDE_THE_TABLE = '''import json
import os
from os.path import join
from .helpers import util

CALLS = []


def _private():
    CALLS.append("_private")


def twice():
    CALLS.append("twice")


def twice():
    CALLS.append("twice")


def hello(msg="World"):
    CALLS.append("hello")


def again():
    CALLS.append("again")


again = hello


def path():
    CALLS.append("path")


from os import path


class Klass:
    pass


lam = lambda: CALLS.append("lam")

if True:
    def inner():
        CALLS.append("inner")


def moved():
    CALLS.append("moved")


for moved in [util]:
    pass
'''
NAMES_OUTSIDE = ["_private()", '___etny_on_input___("x")', 'join("a")', 'json("x")', "twice()", "again()", "path()",
                 "Klass()", "lam()", "constructor()", "toString()", 'hasOwnProperty("a")', "__proto__()", "valueOf()",
                 "__class__()", '__import__("os")', 'eval("1")', 'exec("1")', 'open("f")', "inner()", "moved()",
                 "util()"]


@pytest.mark.parametrize("payload", NAMES_OUTSIDE)
def test_a_name_outside_the_table_ends_5_and_nothing_is_called(monkeypatch, tmp_path, payload):
    backend = stage_backend(monkeypatch, tmp_path, OUTSIDE_THE_TABLE)
    (backend.parent / "helpers.py").write_text("CALLS = []\n\n\ndef util():\n    CALLS.append('util')\n",
                                               encoding="utf-8")
    monkeypatch.setitem(sys.modules, "serverless.helpers", None)
    monkeypatch.delitem(sys.modules, "serverless.helpers")
    monkeypatch.setenv("ESR_CONTRACT_ADDRESS", ESR)
    mods = load_modules(monkeypatch)
    assert mods["etny_exec"].execute_task_v3(payload, "") == (5, REFUSED)
    assert _calls() == [] and sys.modules["serverless.helpers"].CALLS == []
    assert sorted(mods["etny_exec"]._backend_table()) == ["hello"]


ASYNC = '''import asyncio


async def later(x):
    await asyncio.sleep(0)
    return {"later": x}


def now(x):
    return {"later": x}


async def ends(x):
    await asyncio.sleep(0)
    import etny_exec
    etny_exec.ecld_result({"ended": x}, state=False)
'''


def test_an_async_def_s_coroutine_is_run_to_its_end(monkeypatch, tmp_path):
    mods = _executor(monkeypatch, tmp_path, ASYNC)
    assert _ran(mods, 'later("x")') == _ran(mods, 'now("x")')
    assert json.loads(_ran(mods, 'later("x")')[1])["data"] == '{"later": "x"}'
    code, text = _ran(mods, 'ecld.result(later("x"))')
    assert code == 0 and json.loads(text)["data"] == {"later": "x"}
    code, text = _ran(mods, '___etny_result___(later("x"))')
    assert code == 0 and json.loads(text)["data"] == {"later": "x"}
    code, text = _ran(mods, 'ends("x")')
    assert code == 0 and json.loads(text)["data"] == {"ended": "x"}


RAISING = '''class StateNonceError(RuntimeError):
    pass


class StateDeclaredError(RuntimeError):
    pass


class StateLimitError(RuntimeError):
    pass


class StateBoundError(RuntimeError):
    pass


def fails(kind):
    if kind == "exception":
        raise Exception("boom")
    if kind == "key":
        raise KeyError("k")
    raise {"nonce": StateNonceError, "declared": StateDeclaredError, "limit": StateLimitError,
           "bound": StateBoundError}[kind]("refused " + kind)


def takes_one(x):
    return x
'''


@pytest.mark.parametrize("payload, code, begins", [
    ('fails("exception")', 4, "BASE_EXCEPTION: Exception('boom')\nTraceback"),
    ('fails("key")', 2, "k"),
    ('fails("nonce")', 36, "refused nonce"),
    ('fails("declared")', 34, "refused declared"),
    ('fails("limit")', 38, "ESR_COMMIT_LIMIT_EXCEEDED: refused limit"),
    ('fails("bound")', 61, "refused bound"),
    ("takes_one(1, 2)", 4, "BASE_EXCEPTION: TypeError("),
    ("takes_one(y=1)", 4, "BASE_EXCEPTION: TypeError("),
])
def test_a_raised_error_ends_as_a_script_s_does(monkeypatch, tmp_path, payload, code, begins):
    mods = _executor(monkeypatch, tmp_path, RAISING)
    ended = _ran(mods, payload)
    assert (ended[0], ended[1][:len(begins)]) == (code, begins)


def test_the_runner_s_own_payloads_pass_and_a_key_that_holds_a_quote_ends_5(monkeypatch, tmp_path):
    mods = _executor(monkeypatch, tmp_path, TEMPLATE_BACKEND)
    code, text = _ran(mods, "esr_fetch('profile-7')")
    assert code == 0 and json.loads(text)["esr"] is not None
    code, text = _ran(mods, '___etny_result___("Hello, Python World!")')
    assert code == 0 and json.loads(text)["data"] == "Hello, Python World!"
    assert _ran(mods, "esr_fetch('a'b')") == (5, REFUSED)


# ------------------------------------------------------------------ the whole securelock

PAYLOAD_MARK = "zq9PAYLOADsecret"


def test_a_refused_payload_is_logged_without_its_text_and_without_the_parser_s_message(monkeypatch, capsys, tmp_path):
    unparsed = f'hello("{PAYLOAD_MARK}"'
    with pytest.raises(SyntaxError) as parser:
        compile(unparsed, "<payload>", "exec")
    run = run_main(monkeypatch, capsys, tmp_path, unparsed, "", environment={"ESR_CONTRACT_ADDRESS": ESR},
                   backend=RECORDING)
    assert (run.code, run.result) == ("5", REFUSED)
    assert PAYLOAD_MARK not in run.text and parser.value.msg not in run.text
    assert [m for m in run.messages if m.startswith("payload refused")] == [
        "payload refused: it is not of the form a dApp that keeps saved state takes"]


def test_an_escape_python_does_not_know_writes_no_line_and_raises_no_warning(monkeypatch, capsys, tmp_path):
    with warnings.catch_warnings(record=True) as raised:
        warnings.simplefilter("always")
        run = run_main(monkeypatch, capsys, tmp_path, "hello('\\d')", "", environment={"ESR_CONTRACT_ADDRESS": ESR},
                       backend=RECORDING)
    assert run.code == "0" and json.loads(run.result)["data"] == "Hello \\d"
    assert [str(w.message) for w in raised] == [] and "escape" not in run.text


SESSION = {"order_id": ORDER_ID, "close_after_seconds": 1, "max_messages": 8}
SESSION_BACKEND = '''CALLS = []


def handler(data):
    CALLS.append(data)
    return "answer to " + data


async def later(data):
    return {"later": data}
'''
CODE_INPUT = f"__import__('builtins').{TRACE} = 1"


@pytest.mark.parametrize("payload", ["ecld.on_input = handler", "___etny_on_input___ = handler"])
def test_a_session_s_assignment_sets_the_handler_and_each_input_is_answered_by_the_backend_s_function(
        monkeypatch, capsys, tmp_path, payload):
    run = run_main(monkeypatch, capsys, tmp_path, payload, "", session=SESSION, inputs=["q", CODE_INPUT],
                   environment={"ESR_CONTRACT_ADDRESS": ESR}, backend=SESSION_BACKEND)
    assert json.loads(run.opened("session.ready")) == {"ready": True, "handler": True}
    outputs = [json.loads(run.opened(f"session.output.{n}")) for n in (0, 1)]
    assert [(o["ack"], o["code"], o["data"]) for o in outputs] == [(0, 0, "answer to q"),
                                                                    (1, 0, f"answer to {CODE_INPUT}")]
    assert _calls() == ["q", CODE_INPUT] and not hasattr(builtins, TRACE)
    assert run.code == "0" and json.loads(run.result)["processed"] == 2


def test_an_async_def_handler_s_answer_is_its_coroutine_s_value(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.on_input = later", "", session=SESSION, inputs=["q"],
                   environment={"ESR_CONTRACT_ADDRESS": ESR}, backend=SESSION_BACKEND)
    output = json.loads(run.opened("session.output.0"))
    assert (output["code"], output["data"]) == (0, '{"later": "q"}')


def test_a_session_payload_that_writes_its_handler_ends_the_first_run_5_with_no_ready(monkeypatch, capsys, tmp_path):
    payload = f"def h(data):\n    return data\nsetattr(__import__('builtins'), '{TRACE}', 1)\necld.on_input = h\n"
    run = run_main(monkeypatch, capsys, tmp_path, payload, "", session=SESSION, inputs=["q"],
                   environment={"ESR_CONTRACT_ADDRESS": ESR}, backend=SESSION_BACKEND)
    assert (run.code, run.result) == ("5", REFUSED)
    names = [name for name, _, taken in run.store.puts if taken]
    assert "session.ready" not in names and "run.started" in names
    assert _calls() == [] and not hasattr(builtins, TRACE)


def _asked_then(change):
    seen = {}

    def before_start(mods):
        seen["mods"] = mods
        seen["answer"] = mods["etny_exec"].named_state_registry()
        change()
    return before_start, seen


SCRIPT = 'record_program_start()\nhello("x")\n'


def test_on_a_start_that_names_a_state_registry_a_script_ends_5_after_the_mark(monkeypatch, capsys, tmp_path):
    before_start, seen = _asked_then(lambda: None)
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", environment={"ESR_CONTRACT_ADDRESS": ESR},
                   backend=RECORDING, before_start=before_start)
    assert run.back("run.started")[1] == 0, "the mark is the first back object"
    assert (run.code, run.result) == ("5", REFUSED) and run.back("result.trustedzone")[1] == 1
    assert seen["mods"]["ecld_state"].configured() and run.program_starts == [] and _calls() == []


def test_the_form_follows_the_first_answer_in_both_directions(monkeypatch, capsys, tmp_path):
    before_start, seen = _asked_then(lambda: monkeypatch.delenv("ESR_CONTRACT_ADDRESS"))
    run = run_main(monkeypatch, capsys, tmp_path / "named", SCRIPT, "", environment={"ESR_CONTRACT_ADDRESS": ESR},
                   backend=RECORDING, before_start=before_start)
    assert seen["answer"] == ESR and (run.code, run.result) == ("5", REFUSED) and _calls() == []
    before_start, seen = _asked_then(lambda: monkeypatch.setenv("ESR_CONTRACT_ADDRESS", ESR))
    (tmp_path / "unnamed").mkdir()
    run = run_main(monkeypatch, capsys, tmp_path / "unnamed", SCRIPT, "", backend=RECORDING, before_start=before_start)
    assert seen["answer"] == "" and run.code == "0" and run.program_starts and _calls() == [("hello", "x")]


def test_a_start_that_names_a_value_that_is_no_address_enforces_the_form_with_no_state_module_configured(
        monkeypatch, capsys, tmp_path):
    before_start, seen = _asked_then(lambda: None)
    run = run_main(monkeypatch, capsys, tmp_path, SCRIPT, "", environment={"ESR_CONTRACT_ADDRESS": "not-an-address"},
                   backend=RECORDING, before_start=before_start)
    assert (run.code, run.result) == ("5", REFUSED) and _calls() == []
    assert not seen["mods"]["ecld_state"].configured()
    assert "ESR_STATE_ERROR: could not configure StateRegistry: ValueError" in run.messages
    assert run.namespace["app"].private_key_pem is None
