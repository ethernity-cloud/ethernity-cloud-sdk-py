"""A program's end at the securelock (pox-smart-contract-litvm spec
handover.json objects.plaintexts.result and code, session-commits.json
envelope.rules, output-seal.json writer.envelope, at SOURCE_COMMIT): one
function of etny_exec, program_end, turns the end of a task, of a session's
first run and of a step into a code and a text. A result is what
ecld_result makes alone, ProgramResult, a class of its own; every other exit
and error is the program's failure under its class's code with its own
text, in a task and in a step alike; in a handler ecld.result(x) answers
what return x answers; NaN and the infinities are null; a text leaves as
UTF-8 with a lone surrogate as a backslash, u and four lower-case hex
digits, and a value that is no text as its str(); esr_fetch raises what its
reads raise. The template runs as its __main__ block over one order
(securelock_main), a build that signs its own certificate where the payload
is a script (build_road, which runs one there alone), and the session
executor over FakeApp."""
import json
from types import SimpleNamespace

import pytest

from tests.f_session_support import StateEnv, load_modules, session_env
from tests.securelock_main import CHALLENGE, ORDER_ID, run_main


def _raise(error):
    raise error


def _no_constant(name):
    raise ValueError(f"{name} is no JSON number")


def _strict(text):
    """`text` read as one JSON text (RFC 8259): NaN and the infinities
    refused."""
    return json.loads(text, parse_constant=_no_constant)


# The ends of a plain task's program, each as (the payload, its code, how its
# result begins).
ENDS = {
    "sys.exit of a text that begins with 0": ('import sys\nsys.exit("0 rows")\n', "1",
                                              "SYSTEM_ERROR: SystemExit('0 rows')\nTraceback"),
    "sys.exit of a text that begins with 7": ('import sys\nsys.exit("7 rows")\n', "1",
                                              "SYSTEM_ERROR: SystemExit('7 rows')\nTraceback"),
    "sys.exit of another text": ('import sys\nsys.exit("no such customer")\n', "1",
                                 "SYSTEM_ERROR: SystemExit('no such customer')\nTraceback"),
    "sys.exit of nothing": ("import sys\nsys.exit()\n", "1", "SYSTEM_ERROR: SystemExit()\nTraceback"),
    "quit of a code and a text": ("quit([0, 'chosen'])\n", "1", "SYSTEM_ERROR: SystemExit([0, 'chosen'])\nTraceback"),
    "quit of another code": ("quit([7, 'chosen'])\n", "1", "SYSTEM_ERROR: SystemExit([7, 'chosen'])\nTraceback"),
    "a KeyError of no key": ("raise KeyError\n", "2", "KeyError()"),
    "a KeyError of a key": ("raise KeyError('k')\n", "2", "k"),
    "a SyntaxWarning": ("raise SyntaxWarning('w')\n", "3", "w"),
    "an Exception of hex digits": ('raise Exception("00ff")\n', "4", "BASE_EXCEPTION: Exception('00ff')\nTraceback"),
    "an Exception of a code and a text": ('raise Exception([0, "chosen"])\n', "4",
                                          "BASE_EXCEPTION: Exception([0, 'chosen'])\nTraceback"),
    "a ValueError of bytes": ('raise ValueError(b"\\x00abc")\n', "4",
                              "BASE_EXCEPTION: ValueError(b'\\x00abc')\nTraceback"),
    "a BaseException of its own": ("class Stop(BaseException):\n    pass\nraise Stop('now')\n", "4",
                                   "BASE_EXCEPTION: Stop('now')\nTraceback"),
    "a payload that does not parse": ("ecld.result(\n", "4", "BASE_EXCEPTION: SyntaxError("),
}


@pytest.mark.parametrize("case", sorted(ENDS))
def test_every_end_of_a_task_but_ecld_result_s_is_the_program_s_failure(monkeypatch, capsys, tmp_path, case):
    payload, code, begins = ENDS[case]
    run = run_main(monkeypatch, capsys, tmp_path, payload, "", self_signing=True)
    assert (run.code, run.result[:len(begins)]) == (code, begins)
    assert run.back("result.trustedzone")[1] == 1 and run.exit_code is None


def test_a_result_is_what_ecld_result_makes(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result({'rows': 7})\n", "")
    envelope = _strict(run.result)
    assert run.code == "0" and (envelope["ecld"], envelope["type"], envelope["data"]) == (1, "json", {"rows": 7})
    assert (envelope["order_id"], envelope["challenge"]) == (ORDER_ID, CHALLENGE)


def test_the_task_s_binding_is_attached_to_a_result_alone(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "raise KeyError('{\"ecld\":1}')\n", "", self_signing=True)
    assert (run.code, run.result) == ("2", '{"ecld":1}')


@pytest.mark.parametrize("data, expected", [
    ("float('nan')", None), ("float('inf')", None), ("-float('inf')", None),
    ("{'mean': float('nan'), 'n': [1.5, float('-inf')]}", {"mean": None, "n": [1.5, None]}),
    ("(1, float('nan'))", [1, None]),
])
def test_nan_and_the_infinities_are_null_in_a_result(monkeypatch, capsys, tmp_path, data, expected):
    run = run_main(monkeypatch, capsys, tmp_path, f"ecld.result({data})\n", "", self_signing=True)
    assert run.code == "0" and _strict(run.result)["data"] == expected


def test_a_text_with_a_lone_surrogate_leaves_as_its_backslash_escape(monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, 'raise KeyError("caf\\udce9")\n', "", self_signing=True)
    assert (run.code, run.result) == ("2", "caf\\udce9")
    for payload in ('raise ValueError("caf\\udce9")\n', 'ecld.result("caf\\udce9")\n'):
        run = run_main(monkeypatch, capsys, tmp_path, payload, "", self_signing=True)
        assert "\\udce9" in run.result and "\udce9" not in run.result


def test_a_step_s_answer_with_a_lone_surrogate_leaves_as_its_escape(monkeypatch, capsys, tmp_path):
    session = {"order_id": ORDER_ID, "close_after_seconds": 1, "max_messages": 8}
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.on_input = lambda data: 'caf\\udce9'\n", "",
                   session=session, inputs=["q"], self_signing=True)
    output = run.opened("session.output.0")
    assert "\\udce9" in output and json.loads(output)["data"] == "caf\udce9" and run.code == "0"


def test_text_bytes_writes_utf8_with_each_lone_surrogate_as_its_escape(monkeypatch):
    etny_exec = load_modules(monkeypatch)["etny_exec"]
    assert etny_exec.text_bytes("caf\u00e9 \udce9\ud800") == "caf\u00e9 \\udce9\\ud800".encode("utf-8")
    assert etny_exec.text_bytes(7) == b"7" and etny_exec.text_bytes("") == b""


def test_a_result_of_a_value_that_is_no_json_is_its_str(monkeypatch, capsys, tmp_path):
    payload = "class Thing:\n    def __str__(self):\n        return 'a thing'\necld.result(Thing())\n"
    run = run_main(monkeypatch, capsys, tmp_path, payload, "", self_signing=True)
    assert run.code == "0" and _strict(run.result)["data"] == "a thing"


def test_a_system_error_while_a_result_unwinds_leaves_the_result(monkeypatch, capsys, tmp_path):
    payload = "try:\n    ecld.result('kept')\nexcept BaseException:\n    raise SystemError('native fault')\n"
    run = run_main(monkeypatch, capsys, tmp_path, payload, "", self_signing=True)
    assert run.code == "0" and _strict(run.result)["data"] == "kept"
    run = run_main(monkeypatch, capsys, tmp_path, "raise SystemError('native fault')\n", "", self_signing=True)
    assert run.code == "1" and run.result.startswith("SYSTEM_ERROR: SystemError('native fault')\nTraceback")


def test_program_end_is_the_one_function_of_a_task_a_first_run_and_a_step(monkeypatch):
    m = load_modules(monkeypatch)
    etny_exec = m["etny_exec"]
    assert etny_exec.program_end(lambda: etny_exec.ecld_result("x", state=False))[0] == 0
    assert etny_exec.program_end(lambda: 7, step=True) == (0, "7")
    assert etny_exec.program_end(lambda: etny_exec.ecld_result({"a": 1}, state=False), step=True) == (0, '{"a": 1}')
    assert etny_exec.program_end(lambda: _raise(SystemExit([0, "x"])))[0] == 1
    with open(m["etny_session_exec"].__file__, encoding="utf-8") as source:
        text = source.read()
    assert "etny_exec.program_end(lambda: handler(data), step=True)" in text
    assert "etny_exec.execute_task_v3(" in text and "etny_exec.Exec(" not in text


# ------------------------------------------------------------------ a step

HANDLERS = {
    "a return": ("ecld.on_input = lambda data: {'got': data}\n", 0, '{"got": "q"}'),
    "ecld.result": ("def h(data):\n    ecld.result({'got': data})\necld.on_input = h\n", 0, '{"got": "q"}'),
    "a return of a text": ("ecld.on_input = lambda data: 'got ' + data\n", 0, "got q"),
    "ecld.result of a text": ("def h(data):\n    ecld.result('got ' + data)\necld.on_input = h\n", 0, "got q"),
    "a return of nothing": ("ecld.on_input = lambda data: None\n", 0, ""),
    "a return of NaN": ("ecld.on_input = lambda data: {'v': float('nan')}\n", 0, '{"v": null}'),
    "sys.exit": ("import sys\ndef h(data):\n    sys.exit('bye ' + data)\necld.on_input = h\n", 1,
                 "SYSTEM_ERROR: SystemExit('bye q')\nTraceback"),
    "a KeyError": ("def h(data):\n    raise KeyError(data)\necld.on_input = h\n", 2, "q"),
    "a ValueError": ("def h(data):\n    raise ValueError(data)\necld.on_input = h\n", 4,
                     "BASE_EXCEPTION: ValueError('q')\nTraceback"),
    "a BaseException of its own": ("class Stop(BaseException):\n    pass\ndef h(data):\n    raise Stop(data)\n"
                                   "ecld.on_input = h\n", 4, "BASE_EXCEPTION: Stop('q')\nTraceback"),
    "a nonce refused": ("class StateNonceError(RuntimeError):\n    pass\ndef h(data):\n"
                        "    raise StateNonceError('the next is 6')\necld.on_input = h\n", 36, "the next is 6"),
    "the commits' limit": ("class StateLimitError(RuntimeError):\n    pass\ndef h(data):\n"
                           "    raise StateLimitError('256')\necld.on_input = h\n", 38,
                           "ESR_COMMIT_LIMIT_EXCEEDED: 256"),
    "the declared counts": ("class StateDeclaredError(RuntimeError):\n    pass\ndef h(data):\n"
                            "    raise StateDeclaredError('declared')\necld.on_input = h\n", 34, "declared"),
    "the envelope's bound": ("class StateBoundError(RuntimeError):\n    pass\ndef h(data):\n"
                             "    raise StateBoundError('too large')\necld.on_input = h\n", 61, "too large"),
    "a save refused once the registry closed": ("class StatePermissionError(RuntimeError):\n    pass\ndef h(data):\n"
                                                "    raise StatePermissionError('closed')\necld.on_input = h\n", 4,
                                                "BASE_EXCEPTION: StatePermissionError('closed')\nTraceback"),
    "a nested save": ("class StateNestedError(RuntimeError):\n    pass\ndef h(data):\n"
                      "    raise StateNestedError('nested')\necld.on_input = h\n", 4,
                      "BASE_EXCEPTION: StateNestedError('nested')\nTraceback"),
}


@pytest.mark.parametrize("case", sorted(HANDLERS))
def test_a_step_ends_as_a_task_of_the_same_program_would(monkeypatch, case):
    payload, code, begins = HANDLERS[case]
    env = session_env(monkeypatch)
    app = env.app(payload=payload)
    session = env.exec_mod.SecureLockSession(app, env.config())
    assert session._initial_run() is None
    answer = session._handle(0, "q")
    assert (answer[0], answer[1][:len(begins)]) == (code, begins)


def test_a_session_s_first_run_ends_as_a_task_s(monkeypatch):
    env = session_env(monkeypatch)
    monkeypatch.setenv("ESR_CONTRACT_ADDRESS", "")
    app = env.app(payload="ecld.on_input = lambda data: data\n")
    code, text = env.exec_mod.SecureLockSession(app, env.config()).run()
    assert code == 32 and text.startswith("ENCLAVE CONFIG ERROR: required value(s) empty inside the enclave: "
                                          "ESR_CONTRACT_ADDRESS")
    monkeypatch.delenv("ESR_CONTRACT_ADDRESS")
    monkeypatch.setattr(env.exec_mod.etny_exec, "_backend_import_error", "ModuleNotFoundError: No module named 'x'")
    app = env.app(payload="ecld.on_input = lambda data: data\n")
    code, text = env.exec_mod.SecureLockSession(app, env.config()).run()
    assert code == 28 and text.startswith("BACKEND IMPORT ERROR: ModuleNotFoundError")


# ------------------------------------------------------------------ esr_fetch

def test_esr_fetch_raises_what_its_reads_raise_and_ecld_result_s_attachment_stays_best_effort(monkeypatch):
    env = StateEnv(monkeypatch)
    etny_exec = env.etny_exec
    env.run().commit("profile", lambda s: {"n": 1})
    env.run(caller="0x" + "22" * 20)
    code, text = etny_exec.execute_task_v3("esr_fetch('profile')", "")
    assert code == 4 and text.startswith("BASE_EXCEPTION: StatePermissionError(")
    broken = SimpleNamespace(to_checksum_address=lambda address: address, eth=SimpleNamespace(
        contract=lambda **kwargs: _raise(ConnectionError("the RPC did not answer"))))
    env.run(web3=broken)
    code, text = etny_exec.execute_task_v3("esr_fetch('profile')", "")
    assert code == 4 and text.startswith("BASE_EXCEPTION: ConnectionError('the RPC did not answer')")
    code, text = etny_exec.execute_task_v3("ecld.result('done', keys=['profile'])", "")
    assert code == 0 and _strict(text)["esr"] is None
    env.run()
    code, text = etny_exec.execute_task_v3("esr_fetch('profile')", "")
    assert code == 0 and [entry["state"] for entry in _strict(text)["esr"]["entries"]] == [{"n": 1}]
