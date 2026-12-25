"""The template's task (templates/src/ethernity_task.py) sends its request
as ecld-run does: its files go to the IPFS API its environment names
(IPFS_API, IPFS_TOKEN) and to no public intake, without one nothing is sent;
the resources are the flat four and the execution of its EXEC_* variables,
the bid the runner's quote_task's, and a quote that fails ends the task
saying once that nothing was sent; its progress is read from the runner's
state. No chain and no network: the runner is replaced, and no .env file is
read."""
import importlib.util
import os
from pathlib import Path

import pytest

from ethernity_cloud_sdk_py.commands import execution

TEMPLATE = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py" / "templates" / "src" / "ethernity_task.py"
QUOTE = {"price_per_cu_hour_wei": 4, "bid_wei": 5, "lowest_bid_wei": None, "escrow_wei": 9, "parts": {},
         "serving_gas": 0}


class _Runner:
    calls = []
    states = []
    quote_error = None

    def __init__(self, network_name, network_type):
        _Runner.calls.append(("init", network_name, network_type))

    def set_log_level(self, level):
        pass

    def set_private_key(self, key):
        _Runner.calls.append(("key", key))

    def set_public_intake(self, *args, **kwargs):
        _Runner.calls.append(("intake",))

    def set_storage_ipfs(self, url, token=""):
        _Runner.calls.append(("ipfs", url, token))

    def connect(self):
        _Runner.calls.append(("connect",))

    def quote_task(self, resources, securelock, trustedzone=None):
        _Runner.calls.append(("quote", dict(resources), securelock, trustedzone))
        if _Runner.quote_error is not None:
            raise _Runner.quote_error
        return dict(QUOTE)

    def run(self, resources, securelock, version, code, node, trustedzone):
        _Runner.calls.append(("run", resources, securelock, version, code, node, trustedzone))

    def is_running(self):
        return len(_Runner.states) > 1

    def get_state(self):
        return _Runner.states.pop(0) if len(_Runner.states) > 1 else _Runner.states[0]

    def get_result(self):
        return {"value": "Hello, World!"}


class _Keys:
    def __init__(self, password):
        pass

    def decrypt_private_key(self, encrypted):
        return "0x" + "11" * 32


@pytest.fixture
def task(monkeypatch):
    spec = importlib.util.spec_from_file_location("ecld_template_task", TEMPLATE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "load_dotenv", lambda **kwargs: None)
    monkeypatch.setattr(module, "EthernityCloudRunner", _Runner)
    monkeypatch.setattr(module, "PrivateKeyManager", _Keys)
    monkeypatch.setattr(module.getpass, "getpass", lambda prompt="": "pw")
    monkeypatch.setattr(module.time, "sleep", lambda seconds: None)
    for name in list(os.environ):
        if name.startswith("EXEC_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("ENC_PRIVATE_KEY", "encrypted")
    monkeypatch.setenv("NETWORK_NAME", "BLOXBERG")
    monkeypatch.setenv("NETWORK_TYPE", "TESTNET")
    monkeypatch.setenv("PROJECT_NAME", "demo")
    monkeypatch.setenv("TRUSTED_ZONE_IMAGE", "etny-pynithy-testnet-pox20")
    monkeypatch.delenv("IPFS_TOKEN", raising=False)
    _Runner.calls = []
    _Runner.quote_error = None
    _Runner.states = [{"status": "RUNNING", "progress": "INIT"}, {"status": "RUNNING", "progress": "ORDER_PLACED"},
                      {"status": "SUCCESS", "progress": "FINISHED", "last_error": None,
                       "processed_events": [], "remaining_events": []}]
    return module


def test_without_ipfs_api_nothing_is_sent(task, monkeypatch):
    monkeypatch.delenv("IPFS_API", raising=False)
    with pytest.raises(SystemExit) as raised:
        task.execute_task("hello('World')")
    assert raised.value.code == task.NO_IPFS_API
    assert _Runner.calls == []


def test_without_an_encrypted_key_nothing_is_sent(task, monkeypatch):
    monkeypatch.setenv("IPFS_API", "http://127.0.0.1:5001")
    monkeypatch.delenv("ENC_PRIVATE_KEY")
    with pytest.raises(SystemExit) as raised:
        task.execute_task("hello('World')")
    assert "src/.env holds no ENC_PRIVATE_KEY" in raised.value.code
    assert _Runner.calls == []


def test_the_task_sends_through_its_ipfs_api_with_the_quoted_bid(task, monkeypatch, capsys):
    monkeypatch.setenv("IPFS_API", "http://127.0.0.1:5001")
    monkeypatch.setenv("IPFS_TOKEN", "writer-token")
    monkeypatch.setenv("EXEC_DURATION_HOURS", "2")
    task.execute_task("hello('World')")
    names = [call[0] for call in _Runner.calls]
    assert names == ["init", "key", "ipfs", "connect", "quote", "run"]
    assert ("ipfs", "http://127.0.0.1:5001/api/v0", "writer-token") in _Runner.calls
    run_call = _Runner.calls[-1]
    resources = run_call[1]
    assert resources == {"cpu": 1, "memory": 1, "storage": 10, "bandwidth": 1,
                         "execution": execution.validate({"durationHours": 2}), "max_price_per_cu_hour_wei": 5}
    assert run_call[2:] == ("demo", "v3", "hello('World')", "", "etny-pynithy-testnet-pox20")
    out = capsys.readouterr().out
    assert "[INIT] RUNNING" in out and "[ORDER_PLACED] RUNNING" in out
    assert "escrow    : 9 wei" in out and out.rstrip().endswith("Hello, World!")


@pytest.mark.parametrize("refusal, text", [
    ('resources holds "taskPrice", which this release does not read. Nothing was sent.',
     'the quote failed: resources holds "taskPrice", which this release does not read. Nothing was sent.'),
    ("the read failed", "the quote failed: the read failed. Nothing was sent."),
], ids=["a refusal that says it", "a failure"])
def test_a_quote_s_refusal_ends_the_task_saying_once_that_nothing_was_sent(task, monkeypatch, refusal, text):
    monkeypatch.setenv("IPFS_API", "http://127.0.0.1:5001")
    _Runner.quote_error = RuntimeError(refusal)
    with pytest.raises(SystemExit) as raised:
        task.execute_task("hello('World')")
    assert raised.value.code == text
    assert [call[0] for call in _Runner.calls] == ["init", "key", "ipfs", "connect", "quote"]
