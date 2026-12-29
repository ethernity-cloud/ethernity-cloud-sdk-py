"""ecld-run's storage: a Kubo RPC API the caller names with --ipfs, handed
to the runner ending in /api/v0 and carrying --ipfs-token / ECLD_IPFS_TOKEN
as its Authorization header; without --ipfs nothing is sent, and no public
intake is ever called. No chain and no network: the runner is replaced."""
import pytest

from ethernity_cloud_sdk_py.commands import run
from tests.test_run_task import rows_table

KEY = "0x" + "44" * 32
API = "http://127.0.0.1:5001/api/v0"


class _Runner:
    """Records the storage calls and answers run() with a SUCCESS result."""
    calls = []
    order_id = 7
    do_request_id = 9

    def __init__(self, network_name, network_type):
        _Runner.calls.append(("init",))

    def set_log_level(self, level):
        pass

    def set_private_key(self, key):
        pass

    def set_public_intake(self, *args, **kwargs):
        _Runner.calls.append(("intake",))

    def set_storage_ipfs(self, url, token=""):
        _Runner.calls.append(("ipfs", url, token))

    def connect(self):
        pass

    def quote_task(self, resources, securelock, trustedzone=None):
        return {"price_per_cu_hour_wei": 4, "bid_wei": 5, "lowest_bid_wei": None, "escrow_wei": 9, "parts": {},
                "serving_gas": 0}

    def run(self, *args, **kwargs):
        pass

    def is_running(self):
        return False

    def get_state(self):
        return {"status": "SUCCESS", "progress": "done"}

    def get_result(self):
        return {"value": "ok", "result_task_code": "SUCCESS", "result_task_code_int": 0}


@pytest.fixture
def ecld_run(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ECLD_PRIVATE_KEY", KEY)
    monkeypatch.delenv("ECLD_IPFS_TOKEN", raising=False)
    monkeypatch.setattr("ethernity_cloud_runner_py.runner.EthernityCloudRunner", _Runner)
    monkeypatch.setattr("ethernity_cloud_runner_py.runner.network_entry", rows_table, raising=False)
    # The signal handlers are the process's; test_run_task.py checks that
    # main installs them.
    monkeypatch.setattr(run, "exit_on_interrupt", lambda: None)
    _Runner.calls = []
    return lambda *argv: run.main(["--network", "BLOXBERG_TESTNET", "--securelock", "demo", *argv, "hello()"])


@pytest.mark.parametrize("argv", [(), ("--ipfs", ""), ("--ipfs", "  "), ("--ipfs-token", "writer-token")])
def test_without_an_ipfs_api_ecld_run_ends_before_anything_is_sent(ecld_run, argv, capsys):
    with pytest.raises(SystemExit) as raised:
        ecld_run(*argv)
    assert raised.value.code == 2
    assert "a request's files go to an IPFS API you name" in capsys.readouterr().err
    assert _Runner.calls == []


def test_an_ipfs_api_takes_the_token_flag_as_its_header(ecld_run):
    assert ecld_run("--ipfs", "http://127.0.0.1:5001", "--ipfs-token", "writer-token") == 0
    assert _Runner.calls == [("init",), ("ipfs", API, "writer-token")]


def test_the_token_defaults_to_the_environment(ecld_run, monkeypatch):
    monkeypatch.setenv("ECLD_IPFS_TOKEN", "env-token")
    assert ecld_run("--ipfs", "http://127.0.0.1:5001") == 0
    assert _Runner.calls == [("init",), ("ipfs", API, "env-token")]


def test_an_own_node_needs_no_token(ecld_run):
    assert ecld_run("--ipfs", "http://127.0.0.1:5001") == 0
    assert _Runner.calls == [("init",), ("ipfs", API, "")]


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:5001",
    "http://127.0.0.1:5001/",
    "http://127.0.0.1:5001/api/v0",
    "http://127.0.0.1:5001/api/v0/",
])
def test_the_runner_is_handed_the_rpc_api_path(ecld_run, url):
    """The runner posts to <url>/add and <url>/cat: the URL it gets ends in
    /api/v0 whether the flag named the node or its API."""
    assert ecld_run("--ipfs", url) == 0
    assert _Runner.calls == [("init",), ("ipfs", API, "")]
