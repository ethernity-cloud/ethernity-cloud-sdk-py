"""ecld-run's request: --input / --input-text reach the runner as the task's
input dataset, a task the enclave reports with a non-zero task code prints
its error report and exits 1, and the resources reach the runner as the
flat cpu, memory, storage and bandwidth, the execution object nested (the
EXECUTION block of .config.json, the EXEC_* variables over it, the flags
over both) and the runner's settings each flag gives, under the runner's
names. Without --bid-wei the bid is the runner's quote_task's, printed with
the price and the escrow before the request, and a quote that fails says
once that nothing was sent; a name of no network of this release and a
network whose row holds no PoX end ecld-run before a key is asked for, and so
do a loaded runner whose class lacks a call a task's run makes, with status
2, and one that does not import, with status 1; with --json the standard
output holds the result's JSON alone; --timeout has no default. On a project
that keeps saved state the payload of the project's own securelock is held
to the form of the securelock's payload_form before a key is asked for and
ends ecld-run with status 2 outside it. No chain and no network: the runner
is replaced, and the runner's session module with it (_Session, the stand-in
handle tests/test_run_session.py drives)."""
import json
import logging
import sys
import types

import pytest

from ethernity_cloud_sdk_py.commands import execution, pox_check, run
from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from tests.litvm_checkout import litvm_checkout, not_held, shown_at, spec_json

KEY = "0x" + "44" * 32
IPFS = "http://127.0.0.1:5001"
QUOTE = {"price_per_cu_hour_wei": 4000000000000000000, "bid_wei": 5000000000000000000, "lowest_bid_wei": None,
         "escrow_wei": 23400000000000000000, "parts": {}, "serving_gas": 0}


class _Refused(Exception):
    """An error that carries a reason, as the runner's SessionError does."""

    def __init__(self, message, reason=None):
        super().__init__(message)
        self.reason = reason


# The levels each word of set_log_level sets on the runner's logger: the
# runner's ECLog figures, and the logging module's own.
ECLOG_LEVELS = {"ERROR": 1, "WARNING": 2, "INFO": 3, "DEBUG": 4}


def _output(position, ack, data, **over):
    """An output of the runner's handle: row `position` answering input row
    `ack`, of status ok."""
    return dict({"position": position, "ack": ack, "row_ack": str(ack), "status": "ok", "code": 0, "name": None,
                 "cid": "bafkrei" + "a" * 52, "data": data, "block": 100 + position, "why": None}, **over)


SUMMARY = {"order_id": 7, "success": True, "result_task_code": "SUCCESS", "result_task_code_int": 0,
           "value": "session done", "unanswered": [], "fold_matches": True}
STATUS = {"order_id": 7, "running": False, "session_status": 3, "terminated": False, "remaining_seconds": 0,
          "admitted": 6, "inputs": 3, "outputs": 2, "unanswered": [], "outputs_given": 2}


class _Session:
    """The stand-in handle of a session: records each call in _Runner.calls
    and answers what `plan` gives: "answers", per wait_output, an output's
    members over an answer of status ok, or None; "polls", {index: outputs}
    a poll_outputs adds; "remaining", "status", "summary"; "raise", {call:
    an error, or a list of errors and None, one a call}; "log", {call:
    [(level, message)]} the runner's logger takes inside the call;
    "handles", what handles() answers; "order", the order of the handle
    attach_session answers, in the place of the one named."""
    plan = {}

    def __init__(self, order_id=7, request_id=9):
        self.order_id = order_id
        self.request_id = request_id
        self._counts = {}
        self._given = []

    def _call(self, name, *args):
        count = self._counts.get(name, 0)
        self._counts[name] = count + 1
        _Runner.calls.append((name, *args))
        for level, message in _Session.plan.get("log", {}).get(name, []):
            _Runner.last.logger.log(level, message)
        fault = _Session.plan.get("raise", {}).get(name)
        if isinstance(fault, list):
            fault = fault[count] if count < len(fault) else None
        if fault is not None:
            raise fault
        return count

    def send_input(self, data):
        count = self._call("send_input", data)
        return {"order_id": self.order_id, "position": 10 + count}

    def remaining_seconds(self):
        self._call("remaining_seconds")
        return _Session.plan.get("remaining", 4000)

    def wait_output(self, handle, timeout=300):
        count = self._call("wait_output", handle, timeout)
        answers = _Session.plan.get("answers", [])
        over = answers[count] if count < len(answers) else {}
        if over is None:
            return None
        answer = _output(20 + count, handle["position"], f"answer {count + 1}", **over)
        self._given.append(answer)
        return answer

    def poll_outputs(self):
        count = self._call("poll_outputs")
        fresh = self._given + list(_Session.plan.get("polls", {}).get(count, []))
        self._given = []
        return fresh

    def get_status(self):
        self._call("get_status")
        return dict(_Session.plan.get("status", STATUS))

    def close(self, wait=True):
        self._call("close", wait)
        return _Session.plan.get("summary", SUMMARY)

    def terminate(self, wait=True):
        self._call("terminate", wait)
        return _Session.plan.get("summary", SUMMARY)

    def handles(self):
        self._call("handles")
        return [dict(handle) for handle in _Session.plan.get("handles", [])]


def _session_module(handle_class=_Session):
    """A module under the name of the runner's session module whose
    EthernityCloudSession is `handle_class`."""
    module = types.ModuleType("ethernity_cloud_runner_py.session")
    module.EthernityCloudSession = handle_class
    return module


class _Runner:
    """Records the calls made and answers with the configured outcome: the
    state, the result, the quote, and the passes of is_running() that answer
    true; run_session answers a _Session, after setting the ids "ids" of
    _Session.plan gives and raising its "raise" of run_session;
    attach_session, whose `approve` a call gives by name, answers a _Session
    of the plan's "order", else of the order named, and list_sessions the
    plan's "sessions", each unless the plan's "raise" names it. Its logger
    passes every record; set_log_level records the word and, by `levels`,
    sets no level, the ECLog figure of the word ("ecl") or the logging
    module's level of that name ("logging")."""
    calls = []
    run_args = None
    run_kwargs = None
    state = None
    result = None
    quote = QUOTE
    running = 0
    order_id = 7
    do_request_id = 9
    levels = None
    last = None
    handlers_at_run = None

    def __init__(self, network_name, network_type):
        _Runner.calls.append(("init", network_name, network_type))
        self.logger = logging.Logger("stand-in runner", 1)
        _Runner.last = self

    def set_log_level(self, level):
        _Runner.calls.append(("log", level))
        if _Runner.levels == "ecl":
            self.logger.setLevel(ECLOG_LEVELS[level])
        elif _Runner.levels == "logging":
            self.logger.setLevel(getattr(logging, level))

    def set_private_key(self, key):
        _Runner.calls.append(("key",))

    def set_public_intake(self, base_url=""):
        _Runner.calls.append(("intake",))

    def set_storage_ipfs(self, url, token=""):
        _Runner.calls.append(("ipfs", url, token))

    def connect(self):
        _Runner.calls.append(("connect",))

    def quote_task(self, resources, securelock, trustedzone=None):
        _Runner.calls.append(("quote", json.loads(json.dumps(resources)), securelock, trustedzone))
        if isinstance(_Runner.quote, Exception):
            raise _Runner.quote
        return dict(_Runner.quote)

    def run(self, resources, securelock, version, code, node="", trustedzone_enclave=None, input_data=None):
        _Runner.calls.append(("run",))
        _Runner.run_args = (resources, securelock, version, code, node)
        _Runner.run_kwargs = {"trustedzone_enclave": trustedzone_enclave, "input_data": input_data}
        _Runner.handlers_at_run = list(self.logger.handlers)

    def run_session(self, resources, securelock, version, code, node="", trustedzone_enclave=None):
        _Runner.calls.append(("run_session", json.loads(json.dumps(resources)), securelock, version, code, node,
                              trustedzone_enclave))
        for level, message in _Session.plan.get("log", {}).get("run_session", []):
            self.logger.log(level, message)
        self.order_id, self.do_request_id = _Session.plan.get("ids", (-1, -1))
        fault = _Session.plan.get("raise", {}).get("run_session")
        if fault is not None:
            raise fault
        return _Session()

    def attach_session(self, order_id, *, approve):
        _Runner.calls.append(("attach_session", order_id, approve))
        for level, message in _Session.plan.get("log", {}).get("attach_session", []):
            self.logger.log(level, message)
        fault = _Session.plan.get("raise", {}).get("attach_session")
        if fault is not None:
            raise fault
        return _Session(order_id=_Session.plan.get("order", order_id))

    def list_sessions(self, hours=None):
        _Runner.calls.append(("list_sessions",))
        fault = _Session.plan.get("raise", {}).get("list_sessions")
        if fault is not None:
            raise fault
        return list(_Session.plan.get("sessions", []))

    def is_running(self):
        if _Runner.running > 0:
            _Runner.running -= 1
            return True
        return False

    def get_state(self):
        return _Runner.state

    def get_result(self):
        return _Runner.result


SUCCESS = ({"status": "SUCCESS", "progress": "FINISHED", "last_error": None},
           {"value": "ok", "result_task_code": "SUCCESS", "result_task_code_int": 0})
RAISED = ({"status": "ERROR", "progress": "FINISHED",
           "last_error": "The task failed in the enclave with BASE_EXCEPTION (4)"},
          {"value": "BASE_EXCEPTION: RuntimeError('boom')",
           "result_task_code": "BASE_EXCEPTION", "result_task_code_int": 4})


def rows_table(name, kind):
    """The runner's table (its network_entry) as this release's rows give
    it: the entry of the member whose runner_network is (name, type), its
    PROTOCOL_ADDRESS the row's PoX, None where the row holds none;
    ValueError for a network that is no member's."""
    member = next((m for m in BlockchainNetworks if m.runner_network == (name.upper(), kind.upper())), None)
    if member is None:
        raise ValueError(f"Invalid network name: {name}")
    return types.SimpleNamespace(PROTOCOL_ADDRESS=member.protocol_contract_address or None)


@pytest.fixture
def ecld_run(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ECLD_PRIVATE_KEY", KEY)
    monkeypatch.delenv("ECLD_IPFS_TOKEN", raising=False)
    monkeypatch.setattr("ethernity_cloud_runner_py.runner.EthernityCloudRunner", _Runner)
    monkeypatch.setattr("ethernity_cloud_runner_py.runner.network_entry", rows_table, raising=False)
    monkeypatch.setitem(sys.modules, "ethernity_cloud_runner_py.session", _session_module())
    monkeypatch.setattr(run.time, "sleep", lambda seconds: None)
    # The signal handlers are the process's: main's installing them is
    # recorded, not made.
    installed = []
    monkeypatch.setattr(run, "exit_on_interrupt", lambda: installed.append(True))
    _Session.plan = {}
    _Runner.levels = None
    _Runner.calls = []
    _Runner.quote = QUOTE

    def ecld_run(*argv, outcome=SUCCESS, ipfs=IPFS):
        _Runner.state, _Runner.result = outcome
        _Runner.run_args = _Runner.run_kwargs = None
        _Runner.calls = []
        _Runner.quote = QUOTE
        storage = ["--ipfs", ipfs] if ipfs is not None else []
        return run.main(["--network", "BLOXBERG_TESTNET", "--securelock", "demo", *storage, *argv, "f()"])
    ecld_run.installed = installed
    return ecld_run


def _resources():
    return _Runner.run_args[0]


def _named(name):
    return [call for call in _Runner.calls if call[0] == name]


def test_input_text_is_the_input_dataset(ecld_run):
    assert ecld_run("--input-text", "a,b,c") == 0
    assert _Runner.run_kwargs["input_data"] == "a,b,c"


def test_an_input_file_is_the_input_dataset(ecld_run, tmp_path):
    (tmp_path / "data.csv").write_text("x,y\n1,2\n", encoding="utf-8")
    assert ecld_run("--input", "data.csv") == 0
    assert _Runner.run_kwargs["input_data"] == "x,y\n1,2\n"


def test_no_input_flag_sends_no_input(ecld_run):
    assert ecld_run() == 0
    assert _Runner.run_kwargs["input_data"] is None


def test_a_task_that_raised_prints_its_report_and_exits_1(ecld_run, capsys):
    assert ecld_run(outcome=RAISED) == 1
    out, err = capsys.readouterr()
    assert "task code : 4 (BASE_EXCEPTION)" in out
    assert "RuntimeError('boom')" in out
    assert "BASE_EXCEPTION (4)" in err


def test_a_successful_task_exits_0_without_a_task_code_line(ecld_run, capsys):
    assert ecld_run() == 0
    assert "task code" not in capsys.readouterr().out


def test_parse_args_is_exported_and_duration_maps_to_duration_hours():
    args = run.build_parser().parse_args(["--duration", "4", "f()"])
    assert args.duration_hours == "4"
    assert run.build_parser().parse_args(["--duration-hours", "5", "f()"]).duration_hours == "5"


# ------------------------------------------------------------- the resources

def test_the_resources_are_the_flat_four_and_the_execution_and_the_quoted_bid(ecld_run):
    assert ecld_run() == 0
    assert _resources() == {"cpu": 1, "memory": 1, "storage": 10, "bandwidth": 1, "execution": execution.DEFAULTS,
                            "max_price_per_cu_hour_wei": QUOTE["bid_wei"]}


@pytest.mark.parametrize("flag", ["--task-price", "--validators", "--bid-ceiling-wei", "--min-node-score"])
def test_a_flag_the_runner_does_not_read_is_no_flag_of_ecld_run(ecld_run, flag, capsys):
    with pytest.raises(SystemExit) as raised:
        ecld_run(flag, "1")
    assert raised.value.code == 2
    assert f"unrecognized arguments: {flag}" in capsys.readouterr().err
    assert _Runner.calls == []


def test_every_setting_flag_reaches_its_setting_under_the_runners_name(ecld_run):
    assert ecld_run("--bid-wei", str(2**88 - 1), "--escrow-wei", str(2**96 - 1), "--required-gflops", "250",
                    "--gas-level", "2000000000000000000", "--epc-mib", "256", "--relays-per-hour", "0",
                    "--allow-marked-image", "--allow-large-files", "--cpu", "2", "--memory", "3", "--storage", "40",
                    "--bandwidth", "4") == 0
    assert _resources() == {
        "cpu": 2, "memory": 3, "storage": 40, "bandwidth": 4, "execution": execution.DEFAULTS,
        "max_price_per_cu_hour_wei": 2**88 - 1, "escrow_wei": 2**96 - 1, "required_gflops": 250,
        "gas_level": 2000000000000000000, "epc_mib": 256, "relays_per_hour": 0, "allow_marked_image": True,
        "allow_large_files": True}


def test_the_resources_hold_the_runners_settings_alone():
    """Every key ecld-run passes is a setting the runner reads
    (ethernity-cloud-runner-py request_terms.SETTINGS) and its settings()
    takes them; skipped where the installed runner holds no request_terms."""
    request_terms = pytest.importorskip("ethernity_cloud_runner_py.request_terms")
    args = run.build_parser().parse_args([
        "--ipfs", IPFS, "--bid-wei", "1", "--escrow-wei", "9", "--required-gflops", "1", "--gas-level",
        str(10**18), "--epc-mib", "64", "--relays-per-hour", "1", "--allow-marked-image", "--allow-large-files",
        "f()"])
    resources = run._build_resources(args, execution.validate({}))
    assert set(resources) <= set(request_terms.SETTINGS)
    request_terms.settings(resources, session=False)


@pytest.mark.parametrize("args", [
    ("--bid-wei", "0"), ("--bid-wei", "1.5"), ("--bid-wei", str(2**88)), ("--bid-wei", "-1"),
    ("--escrow-wei", "0"), ("--escrow-wei", str(2**96)), ("--gas-level", str(10**18 - 1)),
    ("--gas-level", str(2**128)), ("--required-gflops", "65536"), ("--epc-mib", "0"), ("--epc-mib", "4194241"),
    ("--relays-per-hour", "-1"), ("--relays-per-hour", "65536"), ("--cpu", "0"), ("--memory", "256"),
    ("--storage", "0"), ("--bandwidth", "256"),
])
def test_a_setting_outside_the_pox_s_bounds_is_a_usage_error(ecld_run, args, capsys):
    with pytest.raises(SystemExit) as raised:
        ecld_run(*args)
    assert raised.value.code == 2
    assert args[0] in capsys.readouterr().err
    assert _Runner.calls == []


def test_the_bounds_admit_their_ends(ecld_run):
    assert ecld_run("--bid-wei", "1", "--escrow-wei", "1", "--epc-mib", "4194240", "--gas-level", str(2**128 - 1),
                    "--required-gflops", "65535", "--relays-per-hour", "65535", "--cpu", "255") == 0
    resources = _resources()
    assert (resources["max_price_per_cu_hour_wei"], resources["escrow_wei"], resources["epc_mib"],
            resources["gas_level"], resources["required_gflops"], resources["relays_per_hour"], resources["cpu"]) == (
        1, 1, 4194240, 2**128 - 1, 65535, 65535, 255)


def test_the_bounds_are_the_pox_s():
    """MAX_PRICE and MAX_ESCROW are EthernityState20.sol's at SOURCE_COMMIT,
    the gas level's and the bid's ends those runner-terms.json's cases
    name."""
    checkout = litvm_checkout()
    source = None if checkout is None else shown_at(checkout, "EthernityState20.sol")
    terms = spec_json("runner-terms.json")
    if source is None or terms is None:
        pytest.skip(not_held())
    text = source.decode("utf-8")
    assert "MAX_PRICE = type(uint88).max;" in text and run.MAX_PRICE == 2**88 - 1
    assert "MAX_ESCROW = type(uint96).max;" in text and run.MAX_ESCROW == 2**96 - 1
    assert "MAX_GAS_LEVEL = type(uint128).max;" in text and run.MAX_GAS_LEVEL == 2**128 - 1
    assert "MAX_RESOURCE = type(uint8).max;" in text and run.MAX_RESOURCE == 2**8 - 1
    cases = {case["name"]: case for case in terms["cases"]}
    assert int(cases["price-at-u88"]["settings"]["bid"]) == run.MAX_PRICE
    assert int(cases["price-above-u88"]["settings"]["bid"]) == run.MAX_PRICE + 1
    assert int(cases["gas-level-below-average"]["settings"]["gasLevel"]) == run.GAS_LEVEL_MIN - 1
    assert int(cases["gas-level-above-u128"]["settings"]["gasLevel"]) == run.MAX_GAS_LEVEL + 1
    assert cases["epc-above-max"]["settings"]["clientEpcMiB"] == run.EPC_MIB_MAX + 64


# ------------------------------------------------------------- the bid

def test_without_a_bid_the_quote_s_bid_is_sent_after_the_price_the_bid_and_the_escrow_are_printed(ecld_run, capsys):
    assert ecld_run("--max-gflops", "100", "--relays-per-hour", "3") == 0
    quote = _named("quote")
    assert len(quote) == 1
    resources, securelock, trustedzone = quote[0][1:]
    assert resources["execution"]["maxGflops"] == 100 and resources["relays_per_hour"] == 3
    assert "max_price_per_cu_hour_wei" not in resources
    assert (securelock, trustedzone) == ("demo", "etny-pynithy-testnet-pox20")
    assert [call[0] for call in _Runner.calls] == ["init", "log", "key", "ipfs", "connect", "quote", "run"]
    assert _resources()["max_price_per_cu_hour_wei"] == QUOTE["bid_wei"]
    out = capsys.readouterr().out
    assert f"price     : {QUOTE['price_per_cu_hour_wei']} wei per CU-hour" in out
    assert f"bid       : {QUOTE['bid_wei']} wei per CU-hour" in out
    assert f"escrow    : {QUOTE['escrow_wei']} wei" in out
    assert out.index("escrow    :") < out.index("submitting the request")


def test_with_a_bid_no_quote_is_asked_and_the_bid_is_sent(ecld_run):
    assert ecld_run("--bid-wei", "1200000000000000000") == 0
    assert _named("quote") == []
    assert _resources()["max_price_per_cu_hour_wei"] == 1200000000000000000


@pytest.mark.parametrize("quote", [RuntimeError("the read failed"), dict(QUOTE, bid_wei=0),
                                   dict(QUOTE, bid_wei=2**88)])
def test_a_quote_that_fails_or_bids_outside_the_pox_s_bounds_sends_nothing(ecld_run, quote, capsys, monkeypatch):
    def failing(*argv):
        _Runner.quote = quote
        return run.main(["--network", "BLOXBERG_TESTNET", "--securelock", "demo", "--ipfs", IPFS, *argv, "f()"])
    _Runner.state, _Runner.result = SUCCESS
    _Runner.calls = []
    assert failing() == 1
    assert _named("run") == []
    assert "Nothing was sent." in capsys.readouterr().err


@pytest.mark.parametrize("refusal, line", [
    ('resources holds "taskPrice", which this release does not read. Nothing was sent.',
     'the quote failed: resources holds "taskPrice", which this release does not read. Nothing was sent.'),
    ("the read failed", "the quote failed: the read failed. Nothing was sent."),
    ("the read failed.", "the quote failed: the read failed. Nothing was sent."),
], ids=["a refusal that says it", "a failure", "a failure ending in a period"])
def test_a_quote_s_refusal_says_once_that_nothing_was_sent(ecld_run, capsys, refusal, line):
    def refused(*argv):
        _Runner.quote = RuntimeError(refusal)
        return run.main(["--network", "BLOXBERG_TESTNET", "--securelock", "demo", "--ipfs", IPFS, *argv, "f()"])
    _Runner.state, _Runner.result = SUCCESS
    _Runner.calls = []
    assert refused() == 1
    assert _named("run") == []
    assert capsys.readouterr().err == f"ecld-run: {line}\n"
    assert run.nothing_sent(refusal).count("Nothing was sent.") == 1


# ------------------------------------------------------------- the network

@pytest.mark.parametrize("argv, refusal", [
    (("--network", "BLOXBERG_MAINNET"), lambda: pox_check.unknown_network("BLOXBERG_MAINNET")),
    (("--network", " bloxberg_mainnet "), lambda: pox_check.unknown_network("BLOXBERG_MAINNET")),
    (("--network", "POLYGON_AMOY"), lambda: pox_check.no_contract(BlockchainNetworks.POLYGON_AMOY)),
    (("--network", "BLOXBERG_TESTNET", "--unsafe"),
     lambda: pox_check.no_contract(BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE)),
], ids=["no network of this release", "the name as given", "a row without a PoX", "a twin without a PoX"])
def test_a_network_of_no_row_or_without_a_pox_ends_ecld_run_with_status_1_before_a_key_or_the_runner(
        ecld_run, capsys, monkeypatch, argv, refusal):
    keys = []
    monkeypatch.setattr(run, "_resolve_private_key", lambda cfg: keys.append(cfg) or KEY)
    monkeypatch.setitem(sys.modules, "ethernity_cloud_runner_py.runner", None)
    assert ecld_run(*argv) == 1
    out, err = capsys.readouterr()
    assert err == f"ecld-run: {refusal()}\n" and out == ""
    assert _Runner.calls == [] and keys == []


def test_without_a_network_s_name_and_without_a_config_the_run_takes_the_bloxberg_testnet(ecld_run, monkeypatch):
    for name in ("BLOCKCHAIN_NETWORK", "NETWORK_NAME", "NETWORK_TYPE"):
        monkeypatch.delenv(name, raising=False)
    _Runner.state, _Runner.result = SUCCESS
    _Runner.calls = []
    _Runner.quote = QUOTE
    assert run.main(["--securelock", "demo", "--ipfs", IPFS, "f()"]) == 0
    assert _Runner.calls[0] == ("init", "BLOXBERG", "TESTNET") and _named("run") == [("run",)]


# ------------------------------------------------------------- the runner the command loaded

@pytest.fixture
def keys(monkeypatch):
    """The keys ecld-run asks for, recorded where each is asked."""
    asked = []
    monkeypatch.setattr(run, "_resolve_private_key", lambda cfg: asked.append(cfg) or KEY)
    return asked


def _runner_without(monkeypatch, call):
    """Has the command load the stand-in runner's class without `call`."""
    monkeypatch.setattr("ethernity_cloud_runner_py.runner.EthernityCloudRunner",
                        type("Runner", (_Runner,), {call: None}))


@pytest.mark.parametrize("call", list(run.RUNNER_TASK_CALLS))
def test_a_runner_s_class_without_a_call_of_a_task_s_run_ends_it_with_status_2_before_a_key_naming_it(
        ecld_run, capsys, monkeypatch, keys, call):
    _runner_without(monkeypatch, call)
    assert ecld_run() == 2
    out, err = capsys.readouterr()
    assert err == f"ecld-run: {run.RUNNER_LACKS.format(call=call)}\n" and out == ""
    assert _Runner.calls == [] and keys == []


def test_a_runner_s_module_that_does_not_import_ends_a_task_s_run_with_status_1_before_a_key(ecld_run, capsys,
                                                                                           monkeypatch, keys):
    monkeypatch.setitem(sys.modules, "ethernity_cloud_runner_py.runner", None)
    assert ecld_run() == 1
    out, err = capsys.readouterr()
    assert err.startswith(f"ecld-run: {run.NO_RUNNER}: ") and err.count("\n") == 1 and out == ""
    assert _Runner.calls == [] and keys == []


def test_a_runner_s_class_without_quote_task_serves_a_run_given_a_bid(ecld_run, monkeypatch, keys):
    _runner_without(monkeypatch, "quote_task")
    assert ecld_run("--bid-wei", "7") == 0
    assert _named("run") == [("run",)] and _resources()["max_price_per_cu_hour_wei"] == 7 and len(keys) == 1


def test_a_runner_s_class_without_set_log_level_serves_a_run(ecld_run, monkeypatch, keys):
    _runner_without(monkeypatch, "set_log_level")
    assert ecld_run() == 0
    assert [call[0] for call in _Runner.calls] == ["init", "key", "ipfs", "connect", "quote", "run"] and len(keys) == 1


def test_a_session_module_that_does_not_import_leaves_a_task_s_run_as_it_is(ecld_run, monkeypatch, keys):
    monkeypatch.setitem(sys.modules, "ethernity_cloud_runner_py.session", None)
    assert ecld_run() == 0 and _named("run") == [("run",)] and len(keys) == 1


# ------------------------------------------------------------- the storage, --json, --timeout

def test_without_an_ipfs_api_nothing_is_sent(ecld_run, capsys):
    with pytest.raises(SystemExit) as raised:
        ecld_run(ipfs=None)
    assert raised.value.code == 2
    assert run.NO_IPFS in capsys.readouterr().err
    assert _Runner.calls == []


def test_with_json_the_standard_output_is_the_result_s_json_alone(ecld_run, capsys):
    result = {"value": "ok", "result_task_code": "SUCCESS", "result_task_code_int": 0, "checksum": "ab"}
    assert ecld_run("--json", outcome=(SUCCESS[0], result)) == 0
    out, err = capsys.readouterr()
    assert json.loads(out) == result
    assert "network   :" in err and "escrow    :" in err and "order     : 7 (DO request 9)" in err


def test_with_json_a_run_without_a_result_prints_null(ecld_run, capsys):
    state = {"status": "ERROR", "progress": "INIT", "last_error": "refused"}
    assert ecld_run("--json", outcome=(state, None)) == 1
    out, err = capsys.readouterr()
    assert json.loads(out) is None
    assert "error     : refused" in err


def test_without_a_timeout_ecld_run_waits_until_the_run_ends(ecld_run):
    assert run.build_parser().parse_args(["f()"]).timeout is None
    _Runner.running = 50
    assert ecld_run() == 0
    assert _Runner.running == 0


def test_a_timeout_ends_ecld_run_s_own_wait(ecld_run, monkeypatch, capsys):
    clock = iter(range(0, 10**6, 100))
    monkeypatch.setattr(run.time, "monotonic", lambda: next(clock))
    _Runner.running = 10**6
    assert ecld_run("--timeout", "150") == 0
    assert "[timeout] no result after 150s" in capsys.readouterr().err
    _Runner.running = 0


# ------------------------------------------------------------- the execution

def test_the_default_execution_reaches_the_runner_nested(ecld_run):
    assert ecld_run() == 0
    assert _resources()["execution"] == execution.DEFAULTS
    assert "duration" not in _resources()


def test_duration_sets_execution_duration_hours(ecld_run):
    assert ecld_run("--duration", "4") == 0
    assert _resources()["execution"]["durationHours"] == 4


def test_the_config_block_is_read_and_the_flags_override_it(ecld_run, tmp_path):
    (tmp_path / ".config.json").write_text(json.dumps({
        "EXECUTION": {"mode": "task", "durationHours": 3, "session": {"expectedInputs": 4}}}), encoding="utf-8")
    assert ecld_run() == 0
    assert _resources()["execution"]["mode"] == "task"
    assert _resources()["execution"]["session"]["expectedInputs"] == 4
    assert ecld_run("--expected-inputs", "9", "--duration-hours", "2") == 0
    assert _resources()["execution"]["session"]["expectedInputs"] == 9
    assert _resources()["execution"]["durationHours"] == 2


def test_exec_variables_override_the_config_and_the_flags_override_them(ecld_run, tmp_path, monkeypatch):
    (tmp_path / ".config.json").write_text(json.dumps({"EXECUTION": {"durationHours": 3}}), encoding="utf-8")
    monkeypatch.setenv("EXEC_DURATION_HOURS", "5")
    monkeypatch.setenv("EXEC_SESSION_KEEP_OPEN", "true")
    assert ecld_run() == 0
    assert _resources()["execution"]["durationHours"] == 5
    assert _resources()["execution"]["session"]["keepOpen"] is True
    assert ecld_run("--duration", "7", "--no-keep-open") == 0
    assert _resources()["execution"]["durationHours"] == 7
    assert _resources()["execution"]["session"]["keepOpen"] is False


def test_the_boolean_flags_take_no_value_so_a_payload_after_them_is_the_payload():
    # The JS SDK's ecld-run reads --keep-open / --no-keep-open and --renew /
    # --no-renew the same way.
    args = run.build_parser().parse_args(["--keep-open", "f()"])
    assert args.keep_open is True and args.code == ["f()"]
    args = run.build_parser().parse_args(["--no-renew", "--keep-open", "g()"])
    assert args.renew is False and args.keep_open is True and args.code == ["g()"]
    args = run.build_parser().parse_args(["h()"])
    assert args.keep_open is None and args.renew is None
    # A word after the flag is the payload, never the flag's value.
    args = run.build_parser().parse_args(["--keep-open", "false"])
    assert args.keep_open is True and args.code == ["false"]


def test_a_stored_block_that_is_not_an_object_is_named_and_not_replaced(ecld_run, tmp_path, monkeypatch, capsys):
    (tmp_path / ".config.json").write_text(json.dumps({"EXECUTION": "x"}), encoding="utf-8")
    with pytest.raises(SystemExit) as raised:
        ecld_run()
    assert raised.value.code == 2
    assert "execution must be an object" in capsys.readouterr().err
    (tmp_path / ".config.json").write_text(json.dumps({"EXECUTION": {"session": 3}}), encoding="utf-8")
    monkeypatch.setenv("EXEC_SESSION_KEEP_OPEN", "true")
    with pytest.raises(SystemExit) as raised:
        ecld_run("--renew", "--max-renewals", "2")
    assert raised.value.code == 2
    assert "execution.session must be an object" in capsys.readouterr().err
    assert _Runner.run_args is None


def test_every_execution_flag_is_parsed_and_the_boolean_flags_stand_alone(ecld_run):
    assert ecld_run("--mode", "task", "--parallelism", "2", "--max-gflops", "150", "--headroom", "10",
                    "--expected-inputs", "5", "--keep-open", "--renew", "--max-renewals", "2",
                    "--expected-commits", "4", "--expected-new-keys", "3") == 0
    assert _resources()["execution"] == {
        "mode": "task", "durationHours": 1, "parallelism": 2, "maxGflops": 150, "headroomPercent": 10,
        "session": {"expectedInputs": 5, "keepOpen": True, "renew": True, "maxRenewals": 2},
        "esr": {"expectedCommits": 4, "expectedNewKeys": 3}}


def test_ecld_run_takes_the_interrupt_signal_as_the_publish_does(ecld_run):
    import inspect
    assert ecld_run() == 0 and ecld_run.installed == [True]
    assert "from ethernity_cloud_sdk_py.commands.pynithy.local_kubo import exit_on_interrupt" in inspect.getsource(run)


def test_new_keys_above_the_commits_are_a_usage_error_with_the_schemas_message(ecld_run, capsys):
    with pytest.raises(SystemExit) as raised:
        ecld_run("--expected-commits", "2", "--expected-new-keys", "3")
    assert raised.value.code == 2
    assert ("execution.esr.expectedNewKeys must be an integer between 0 and execution.esr.expectedCommits"
            in capsys.readouterr().err)
    assert _Runner.calls == []


def test_max_gflops_sets_the_node_cap_in_gflops(ecld_run, monkeypatch):
    assert ecld_run("--max-gflops", "150") == 0
    assert _resources()["execution"]["maxGflops"] == 150
    monkeypatch.setenv("EXEC_MAX_GFLOPS", "200")
    assert ecld_run() == 0
    assert _resources()["execution"]["maxGflops"] == 200


def test_an_unknown_option_is_a_usage_error_and_never_reaches_the_payload(ecld_run, capsys):
    with pytest.raises(SystemExit) as raised:
        ecld_run("--max-cu", "150")
    assert raised.value.code == 2
    assert "unrecognized arguments: --max-cu" in capsys.readouterr().err
    assert _Runner.run_args is None


def test_an_exec_variable_outside_the_execution_variables_is_a_usage_error_naming_it(ecld_run, monkeypatch, capsys):
    monkeypatch.setenv("EXEC_MAX_CU", "1500")
    with pytest.raises(SystemExit) as raised:
        ecld_run()
    assert raised.value.code == 2
    assert 'execution has an unknown variable "EXEC_MAX_CU" (the execution variables: %s)' % (
        ", ".join(env for env, _ in execution.ENV_KEYS)) in capsys.readouterr().err
    assert _Runner.run_args is None


def test_a_stored_max_cu_is_a_usage_error_as_an_unknown_key(ecld_run, tmp_path, capsys):
    (tmp_path / ".config.json").write_text(json.dumps({"EXECUTION": {"maxCu": 1500}}), encoding="utf-8")
    with pytest.raises(SystemExit) as raised:
        ecld_run()
    assert raised.value.code == 2
    assert 'execution has an unknown key "maxCu"' in capsys.readouterr().err
    assert _Runner.run_args is None


def test_an_execution_value_outside_the_schema_is_a_usage_error_with_the_schemas_message(ecld_run, capsys):
    with pytest.raises(SystemExit) as raised:
        ecld_run("--duration", "1.5")
    assert raised.value.code == 2
    assert "execution.durationHours must be an integer between 1 and 65535" in capsys.readouterr().err
    assert _Runner.run_args is None


def test_relays_per_hour_is_printed_by_the_file_s_rule_and_a_given_value_wins(ecld_run, capsys):
    assert ecld_run() == 0
    assert "relays/h  : 0" in capsys.readouterr().out
    assert ecld_run("--expected-commits", "3", "--duration-hours", "2") == 0
    assert "relays/h  : 2" in capsys.readouterr().out
    assert ecld_run("--mode", "session", "--expected-inputs", "5", "--duration-hours", "3", "--send", "x") == 0
    assert "relays/h  : 2" in capsys.readouterr().out
    assert _named("run_session")[0][1]["execution"]["mode"] == "session"
    assert ecld_run("--relays-per-hour", "20") == 0
    assert "relays/h  : 20" in capsys.readouterr().out
    assert _resources()["relays_per_hour"] == 20


def test_the_runners_refusal_ends_ecld_run_with_exit_1_and_its_message(ecld_run, capsys):
    refusal = 'resources holds "taskPrice", which this release does not read. Nothing was sent.'
    assert ecld_run(outcome=({"status": "ERROR", "progress": "INIT", "last_error": refusal}, None)) == 1
    err = capsys.readouterr().err
    assert "status    : ERROR" in err
    assert f"error     : {refusal}" in err


# ------------------------------------------------------------------ the form of a payload

NOT_ONE_CALL = ('ecld-run: this dApp takes a payload of one form: one call of a function of '
                'src/serverless/backend.py, or of the SDK\'s result and read calls, with literal values, as in '
                'hello("World"). Nothing was sent.\n')


def unsafe_row_with_addresses(monkeypatch):
    """BLOXBERG_TESTNET_UNSAFE given the PoX and the image registry of the
    row beside it: this release's row holds none, and ecld-run ends a run of
    such a row before its payload is looked at."""
    row, beside = BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE, BlockchainNetworks.BLOXBERG_TESTNET
    monkeypatch.setattr(row, "protocol_contract_address", beside.protocol_contract_address)
    monkeypatch.setattr(row, "image_registry_contract_address", beside.image_registry_contract_address)


@pytest.fixture
def saved_state_project(ecld_run, tmp_path, monkeypatch):
    """The fixture's runner in a project named demo whose .config.json keeps
    saved state (`enabled`), names `network` and whose backend defines
    hello; run(*argv, payload) is ecld-run over it with the keys asked
    recorded in `keys`."""
    (tmp_path / "src" / "serverless").mkdir(parents=True)
    (tmp_path / "src" / "serverless" / "backend.py").write_text('def hello(msg="World"):\n    return "Hello " + msg\n',
                                                                encoding="utf-8")
    keys = []
    monkeypatch.setattr(run, "_resolve_private_key", lambda cfg: keys.append(cfg) or KEY)

    def ecld_run_over(*argv, enabled=True, network="BLOXBERG_TESTNET"):
        (tmp_path / ".config.json").write_text(json.dumps({
            "PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": network, "ESR": {"enabled": enabled}}),
            encoding="utf-8")
        _Runner.state, _Runner.result = SUCCESS
        _Runner.run_args = _Runner.run_kwargs = None
        _Runner.calls = []
        _Runner.quote = QUOTE
        keys.clear()
        return run.main(["--network", network, "--ipfs", IPFS, *argv])
    ecld_run_over.keys = keys
    return ecld_run_over


@pytest.mark.parametrize("payload", ["import os", "hello(open('x').read())", "f()", "hello('a'); hello('b')"])
@pytest.mark.parametrize("securelock", [[], ["--securelock", "demo"]], ids=["the project's own", "named as its own"])
def test_a_payload_outside_the_form_of_a_dapp_with_saved_state_ends_2_before_a_key_or_the_runner(
        saved_state_project, capsys, monkeypatch, payload, securelock):
    monkeypatch.setitem(sys.modules, "ethernity_cloud_runner_py.runner", None)
    assert saved_state_project(*securelock, payload) == 2
    out, err = capsys.readouterr()
    assert err == NOT_ONE_CALL and out == ""
    assert _Runner.calls == [] and saved_state_project.keys == []


@pytest.mark.parametrize("payload", ['hello("World")', "hello()", "___etny_result___(hello('x'))", "esr_fetch('k')"])
def test_a_payload_inside_the_form_is_sent(saved_state_project, payload):
    assert saved_state_project(payload) == 0
    assert _Runner.run_args[3] == payload and len(saved_state_project.keys) == 1


def test_on_an_unsafe_network_without_saved_state_or_with_another_dapp_s_securelock_a_script_is_sent(
        saved_state_project, monkeypatch, capsys):
    script = "import os\nhello('x')\n"
    unsafe_row_with_addresses(monkeypatch)
    assert saved_state_project(script, enabled=False, network="BLOXBERG_TESTNET_UNSAFE") == 0
    assert _Runner.run_args[3] == script
    assert saved_state_project("--securelock", "other", script) == 0 and _Runner.run_args[3] == script
    assert _Runner.run_args[1] == "other"
    capsys.readouterr()
    for enabled, network in ((False, "BLOXBERG_TESTNET"), (True, "BLOXBERG_TESTNET_UNSAFE")):
        assert saved_state_project(script, enabled=enabled, network=network) == 2, network
        assert capsys.readouterr().err == NOT_ONE_CALL and _Runner.calls == [] and saved_state_project.keys == []


def test_without_a_config_a_named_securelock_is_another_dapp_s_and_the_project_s_own_is_held_to_the_form(
        ecld_run, monkeypatch, capsys):
    _Runner.state, _Runner.result = SUCCESS
    assert run.main(["--network", "BLOXBERG_TESTNET", "--securelock", "demo", "--ipfs", IPFS, "import os"]) == 0
    assert _Runner.run_args[3] == "import os"
    capsys.readouterr()
    _Runner.calls = []
    monkeypatch.setenv("PROJECT_NAME", "demo")
    for network in ("BLOXBERG_TESTNET", "BLOXBERG_TESTNET_UNSAFE"):
        unsafe_row_with_addresses(monkeypatch)
        assert run.main(["--network", network, "--ipfs", IPFS, "import os"]) == 2, network
        assert capsys.readouterr().err == NOT_ONE_CALL and _Runner.calls == []


# ------------------------------------------------------------------ the runner's PoX

OTHER_POX = "0x830c781F0352050343211B6BFA83600B3e77647C"
# The arguments of each road of ecld-run on the bloxberg testnet.
ROADS = {
    "a task given no bid": ["--securelock", "demo", "--ipfs", IPFS, "f()"],
    "a task given a bid": ["--securelock", "demo", "--ipfs", IPFS, "--bid-wei", "5", "f()"],
    "a session": ["--securelock", "demo", "--ipfs", IPFS, "--mode", "session", "--send", "x", "f()"],
    "an attach": ["--attach", "7", "--ipfs", IPFS],
    "the sessions' list": ["--sessions"],
}


@pytest.mark.parametrize("road", sorted(ROADS))
@pytest.mark.parametrize("table", ["another PoX", "no table"])
def test_a_runner_whose_table_names_another_pox_or_none_ends_every_road_with_status_2_before_a_key(
        ecld_run, monkeypatch, capsys, road, table):
    keys = []
    monkeypatch.setattr(run, "_resolve_private_key", lambda cfg: keys.append(cfg) or KEY)
    if table == "no table":
        monkeypatch.delattr("ethernity_cloud_runner_py.runner.network_entry")
        named = "no PoX"
    else:
        monkeypatch.setattr("ethernity_cloud_runner_py.runner.network_entry",
                            lambda name, kind: types.SimpleNamespace(PROTOCOL_ADDRESS=OTHER_POX))
        named = f"the PoX {OTHER_POX}"
    assert run.main(["--network", "BLOXBERG_TESTNET", *ROADS[road]]) == 2
    assert capsys.readouterr().err == "ecld-run: " + run.RUNNER_POX.format(
        network="BLOXBERG TESTNET", runner=named, row=BlockchainNetworks.BLOXBERG_TESTNET.protocol_contract_address) \
        + "\n"
    assert keys == [] and _Runner.calls == []


def test_a_runner_whose_table_names_the_row_s_pox_runs_as_today_its_letters_case_apart(ecld_run, monkeypatch):
    pox = BlockchainNetworks.BLOXBERG_TESTNET.protocol_contract_address
    monkeypatch.setattr("ethernity_cloud_runner_py.runner.network_entry",
                        lambda name, kind: types.SimpleNamespace(PROTOCOL_ADDRESS=pox.lower()))
    assert ecld_run() == 0 and _named("run")


def test_a_network_named_by_the_environment_is_held_to_the_row_of_its_member_and_none_ends_with_status_2(
        ecld_run, monkeypatch, capsys):
    _Runner.state, _Runner.result = SUCCESS
    monkeypatch.setattr("dotenv.load_dotenv", lambda *args, **kwargs: False)
    monkeypatch.delenv("BLOCKCHAIN_NETWORK", raising=False)
    for name, kind, status in (("BLOXBERG", "TESTNET", 0), ("NOWHERE", "TESTNET", 2)):
        monkeypatch.setenv("NETWORK_NAME", name)
        monkeypatch.setenv("NETWORK_TYPE", kind)
        _Runner.calls = []
        assert run.main(["--securelock", "demo", "--ipfs", IPFS, "f()"]) == status, name
    assert capsys.readouterr().err.endswith(
        "ecld-run: " + run.NOT_A_ROW.format(network="NOWHERE TESTNET") + "\n") and _Runner.calls == []
