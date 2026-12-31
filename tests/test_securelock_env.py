"""The reading rule of the bucket .env the pynithy securelock reads
(EtnySecureLock.load_node_env, read_env_file and env_value_refusal): files
of the layouts its writers write, and files that break or keep each clause
of the rule, each given as the text of the file, through the template's main
block, the template run as __main__ to its exit, where a clause ends the
start.

The node agent writes the file (mvp-pox-node master node/etny-node.py
generate_enclave_env_file, node/utils.py env_file_text): one `KEY=VALUE`
line per entry of a dict, each ended by LF, in the dict's order. An order's
dict is utils.order_env, uploaded to the network's bucket, the one bucket the
securelock reads. The integration test's dict (utils.integration_env) and
the probe's (probe_run.probe_env of the agent's feature/matching) go to the
bucket etny-bucket-integration, and the certificate harvest of
etny-nodenithy's .gitlab/run.sh writes its file into that trustedzone's
bucket in its own pipeline, where no securelock runs.

securelock.py.tmpl is rendered as a build of the road of the CAS session
(build_road), its ValidatorRegistry cas_answers.VALIDATORS baked, so it
loads the key and the certificate from the session paths, which the test
maps to files of its own, and checks the CAS against the stand-ins of
tests/cas_answers.py (the session's three variables in the process
environment while the template runs, the calls of the ValidatorRegistry and
of its key store, the member's port); it is executed with stand-ins for
swift_stream_service (a store that answers the test's objects and no other
and records what is put), web3 (contracts of the order that record the first
call made of them and stop the run there, so an order that starts is seen
reading the chain with the order id it holds) and exit(). The other
securelock modules are loaded from src/."""
import base64
import builtins
import importlib.util
import logging
import os
import re
import socket
import sys
import threading
import time
import types
from pathlib import Path
from types import SimpleNamespace

import pytest
from minio.error import S3Error

from tests import cas_answers
from tests.securelock_main import map_credential

SRC = (Path(__file__).resolve().parent.parent / "ethernity_cloud_sdk_py" / "commands" / "pynithy"
       / "build" / "securelock" / "src")
TEMPLATE = SRC / "securelock.py.tmpl"
BUCKET = "etny-suite-v3"
INTEGRATION_BUCKET = "etny-bucket-integration"
SESSION_NAME = "etny-suite-securelock"
POX = "0x00000000000000000000000000000000000000A1"
REGISTRY = "0x00000000000000000000000000000000000000B2"
RENDERED = {
    "__NETWORK_TYPE__": "testnet",
    "__BUCKET_NAME__": BUCKET,
    "__SECURELOCK_SESSION__": SESSION_NAME,
    "__SMART_CONTRACT_ADDRESS__": POX,
    "__IMAGE_REGISTRY_ADDRESS__": REGISTRY,
    "__VALIDATOR_REGISTRY_ADDRESS__": cas_answers.VALIDATORS,
    "__CHAIN_ID__": "8995",
    "__RPC_URL__": "http://rpc.invalid",
}
KEY_FILE = f"/private/{SESSION_NAME}/key.pem"
CERT_FILE = f"/app/{SESSION_NAME}/cert.pem"
# The certificate the session path holds: the main block logs it and parses
# nothing of it.
CERT_PEM = b"-----BEGIN CERTIFICATE-----\nQ0VSVA==\n-----END CERTIFICATE-----\n"
ORDER_ID = 4101
NODE = "0x5B38Da6a701c568545dCfcB03FcB875f56beddC4"
# Runner-shaped challenges, one line of standard base64 of 584 characters
# ending in no '=', in one and in two.
RUNNER_CHALLENGES = tuple(base64.b64encode(b"\x8f" * n).decode("ascii") for n in (438, 437, 436))
CHALLENGE = RUNNER_CHALLENGES[1]
CHAIN_KEYS = ("ETNY_CHAIN_ID", "ETNY_SMART_CONTRACT_ADDRESS", "ETNY_WEB3_PROVIDER")
# The keys the test clears from the environment and puts back after it.
ENV_KEYS = ("ETNY_ORDER_ID", "ETNY_CLIENT_CHALLENGE", "ETNY_NODE_ADDRESS", "ETNY_PROBE_FIRST",
            "ETNY_RUN_INTEGRATION_TEST", "ETNY_MODE", "IMAGE_REGISTRY_ADDRESS", "ESR_CONTRACT_ADDRESS",
            "ECAS_CAS_QUOTE", "ECAS_ATTEST_SESSION", "ECAS_ENCLAVE_NONCE") + CHAIN_KEYS
NBSP, NEL, LINE_SEPARATOR, BOM = chr(0xa0), chr(0x85), chr(0x2028), chr(0xfeff)

ADJACENCY_REFUSED = ".env refused: the line after ETNY_CLIENT_CHALLENGE's is not ETNY_ORDER_ID's"
ORDER_ID_REFUSED = ".env refused: ETNY_ORDER_ID is not 1 to 20 decimal digits"
TWICE_REFUSED = ".env refused: ETNY_ORDER_ID stands on more than one line"
NOT_UTF8 = ".env refused: the .env is not UTF-8"
TOO_LONG = ".env refused: the .env is longer than 131072 bytes"


def chain_lines():
    """The three entries every agent release writes first."""
    return {"ETNY_CHAIN_ID": 8995, "ETNY_SMART_CONTRACT_ADDRESS": POX, "ETNY_WEB3_PROVIDER": "http://rpc.invalid"}


def order_env(order_id=ORDER_ID, challenge=CHALLENGE, probe_first=False):
    """utils.order_env's dict: chain id, PoX, provider, challenge, order id,
    node wallet and, with `probe_first`, ETNY_PROBE_FIRST."""
    env = dict(chain_lines(), ETNY_CLIENT_CHALLENGE=challenge, ETNY_ORDER_ID=order_id, ETNY_NODE_ADDRESS=NODE)
    if probe_first:
        env["ETNY_PROBE_FIRST"] = "1"
    return env


def old_order_env(challenge=CHALLENGE):
    """An order's dict of an agent before mvp-pox-node 3f7af23 (v3.5.5
    get_enclave_env_dictionary): no node wallet, ETNY_NGROK_AUTHTOKEN after
    the order id."""
    return dict(chain_lines(), ETNY_CLIENT_CHALLENGE=challenge, ETNY_ORDER_ID=ORDER_ID, ETNY_NGROK_AUTHTOKEN="DEFAULT")


def integration_env(node=True):
    """utils.integration_env's dict; without `node`, a release's before
    3f7af23, which writes no node wallet."""
    env = dict(chain_lines(), ETNY_RUN_INTEGRATION_TEST=1, ETNY_ORDER_ID=0)
    if node:
        env["ETNY_NODE_ADDRESS"] = NODE
    return env


def probe_env():
    """probe_run.probe_env's dict (mvp-pox-node feature/matching 61b580d)."""
    return {"ETNY_NODE_ADDRESS": NODE.lower(), "ETNY_STORAGE_FREE_BYTES": 107374182400, "ETNY_EPC_MIB": 128}


def harvest_env(order_id, challenge):
    """The certificate harvest's .env of etny-nodenithy's .gitlab/run.sh."""
    return f"ETNY_MODE=PUBLIC_KEY\nVERSION=v3\nETNY_ORDER_ID={order_id}\nETNY_CLIENT_CHALLENGE={challenge}\n"


def written(env, end="\n"):
    """The file generate_enclave_env_file writes for `env`."""
    return "".join(f"{key}={value}{end}" for key, value in env.items())


def without(env, key):
    """`env` without `key`."""
    return {k: v for k, v in env.items() if k != key}


def with_lines_between(lines):
    """The order file of order_env() with `lines` between
    ETNY_CLIENT_CHALLENGE's line and ETNY_ORDER_ID's, each ended by LF."""
    challenge_line = f"ETNY_CLIENT_CHALLENGE={CHALLENGE}\n"
    return written(order_env()).replace(challenge_line, challenge_line + "".join(f"{line}\n" for line in lines))


def by_name(*keys):
    """The lines the keys of a writer that are not taken are logged with."""
    return [f"Ignoring non-allowlisted .env key from the node bucket: {key}" for key in keys]


class Store:
    """swift_stream_service.SwiftStreamService as the template calls it:
    `objects` ((bucket, name) -> bytes) answered by get_file_content_bytes,
    any other object answered (False, S3Error NoSuchKey) as the service
    answers it, every put recorded."""

    def __init__(self, objects=None):
        self.objects = dict(objects or {})
        self.puts = []

    def get_file_content_bytes(self, bucket, name):
        if (bucket, name) not in self.objects:
            return False, S3Error(code="NoSuchKey", message="The specified key does not exist.", resource=name,
                                  request_id="", host_id="", response=None)
        return True, self.objects[(bucket, name)]

    def create_bucket(self, bucket):
        return True, ""

    def put_file_content(self, bucket, name, path, data=None):
        self.puts.append((bucket, name))
        return True, ""

    def is_object_in_bucket(self, bucket, name):
        return (bucket, name) in self.objects, ""


def store_with(network=None, integration=None):
    """The store with `network` as the .env of the network's bucket and
    `integration` as etny-bucket-integration's, each a text (stored as its
    UTF-8 bytes), bytes or absent."""
    objects = {}
    for bucket, content in ((BUCKET, network), (INTEGRATION_BUCKET, integration)):
        if content is not None:
            objects[(bucket, ".env")] = content.encode("utf-8") if isinstance(content, str) else content
    return Store(objects)


class ChainReached(BaseException):
    """The stand-in chain's answer to the first contract read: the run stops
    there, a class no handler of the securelock catches."""


# The code run_main answers for a run that reached the chain.
CHAIN_REACHED = "the chain was read"


def _web3_modules(chain):
    """web3 and the modules of it the template imports, by name: the
    ValidatorRegistry and its key store answer the CAS check
    (cas_answers.registry_calls, key_store_calls), and every other
    contract's caller() records the first call made of it in `chain` as
    (address, name, args) and raises ChainReached; eth.block_number is a
    block."""
    cas_calls = {cas_answers.VALIDATORS: cas_answers.registry_calls(),
                 cas_answers.KEY_STORE: cas_answers.key_store_calls(None, bytes)}

    class _Caller:
        def __init__(self, address):
            self._address = address

        def __getattr__(self, name):
            if self._address in cas_calls:
                return cas_calls[self._address][name]

            def call(*args):
                chain.append((self._address, name, args))
                raise ChainReached(name)
            return call

    class Web3:
        def __init__(self, provider):
            self.middleware_onion = SimpleNamespace(inject=lambda *a, **k: None)
            self.eth = SimpleNamespace(block_number=30001100, contract=lambda address, abi: SimpleNamespace(
                caller=lambda block_identifier=None: _Caller(address)))

        @staticmethod
        def to_checksum_address(address):
            return address

    web3 = types.ModuleType("web3")
    middleware = types.ModuleType("web3.middleware")
    middleware.ExtraDataToPOAMiddleware = object()
    exceptions = types.ModuleType("web3.exceptions")
    exceptions.ContractLogicError = type("ContractLogicError", (Exception,), {})
    exceptions.BadFunctionCallOutput = type("BadFunctionCallOutput", (Exception,), {})
    providers = types.ModuleType("web3.providers")
    base = types.ModuleType("web3.providers.base")
    base.JSONBaseProvider = type("JSONBaseProvider", (), {})
    web3.Web3 = Web3
    return {"web3": web3, "web3.middleware": middleware, "web3.exceptions": exceptions, "web3.providers": providers,
            "web3.providers.base": base}


@pytest.fixture(autouse=True)
def clean_env():
    """Each test starts without the keys of ENV_KEYS in the environment;
    what a test or a run sets there is removed and the values held before it
    are put back."""
    saved = {key: os.environ.pop(key) for key in ENV_KEYS if key in os.environ}
    yield
    for key in ENV_KEYS:
        os.environ.pop(key, None)
    os.environ.update(saved)


def _rendered():
    source = TEMPLATE.read_text(encoding="utf-8")
    for token, value in RENDERED.items():
        source = source.replace(token, value)
    assert not re.search(r"__[A-Z][A-Z0-9_]*__", source), "every token of the template is rendered"
    return source


def _stand_ins(monkeypatch, store, chain):
    """The securelock modules loaded from src/, and the stand-ins of web3,
    swift_stream_service (whose SwiftStreamService answers `store`) and the
    CAS member's port (bounded_http.exchange) in their place."""
    monkeypatch.syspath_prepend(str(SRC))
    for name in ("models", "log_text", "etny_exec", "esr_wallet", "securelock_probe", "answered", "bounded_http",
                 "chain_rpc"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.setattr(importlib.import_module("bounded_http"), "exchange",
                        cas_answers.Member(["quote"] * 4).exchange)
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)
    monkeypatch.setattr(threading, "excepthook", threading.excepthook)
    swift = types.ModuleType("swift_stream_service")
    swift.SwiftStreamService = lambda *args, **kwargs: store
    for name, module in dict(_web3_modules(chain), swift_stream_service=swift).items():
        monkeypatch.setitem(sys.modules, name, module)


@pytest.fixture
def securelock(monkeypatch):
    """EtnySecureLock of the rendered template, executed as a module."""
    _stand_ins(monkeypatch, Store(), [])
    namespace = {"__name__": "securelock", "__file__": str(SRC / "securelock.py"), "__builtins__": builtins}
    exec(compile(_rendered(), str(TEMPLATE), "exec"), namespace)
    return namespace["EtnySecureLock"]


def run_main(monkeypatch, tmp_path, caplog, store, environment=None):
    """The template run as __main__ over `store`, with `environment` (key:
    value) in the process environment, to its exit or to its first contract
    read; the CAS session's three variables (cas_answers.environment) stand
    in the process environment while the template runs, but where
    `environment` names them. Answers the exit code (None for a run that
    ends without one, CHAIN_REACHED for a run stopped at the chain), the
    messages logged, the chain calls and the store."""
    for key, value in (environment or {}).items():
        os.environ[key] = value
    session_environment = {key: value for key, value in cas_answers.environment().items()
                           if key not in (environment or {})}
    chain = []
    _stand_ins(monkeypatch, store, chain)
    map_credential(monkeypatch, tmp_path, None)
    files = {KEY_FILE: tmp_path / "key.pem", CERT_FILE: tmp_path / "cert.pem"}
    files[KEY_FILE].write_bytes(b"the session's key")
    files[CERT_FILE].write_bytes(CERT_PEM)
    real_exists = os.path.exists
    monkeypatch.setattr(os.path, "exists", lambda path: path in files or real_exists(path))

    def open_mapped(path, *args, **kwargs):
        return builtins.open(files.get(path, path), *args, **kwargs)

    def exit_with(code=None):
        raise SystemExit(code)

    namespace = {"__name__": "__main__", "__file__": str(SRC / "securelock.py"), "__builtins__": builtins,
                 "open": open_mapped, "exit": exit_with}
    caplog.clear()
    os.environ.update(session_environment)
    with caplog.at_level(logging.INFO):
        try:
            exec(compile(_rendered(), str(TEMPLATE), "exec"), namespace)
            code = None
        except SystemExit as stop:
            code = stop.code
        except ChainReached:
            code = CHAIN_REACHED
        finally:
            for key in session_environment:
                os.environ.pop(key, None)
    return SimpleNamespace(code=code, messages=list(caplog.messages), chain=chain, store=store)


def assert_refused(run, rule, values=(), environment=None):
    """A start that ends on the road of a .env that cannot be read: the one
    line of `rule`, exit code 0, no enclave object (so nothing read from the
    chain, no task, nothing signed), nothing stored, nothing of the file in
    the environment, no key of the file and no value of it in a log line but
    the certificate's."""
    assert run.code == 0
    assert rule in run.messages
    assert run.messages[-1] == rule
    assert f"PUBLIC_CERT: {CERT_PEM.decode('ascii')}" in run.messages
    assert run.chain == []
    assert run.store.puts == []
    assert [m for m in run.messages if m.startswith("Ignoring") or m.startswith("order id")] == []
    assert {key: os.environ[key] for key in ENV_KEYS if key in os.environ} == (environment or {})
    for value in values:
        assert not any(value in message for message in run.messages if not message.startswith("PUBLIC_CERT")), value


def assert_order_started(run, order_id):
    """A start that takes the order: the enclave object made, the chain read
    with `order_id` (an int) and nothing put before that read, at which the
    stand-in stops the run."""
    assert run.store.puts == []
    assert f"order id: {order_id}" in run.messages
    assert run.chain == [(POX, "_getOrder", (order_id,))]
    assert type(run.chain[0][2][0]) is int
    assert run.code == CHAIN_REACHED


def file_values(challenge=CHALLENGE):
    """What a refused order file must not log: its challenge, order id and
    node wallet."""
    return challenge[:16], str(ORDER_ID), NODE


def load(securelock, content, caplog):
    """load_node_env over `content`: the exception it raises or None, and the
    messages logged."""
    caplog.clear()
    with caplog.at_level(logging.INFO):
        try:
            securelock.load_node_env(content.encode("utf-8") if isinstance(content, str) else content)
        except Exception as e:
            return e, list(caplog.messages)
    return None, list(caplog.messages)


# ------------------------------------------------------------- the main block

def test_the_main_block_reads_the_network_bucket_s_env_alone_then_constructs_the_enclave_object(
        monkeypatch, tmp_path, caplog):
    store = store_with(network=written(order_env()), integration=written(integration_env()))
    run = run_main(monkeypatch, tmp_path, caplog, store)
    assert_order_started(run, ORDER_ID)
    assert os.environ["ETNY_ORDER_ID"] == str(ORDER_ID)
    for key in ("ETNY_CLIENT_CHALLENGE", "ETNY_NODE_ADDRESS", "ETNY_RUN_INTEGRATION_TEST") + CHAIN_KEYS:
        assert key not in os.environ, key


def test_without_a_env_in_the_bucket_the_start_ends_on_the_road_of_a_env_that_cannot_be_read(
        monkeypatch, tmp_path, caplog):
    run = run_main(monkeypatch, tmp_path, caplog, store_with(integration=written(integration_env())))
    assert_refused(run, "No .env in SwiftStream; public key emitted, exiting (cert-harvest mode)")


def _unanswered_first(store, errors):
    """`store` whose first reads raise or answer `errors` in turn (an
    exception raised, a pair answered)."""
    answers = list(errors)
    read = store.get_file_content_bytes

    def get_file_content_bytes(bucket, name):
        if answers:
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer
        return read(bucket, name)

    store.get_file_content_bytes = get_file_content_bytes
    return store


def test_a_store_whose_host_the_resolver_does_not_know_ends_the_start_as_a_harvest_without_a_store(
        monkeypatch, tmp_path, caplog):
    error = ConnectionError("no connection")
    error.__cause__ = socket.gaierror(socket.EAI_NONAME, "getaddrinfo failed")
    store = _unanswered_first(store_with(network=written(order_env())), [error])
    run = run_main(monkeypatch, tmp_path, caplog, store)
    assert_refused(run, "No SwiftStream on this network; public key emitted, exiting (cert-harvest mode)")


def test_a_read_of_the_bucket_env_the_store_does_not_answer_is_made_again(monkeypatch, tmp_path, caplog):
    """The sleeps recorded are those of the thread that runs the template; a
    sleep of any other thread of the process is slept."""
    sleeps = []
    caller = threading.get_ident()
    real_sleep = time.sleep
    monkeypatch.setattr(time, "sleep", lambda seconds: (
        sleeps.append(seconds) if threading.get_ident() == caller else real_sleep(seconds)))
    slow_down = S3Error(code="SlowDown", message="Please reduce your request rate.", resource=".env",
                        request_id="", host_id="", response=None)
    store = _unanswered_first(store_with(network=written(order_env())),
                              [ConnectionRefusedError(111, "refused"), (False, slow_down)])
    run = run_main(monkeypatch, tmp_path, caplog, store)
    assert_order_started(run, ORDER_ID)
    assert sleeps == [1, 1]
    assert "the read of the bucket .env not answered (attempt 2): S3Error" not in run.messages
    assert "the read of the bucket .env not answered (attempt 2): NoAnswer" in run.messages


def test_the_chain_the_pox_and_the_web3_provider_are_build_constants(monkeypatch, tmp_path, caplog):
    environment = {"ETNY_CHAIN_ID": "1", "ETNY_SMART_CONTRACT_ADDRESS": "0x000000000000000000000000000000000000dEaD",
                   "ETNY_WEB3_PROVIDER": "http://other.invalid",
                   "IMAGE_REGISTRY_ADDRESS": "0x000000000000000000000000000000000000bEEF"}
    text = written(order_env()) + "".join(f"{key}={value}\n" for key, value in environment.items())
    run = run_main(monkeypatch, tmp_path, caplog, store_with(network=text), environment)
    assert_order_started(run, ORDER_ID)
    assert "chain id: 8995" in run.messages
    assert "smart contract address: " + POX in run.messages
    assert "web3 provider: http://rpc.invalid" in run.messages


# ------------------------------------------------------------- the honest files

@pytest.mark.parametrize("challenge", RUNNER_CHALLENGES, ids=["no padding", "padding of one", "padding of two"])
@pytest.mark.parametrize("probe_first", (False, True), ids=["", "with ETNY_PROBE_FIRST"])
def test_an_order_env_of_the_agent_is_taken_as_written(monkeypatch, tmp_path, caplog, securelock, challenge,
                                                       probe_first):
    text = written(order_env(challenge=challenge, probe_first=probe_first))
    error, messages = load(securelock, text, caplog)
    assert error is None
    assert os.environ["ETNY_ORDER_ID"] == str(ORDER_ID)
    keys = CHAIN_KEYS + ("ETNY_CLIENT_CHALLENGE", "ETNY_NODE_ADDRESS") + (("ETNY_PROBE_FIRST",) if probe_first else ())
    assert messages == by_name(*keys)
    for key in keys:
        assert key not in os.environ, key
    os.environ.pop("ETNY_ORDER_ID")
    assert_order_started(run_main(monkeypatch, tmp_path, caplog, store_with(network=text)), ORDER_ID)


@pytest.mark.parametrize("order_id", (0, 2 ** 64 - 1))
def test_an_order_env_of_the_agent_with_the_order_id_0_or_2_to_the_64_less_1_is_taken_and_read_exactly(
        monkeypatch, tmp_path, caplog, order_id):
    run = run_main(monkeypatch, tmp_path, caplog, store_with(network=written(order_env(order_id=order_id))))
    assert_order_started(run, order_id)
    assert os.environ["ETNY_ORDER_ID"] == str(order_id)


def test_an_order_env_of_an_agent_before_3f7af23_is_taken(securelock, caplog):
    error, messages = load(securelock, written(old_order_env()), caplog)
    assert error is None
    assert os.environ["ETNY_ORDER_ID"] == str(ORDER_ID)
    assert messages == by_name(*CHAIN_KEYS, "ETNY_CLIENT_CHALLENGE", "ETNY_NGROK_AUTHTOKEN")


@pytest.mark.parametrize("node", (True, False), ids=["with the node wallet", "before 3f7af23"])
def test_the_integration_test_s_env_which_goes_to_the_integration_bucket_is_read_without_a_refusal(
        securelock, caplog, node):
    error, messages = load(securelock, written(integration_env(node=node)), caplog)
    assert error is None
    assert os.environ["ETNY_ORDER_ID"] == "0"
    assert messages == by_name(*CHAIN_KEYS, "ETNY_RUN_INTEGRATION_TEST", *(("ETNY_NODE_ADDRESS",) if node else ()))
    assert "ETNY_RUN_INTEGRATION_TEST" not in os.environ


def test_the_probe_s_env_which_goes_to_the_integration_bucket_is_read_without_a_refusal(securelock, caplog):
    error, messages = load(securelock, written(probe_env()), caplog)
    assert error is None
    assert "ETNY_ORDER_ID" not in os.environ
    assert messages == by_name("ETNY_NODE_ADDRESS", "ETNY_STORAGE_FREE_BYTES", "ETNY_EPC_MIB")


def test_the_certificate_harvest_env_of_etny_nodenithy_is_read_by_the_order_rule(monkeypatch, tmp_path, caplog):
    # etny-nodenithy's .gitlab/run.sh writes it into that image's bucket in
    # its own pipeline; its challenge's line is its last.
    run = run_main(monkeypatch, tmp_path, caplog, store_with(network=harvest_env(ORDER_ID, CHALLENGE)))
    assert_refused(run, ADJACENCY_REFUSED, file_values())


# ------------------------------------------------------------- the line after the challenge's is the order id's

@pytest.mark.parametrize("text", [
    with_lines_between([""]),
    with_lines_between(["", ""]),
    with_lines_between(["words of a line"]),
    with_lines_between(["QUJD", "RUZH"]),
    with_lines_between(["ETNY_PROBE_FIRST=1"]),
    written(old_order_env()).replace(f"ETNY_CLIENT_CHALLENGE={CHALLENGE}\n",
                                     f"ETNY_CLIENT_CHALLENGE={CHALLENGE}\nETNY_NODE_ADDRESS=0x{'1' * 40}\n"),
    with_lines_between(["ETNY_WEB3_PROVIDER2=http://other"]),
    with_lines_between(["ETNY_MODE=PUBLIC_KEY"]),
    written(without(order_env(), "ETNY_CLIENT_CHALLENGE")) + f"ETNY_CLIENT_CHALLENGE={CHALLENGE}\n",
    f"ETNY_ORDER_ID={ORDER_ID}\nETNY_CLIENT_CHALLENGE={CHALLENGE}",
    f"ETNY_CLIENT_CHALLENGE={CHALLENGE}\n" + written(order_env()),
    written(order_env()) + f"ETNY_CLIENT_CHALLENGE={CHALLENGE}\n",
], ids=["an empty line between ETNY_CLIENT_CHALLENGE's and ETNY_ORDER_ID's", "two empty lines between them",
        "a line without = between them", "two lines without = between them",
        "an ETNY_PROBE_FIRST line between them",
        "an ETNY_NODE_ADDRESS line between them, in the layout of an agent before 3f7af23",
        "a line of a key outside the allowlist between them", "an ETNY_MODE line between them",
        "the challenge's line last", "the challenge's line last, without an LF",
        "the challenge twice, equal, the first line", "the challenge twice, equal, after other lines"])
def test_a_file_whose_line_after_etny_client_challenge_s_is_not_etny_order_id_s_is_refused(
        monkeypatch, tmp_path, caplog, text):
    assert_refused(run_main(monkeypatch, tmp_path, caplog, store_with(network=text)), ADJACENCY_REFUSED,
                   file_values())


def test_etny_order_id_on_two_lines_one_of_them_right_after_etny_client_challenge_s_is_refused_by_the_one_line_rule(
        monkeypatch, tmp_path, caplog):
    store = store_with(network=with_lines_between(["ETNY_ORDER_ID=6"]))
    assert_refused(run_main(monkeypatch, tmp_path, caplog, store), TWICE_REFUSED, (CHALLENGE[:16], NODE))


@pytest.mark.parametrize("text", [
    written(order_env(), end="\r\n"),
    written(order_env()).replace(f"ETNY_CLIENT_CHALLENGE={CHALLENGE}\n", f"ETNY_CLIENT_CHALLENGE={CHALLENGE}\r\n"),
    written(integration_env(), end="\r\n"),
    written(order_env())[:-1],
], ids=["CR LF lines", "the challenge's line ended by CR LF", "CR LF lines of the integration test",
        "no final LF"])
def test_crlf_lines_are_read_as_lf_lines_and_a_file_without_a_final_lf_to_its_last_line(securelock, caplog, text):
    # The securelock takes no challenge, so a CR the challenge's line keeps
    # changes nothing it takes.
    error, _ = load(securelock, text, caplog)
    assert error is None
    assert os.environ["ETNY_ORDER_ID"] == ("0" if "INTEGRATION" in text else str(ORDER_ID))


# ------------------------------------------------------------- a key as it stands

@pytest.mark.parametrize("line", [
    " ETNY_ORDER_ID=6", "ETNY_ORDER_ID =6", "\tETNY_ORDER_ID=6", NBSP + "ETNY_ORDER_ID=6", BOM + "ETNY_ORDER_ID=6",
    "ETNY_ORDER_ID" + NEL + "=6", "\x1cETNY_ORDER_ID=6", "ETNY_ORDER_ID" + LINE_SEPARATOR + "=6",
], ids=["a space before", "a space before the =", "a TAB before", "a no-break space before",
        "a byte order mark before", "NEL after", "FS before", "U+2028 after"])
def test_a_key_that_is_an_admitted_key_with_white_space_at_its_ends_refuses_the_file(
        monkeypatch, tmp_path, caplog, line):
    store = store_with(network=written(order_env()) + line + "\n")
    assert_refused(run_main(monkeypatch, tmp_path, caplog, store),
                   ".env refused: a key is ETNY_ORDER_ID with white space at its ends", file_values())


def test_a_key_the_securelock_does_not_take_with_white_space_at_its_ends_is_counted_and_not_taken(securelock,
                                                                                                    caplog):
    text = (written(order_env()) + "ETNY_CLIENT_CHALLENGE" + LINE_SEPARATOR + "=QQ==\n"
            + "\x1cETNY_PROBE_FIRST=1\n ETNY_MODE=PUBLIC_KEY\n")
    error, messages = load(securelock, text, caplog)
    assert error is None
    assert os.environ["ETNY_ORDER_ID"] == str(ORDER_ID)
    assert "Ignoring 3 .env lines whose key no writer writes" in messages


def test_a_key_is_the_text_before_the_first_equals_sign_nothing_trimmed_and_hash_begins_no_comment(securelock,
                                                                                                    caplog):
    text = ("#ETNY_ORDER_ID=9\n# a=b\n" + written(order_env())
            + "export ETNY_ORDER_ID=6\netny_order_id=6\nETNY_ORDER_ID2=6\n ETNY_X=6\n")
    error, messages = load(securelock, text, caplog)
    assert error is None
    assert os.environ["ETNY_ORDER_ID"] == str(ORDER_ID)
    assert messages == by_name(*CHAIN_KEYS, "ETNY_CLIENT_CHALLENGE", "ETNY_NODE_ADDRESS") + [
        "Ignoring 6 .env lines whose key no writer writes"]


def test_a_value_is_the_rest_of_the_line_as_it_stands(securelock, caplog):
    error, _ = load(securelock, written(order_env(order_id="00169")), caplog)
    assert error is None
    assert os.environ["ETNY_ORDER_ID"] == "00169"


def test_lines_without_an_equals_sign_and_empty_lines_are_passed_over_outside_the_challenge_and_the_order_id(
        securelock, caplog):
    error, _ = load(securelock, "\nno equals sign\n\n" + written(order_env()) + "\n", caplog)
    assert error is None
    assert os.environ["ETNY_ORDER_ID"] == str(ORDER_ID)


# ------------------------------------------------------------- one line per key

@pytest.mark.parametrize("text", [
    written(order_env()) + f"ETNY_ORDER_ID={ORDER_ID + 1}\n",
    written(order_env()) + f"ETNY_ORDER_ID={ORDER_ID}\n",
    f"ETNY_ORDER_ID={ORDER_ID}\n" + written(order_env()),
], ids=["the order id twice", "the order id twice, equal", "the order id twice, equal, the first line"])
def test_an_admitted_key_on_two_lines_refuses_the_file(monkeypatch, tmp_path, caplog, text):
    assert_refused(run_main(monkeypatch, tmp_path, caplog, store_with(network=text)), TWICE_REFUSED,
                   (CHALLENGE[:16], NODE))


def test_a_key_the_securelock_does_not_take_may_stand_on_two_lines(securelock, caplog):
    text = (written(order_env(probe_first=True)) + f"ETNY_CHAIN_ID=1\nETNY_NODE_ADDRESS={NODE}\nETNY_PROBE_FIRST=1\n"
            + "ETNY_MODE=PRODUCTION\nETNY_MODE=PRODUCTION\n")
    error, _ = load(securelock, text, caplog)
    assert error is None
    assert os.environ["ETNY_ORDER_ID"] == str(ORDER_ID)


@pytest.mark.parametrize("value", ("1", "0", ""))
def test_the_integration_switch_in_the_network_bucket_is_not_taken_and_logged_by_name(securelock, caplog, value):
    error, messages = load(securelock, written(order_env()) + f"ETNY_RUN_INTEGRATION_TEST={value}\n", caplog)
    assert error is None
    assert "ETNY_RUN_INTEGRATION_TEST" not in os.environ
    assert messages[-1] == "Ignoring non-allowlisted .env key from the node bucket: ETNY_RUN_INTEGRATION_TEST"


# ------------------------------------------------------------- the form

@pytest.mark.parametrize("order_id", ["+1", "-1", " 1", "1 ", "1a", "a", "0x1", "1" * 21, "", chr(0x0663), '"7"',
                                      "7\x00", "7\r\r", "1_000"],
                         ids=["a sign", "a minus", "a space before", "a space after", "a letter after", "a letter",
                              "hex", "21 digits", "empty", "an Arabic-Indic digit", "in quotes", "a NUL after",
                              "two CRs before the LF of its line", "an underscore"])
def test_an_order_id_that_is_not_1_to_20_decimal_digits_refuses_the_file(monkeypatch, tmp_path, caplog, order_id):
    store = store_with(network=written(order_env(order_id=order_id)))
    assert_refused(run_main(monkeypatch, tmp_path, caplog, store), ORDER_ID_REFUSED, (CHALLENGE[:16], NODE))


def test_an_order_id_on_a_last_line_ended_by_a_cr_alone_refuses_the_file(monkeypatch, tmp_path, caplog):
    text = written(without(order_env(), "ETNY_NODE_ADDRESS"))[:-1] + "\r"
    assert_refused(run_main(monkeypatch, tmp_path, caplog, store_with(network=text)), ORDER_ID_REFUSED,
                   (CHALLENGE[:16],))


@pytest.mark.parametrize("order_id, value", [("0", 0), ("00169", 169), ("9" * 20, 10 ** 20 - 1)])
def test_an_order_id_of_1_to_20_decimal_digits_is_taken_and_read_as_its_number(monkeypatch, tmp_path, caplog,
                                                                               order_id, value):
    run = run_main(monkeypatch, tmp_path, caplog, store_with(network=written(order_env(order_id=order_id))))
    assert_order_started(run, value)


# ------------------------------------------------------------- the process environment

def test_a_key_of_the_process_environment_keeps_its_value_and_the_file_is_refused_all_the_same(
        monkeypatch, tmp_path, caplog):
    run = run_main(monkeypatch, tmp_path, caplog, store_with(network=written(order_env())), {"ETNY_ORDER_ID": "7"})
    assert_order_started(run, 7)
    os.environ.pop("ETNY_ORDER_ID")
    run = run_main(monkeypatch, tmp_path, caplog, store_with(network=written(order_env(order_id="-1"))),
                   {"ETNY_ORDER_ID": "7"})
    assert_refused(run, ORDER_ID_REFUSED, (CHALLENGE[:16], NODE), environment={"ETNY_ORDER_ID": "7"})


@pytest.mark.parametrize("value", ["12abc", " 12", "0x10", "-5", chr(0x0667), "1" * 21, "1_2"],
                         ids=["a letter after", "a space before", "hex", "a minus", "an Arabic-Indic digit",
                              "21 digits", "an underscore"])
def test_a_value_of_the_process_environment_outside_its_form_ends_the_start_as_a_refused_file_does(
        monkeypatch, tmp_path, caplog, value):
    run = run_main(monkeypatch, tmp_path, caplog, store_with(network=written(order_env())), {"ETNY_ORDER_ID": value})
    assert_refused(run, "process environment refused: ETNY_ORDER_ID is not 1 to 20 decimal digits", file_values(),
                   environment={"ETNY_ORDER_ID": value})


# ------------------------------------------------------------- the file

def test_a_file_of_131072_bytes_is_read_and_one_of_131073_bytes_refused(monkeypatch, tmp_path, caplog, securelock):
    head = written(order_env())

    def padded(extra):
        return head + "X=" + "a" * (131072 - len(head) - 3 + extra) + "\n"

    assert len(padded(0).encode("utf-8")) == 131072
    error, messages = load(securelock, padded(0), caplog)
    assert error is None
    assert "Ignoring 1 .env lines whose key no writer writes" in messages
    os.environ.pop("ETNY_ORDER_ID")
    assert_refused(run_main(monkeypatch, tmp_path, caplog, store_with(network=padded(1))), TOO_LONG, file_values())


@pytest.mark.parametrize("content", [
    written(order_env()).encode("ascii") + b"X=\xff\n",
    written(order_env(challenge="Q\xff==")).encode("latin-1"),
    written(order_env()).encode("ascii") + b"X=\xc0\x8a",
    written(order_env()).encode("ascii") + b"X=\xed\xa0\x80\n",
    written(order_env()).encode("ascii") + b"X=\xe2\x80",
    b"\xff\xfe" + written(order_env()).encode("utf-16-le"),
], ids=["0xff in a line outside the allowlist", "0xff in the challenge", "an overlong LF", "a surrogate",
        "a sequence cut off at the end", "UTF-16LE text with its byte order mark"])
def test_a_file_that_is_not_utf8_is_refused_and_no_line_logged_holds_a_byte_of_it(monkeypatch, tmp_path, caplog,
                                                                                   content):
    assert_refused(run_main(monkeypatch, tmp_path, caplog, store_with(network=content)), NOT_UTF8,
                   file_values() + (chr(0xfffd), "0xff", "position", "codec"))


def test_a_key_outside_the_allowlist_is_logged_by_name_where_a_writer_writes_it_and_counted_otherwise(securelock,
                                                                                                    caplog):
    text = written(order_env()) + "ETNY_NGROK_AUTHTOKEN=secret\nsecret words=more\nETNY_X=secret\n"
    error, messages = load(securelock, text, caplog)
    assert error is None
    assert messages == by_name(*CHAIN_KEYS, "ETNY_CLIENT_CHALLENGE", "ETNY_NODE_ADDRESS", "ETNY_NGROK_AUTHTOKEN") + [
        "Ignoring 2 .env lines whose key no writer writes"]
    assert not any("secret" in message or CHALLENGE[:16] in message or str(ORDER_ID) in message
                   for message in messages)


class Response:
    """A MinIO object's response that streams `chunks`, its headers stating
    their length and an ETag."""

    def __init__(self, chunks):
        self.chunks = chunks
        self.headers = {"Content-Length": str(sum(len(chunk) for chunk in chunks)), "ETag": '"e7a9"'}

    def stream(self, amt):
        yield from self.chunks

    def close(self):
        pass

    def release_conn(self):
        pass


def streaming_store(monkeypatch, objects):
    """src/swift_stream_service.py's SwiftStreamService, its directory on
    sys.path, over a MinIO client that streams `objects` ((bucket, name) ->
    the chunks of its bytes) and raises S3Error NoSuchKey for any other
    object."""
    monkeypatch.syspath_prepend(str(SRC))
    spec = importlib.util.spec_from_file_location("securelock_swift_stream_service", SRC / "swift_stream_service.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    store = module.SwiftStreamService("localhost:9000", "access", "secret")

    class Client:
        def get_object(self, bucket, name):
            if (bucket, name) not in objects:
                raise S3Error(code="NoSuchKey", message="The specified key does not exist.", resource=name,
                              request_id="", host_id="", response=SimpleNamespace(status=404))
            return Response(objects[(bucket, name)])

    store.client = Client()
    return store


def test_the_reader_takes_the_bytes_the_store_joins_from_the_object_s_stream(monkeypatch, tmp_path, caplog):
    content = (written(order_env()) + "ETNY_X=caf" + chr(0xe9) + "\n").encode("utf-8")
    split = len(content) - 2
    store = streaming_store(monkeypatch, {(BUCKET, ".env"): [content[:split], content[split:]]})
    store.puts = []
    store.put_file_content = lambda bucket, name, path, data=None: (store.puts.append((bucket, name)), (True, ""))[1]
    store.create_bucket = lambda bucket: (True, "")
    run = run_main(monkeypatch, tmp_path, caplog, store)
    assert_order_started(run, ORDER_ID)
    assert "Ignoring 1 .env lines whose key no writer writes" in run.messages
    os.environ.pop("ETNY_ORDER_ID")
    store = streaming_store(monkeypatch, {(BUCKET, ".env"): [written(order_env()).encode("ascii"), b"X=\xff\n"]})
    store.puts = []
    assert_refused(run_main(monkeypatch, tmp_path, caplog, store), NOT_UTF8, file_values())


def test_an_ending_store_s_answers_of_the_bucket_env_are_no_env_and_no_absence_of_one(monkeypatch, tmp_path, caplog):
    """A 200 over an empty body with no ETag, then a 500 whose body names
    NoSuchKey: the .env is read again after each, and the order starts."""
    store = streaming_store(monkeypatch, {(BUCKET, ".env"): [written(order_env()).encode("ascii")]})
    store.puts = []
    empty = Response([])
    del empty.headers["ETag"]
    unavailable = S3Error(code="NoSuchKey", message="m", resource=".env", request_id="", host_id="",
                          response=SimpleNamespace(status=500))
    answers, get_object = [empty, unavailable], store.client.get_object

    def wrong_at_first(bucket, name):
        if not answers:
            return get_object(bucket, name)
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer
    store.client.get_object = wrong_at_first
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    run = run_main(monkeypatch, tmp_path, caplog, store)
    assert_order_started(run, ORDER_ID)
    assert [message for message in run.messages if "not answered" in message] == [
        f"the read of the bucket .env not answered (attempt {attempt}): NoAnswer" for attempt in (1, 2)]


# ------------------------------------------------------------- read_env_file

def test_read_env_file_answers_the_lines_it_takes_and_the_keys_it_does_not(securelock):
    read = securelock.read_env_file
    assert read(b"ETNY_ORDER_ID=4101\r\nETNY_X=secret\r\nETNY_MODE=PRODUCTION") == (
        {"ETNY_ORDER_ID": "4101"}, ["ETNY_X", "ETNY_MODE"])
    assert read(b"") == ({}, [])
    assert read(written(order_env()).encode("ascii")) == (
        {"ETNY_ORDER_ID": str(ORDER_ID)}, list(CHAIN_KEYS) + ["ETNY_CLIENT_CHALLENGE", "ETNY_NODE_ADDRESS"])


def test_a_refusal_names_its_rule_and_no_value_of_the_file(securelock):
    for content, rule in (
            ("ETNY_ORDER_ID=4101\nETNY_ORDER_ID=4101\n", TWICE_REFUSED),
            ("ETNY_ORDER_ID=4101x\nETNY_X=secret\n", ORDER_ID_REFUSED),
            (f"ETNY_CLIENT_CHALLENGE={CHALLENGE}\n\nETNY_ORDER_ID=1\n", ADJACENCY_REFUSED),
            ("ETNY_ORDER_ID =1\n", ".env refused: a key is ETNY_ORDER_ID with white space at its ends")):
        with pytest.raises(ValueError) as refused:
            securelock.read_env_file(content.encode("utf-8"))
        assert str(refused.value) == rule
        for value in (CHALLENGE[:8], "4101", "secret", "ETNY_X"):
            assert value not in str(refused.value)
