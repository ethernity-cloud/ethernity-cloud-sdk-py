"""With saved state on, ecld-publish says before the registration that the
version starts with empty saved state, with the number of keys the state
wallet of the version before committed (keyCount of the state registry);
it asks in a terminal where that wallet committed any, and goes on without
one. ImageRegistry.state_key_count reads keyCount from a JSON-RPC stand-in
on the loopback; the publish runs over the chain stand-in of
test_publish_build_gate.py. No docker, no chain."""
import importlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from eth_utils import keccak

from ethernity_cloud_sdk_py.commands.config import Config
from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from tests.litvm_checkout import litvm_checkout, not_held, shown_at
from tests.test_publish_build_gate import IMAGE_CID, _Chain, _publish_module, _two_step_publish, securelock_image

WALLET = "0x" + "5e" * 20
STATE_REGISTRY = BlockchainNetworks.get_esr_contract_address("BLOXBERG_TESTNET")


class _StateChain(_Chain):
    """_Chain with the state registry's keyCount answering `keys`, or raising
    it where it is an exception."""

    def __init__(self, keys=0, **kwargs):
        super().__init__(**kwargs)
        self.keys = keys

    def state_key_count(self, state_registry, wallet):
        self.steps.append(("keyCount", state_registry, wallet))
        if isinstance(self.keys, Exception):
            raise self.keys
        return self.keys


def _esr_publish(monkeypatch, tmp_path, wallet=WALLET, enabled=True, terminal=None):
    """The publish module with saved state on (or off) and `wallet` as the
    state wallet of the version before; `terminal` the answer a terminal
    gives, None for no terminal."""
    publish = _publish_module(monkeypatch, tmp_path, ESR={
        "enabled": enabled, "contract_address": STATE_REGISTRY, "wallet_address": wallet},
        BUILD_STATE_REGISTRY=STATE_REGISTRY)
    asked = []
    monkeypatch.setattr(publish, "non_interactive", lambda: terminal is None)
    monkeypatch.setattr(publish, "prompt_options", lambda message, options, default: asked.append(message) or terminal)
    return publish, asked


@pytest.mark.parametrize("terminal", [None, "y", "yes"])
def test_the_notice_names_the_keys_of_the_version_before_and_the_publish_goes_on(monkeypatch, tmp_path, capsys,
                                                                                 securelock_image, terminal):
    publish, asked = _esr_publish(monkeypatch, tmp_path, terminal=terminal)
    chain = _StateChain(keys=3)
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    assert chain.steps[:2] == [("keyCount", STATE_REGISTRY, WALLET), "register"]
    out = capsys.readouterr().out
    assert "A new version starts with empty saved state" in out
    assert f"The version before saved 3 key(s) under its state wallet {WALLET}" in out
    assert len(asked) == (0 if terminal is None else 1)


@pytest.mark.parametrize("answer", ["n", "no"])
def test_a_terminal_that_answers_no_ends_the_publish_with_nothing_registered(monkeypatch, tmp_path, capsys,
                                                                             securelock_image, answer):
    publish, asked = _esr_publish(monkeypatch, tmp_path, terminal=answer)
    chain = _StateChain(keys=3)
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] == 1
    assert asked == ["\tPublish this version with empty saved state? [y/N]:"]
    assert chain.sends == [] and "register" not in chain.steps
    assert "Nothing was registered." in capsys.readouterr().out


def test_a_version_before_that_saved_no_key_is_told_and_not_asked(monkeypatch, tmp_path, capsys, securelock_image):
    publish, asked = _esr_publish(monkeypatch, tmp_path, terminal="n")
    chain = _StateChain(keys=0)
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    assert asked == []
    assert f"The version before saved 0 key(s) under its state wallet {WALLET}" in capsys.readouterr().out


def test_without_a_state_wallet_of_a_version_before_no_count_is_read(monkeypatch, tmp_path, capsys, securelock_image):
    publish, asked = _esr_publish(monkeypatch, tmp_path, wallet="", terminal="n")
    chain = _StateChain(keys=3)
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    assert not any(isinstance(step, tuple) and step[0] == "keyCount" for step in chain.steps) and asked == []
    out = capsys.readouterr().out
    assert "A new version starts with empty saved state" in out
    assert "No state wallet of a version before is recorded in .config.json." in out


def test_a_count_that_cannot_be_read_ends_the_publish_before_the_registration(monkeypatch, tmp_path, capsys,
                                                                            securelock_image):
    publish, _ = _esr_publish(monkeypatch, tmp_path)
    chain = _StateChain(keys=ConnectionError("no answer"))
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] == 1
    assert chain.sends == []
    assert f"Could not read the keys the version before saved (keyCount of {WALLET}): no answer" in (
        capsys.readouterr().out)


def test_nothing_is_said_with_saved_state_off_or_for_an_image_registered_already(monkeypatch, tmp_path, capsys,
                                                                                 securelock_image):
    publish, _ = _esr_publish(monkeypatch, tmp_path, enabled=False)
    chain = _StateChain(keys=3)
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    assert "empty saved state" not in capsys.readouterr().out
    publish, _ = _esr_publish(monkeypatch, tmp_path)
    chain = _StateChain(keys=3)
    chain.images[IMAGE_CID] = {"compose": "", "peer": "", "session": ""}
    publish.image_registry = chain
    publish.saved_state_notice(IMAGE_CID)
    assert chain.steps == [] and "empty saved state" not in capsys.readouterr().out


# ------------------------------------------------------------- keyCount on chain

ENCLAVE = "0x" + "ab" * 20
state = {"calls": []}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        call = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        if call["method"] == "eth_chainId":
            answer = {"jsonrpc": "2.0", "id": call["id"], "result": "0x2323"}
        else:
            state["calls"].append(call["params"][0])
            answer = {"jsonrpc": "2.0", "id": call["id"], "result": "0x" + "00" * 31 + "07"}
        out = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


@pytest.fixture
def rpc_url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_state_key_count_is_key_count_of_the_wallet_at_the_state_registry(monkeypatch, tmp_path, rpc_url):
    (tmp_path / ".config.json").write_text(json.dumps({
        "PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "DAPP_TYPE": "Pynithy", "VERSION": 1}),
        encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    module = importlib.import_module("ethernity_cloud_sdk_py.commands.pynithy.run.image_registry")
    cfg = Config(tmp_path / ".config.json")
    cfg.load()
    monkeypatch.setattr(module, "config", cfg)
    registry = module.ImageRegistry()
    registry.provider = registry.new_provider(rpc_url)
    state["calls"] = []
    assert registry.state_key_count(STATE_REGISTRY, ENCLAVE) == 7
    (call,) = state["calls"]
    assert call["to"].lower() == STATE_REGISTRY.lower()
    assert call["data"] == "0x" + keccak(text="keyCount(address)")[:4].hex() + "00" * 12 + "ab" * 20


def test_the_key_count_fragment_is_the_state_registry_s():
    checkout = litvm_checkout()
    data = None if checkout is None else shown_at(checkout, "abi/EnclaveStateRegistry.json")
    if data is None:
        pytest.skip(not_held())
    abi = json.loads(data)
    abi = abi["abi"] if isinstance(abi, dict) else abi
    from ethernity_cloud_sdk_py.commands.pynithy.run.image_registry import KEY_COUNT_ABI
    (entry,) = [e for e in abi if e.get("name") == "keyCount"]
    strip = lambda params: [{"name": p["name"], "type": p["type"]} for p in params]
    assert KEY_COUNT_ABI == [{"type": "function", "name": "keyCount", "stateMutability": entry["stateMutability"],
                              "inputs": strip(entry["inputs"]), "outputs": strip(entry["outputs"])}]
