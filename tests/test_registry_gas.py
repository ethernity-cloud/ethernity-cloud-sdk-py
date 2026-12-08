"""Every transaction the image registry is sent (addImage, registerImage,
setImageCert, changeImageRewardAddress) carries the node's gas estimate plus
30% as its gas limit, on every network, the rule of @ethernity-cloud/sdk-js's
registry writes: a fixed limit of 9,000,000 fits no bloxberg block (10,000,000
gas) that carries more than 1,000,000 gas of other transactions. A simulation
that reverts, or a gas estimate the node does not give, stops the transaction
before anything is signed or sent. No network: web3 and the registry contract
are the stand-ins of tests/test_fee_ceiling.py, at a base fee of 0."""
import importlib
import re
import types
from pathlib import Path

import pytest
from web3 import Web3
from web3.exceptions import ContractLogicError

from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from tests.test_fee_ceiling import ESTIMATE, GAS_LIMIT, _addimage_registration, _Fn, _image_registry, _Web3

NETWORKS = pytest.mark.parametrize("network", list(BlockchainNetworks), ids=lambda member: member.name)
BLOXBERG = BlockchainNetworks.BLOXBERG_TESTNET
POLYGON = BlockchainNetworks.POLYGON_MAINNET
OWNER = "0x" + "77" * 20
REWARD = "0x" + "88" * 20
ALREADY = "execution reverted: Image hash is already in registry"
# What a send asks of the chain once its transaction is built.
SENT = ["sign_transaction", "send_raw_transaction", "wait_for_transaction_receipt"]


def _module():
    return importlib.import_module("ethernity_cloud_sdk_py.commands.pynithy.run.image_registry")


class _Chain(_Web3):
    """_Web3 at a base fee of 0, with web3's address checksum."""
    to_checksum_address = staticmethod(Web3.to_checksum_address)

    def __init__(self):
        super().__init__(0)


class _NoEstimate(_Fn):
    """A contract function whose simulation passes and whose gas estimate
    raises `error`."""

    def __init__(self, error):
        super().__init__()
        self.error = error

    def estimate_gas(self, tx):
        self.estimated.append(tx)
        raise self.error


NOT_FOUND = ContractLogicError("execution reverted: Image not found")


class _Reverts(_Fn):
    """A contract function whose simulation reverts with NOT_FOUND."""

    def call(self, tx):
        raise NOT_FOUND


def _registry_of(monkeypatch, tmp_path, network, **functions):
    """An ImageRegistry of `network` over _Chain, whose contract holds
    `functions`, each a callable giving a contract function."""
    w3 = _Chain()
    registry = _image_registry(monkeypatch, tmp_path, network, w3)
    registry.image_registry_contract = types.SimpleNamespace(functions=types.SimpleNamespace(**functions))
    return registry, w3


def test_the_gas_limit_is_the_estimate_plus_30_percent():
    module = _module()
    assert (module.GAS_HEADROOM_NUMERATOR, module.GAS_HEADROOM_DENOMINATOR) == (13, 10)
    assert GAS_LIMIT == ESTIMATE * 13 // 10 == 1_396_632


@NETWORKS
def test_a_registry_send_is_estimated_from_the_publishing_wallet_and_takes_the_estimate_plus_30_percent(
        monkeypatch, tmp_path, network):
    w3 = _Chain()
    registry = _image_registry(monkeypatch, tmp_path, network, w3)
    function = _Fn()
    assert registry._send(function, "Registering demo v3") is True
    assert function.estimated == [{"from": registry.acct.address}]
    assert [options["gas"] for options in function.built] == [GAS_LIMIT]
    assert function.built[0]["chainId"] == network.chain_id
    assert w3.eth.calls[-3:] == SENT


@NETWORKS
def test_the_addimage_registration_takes_the_estimate_plus_30_percent_under_both_version_keys(
        monkeypatch, tmp_path, network):
    """No fixed limit on bloxberg (9,000,000 before) or elsewhere (1,200,000)."""
    w3 = _Chain()
    registry, function, waits = _addimage_registration(monkeypatch, tmp_path, network, w3)
    assert registry.register_securelock_image("certificate") is True
    assert [options["gas"] for options in function.built] == [GAS_LIMIT, GAS_LIMIT]
    assert function.estimated == 2 * [{"from": registry.acct.address}]
    assert waits == [5, 5]


@pytest.mark.parametrize("network", [BLOXBERG, POLYGON], ids=lambda member: member.name)
def test_register_image_set_image_cert_and_the_reward_address_take_the_estimate_plus_30_percent(
        monkeypatch, tmp_path, network):
    functions = {name: _Fn() for name in ("registerImage", "setImageCert", "changeImageRewardAddress")}
    registry, _ = _registry_of(
        monkeypatch, tmp_path, network,
        registerImage=lambda *arguments: functions["registerImage"],
        setImageCert=lambda *arguments: functions["setImageCert"],
        changeImageRewardAddress=lambda *arguments: functions["changeImageRewardAddress"],
        getRewardAddress=lambda ipfs_hash: types.SimpleNamespace(call=lambda: OWNER))
    monkeypatch.setattr(registry, "image_name_owner", lambda name: None)
    monkeypatch.setattr(registry, "get_image_details", lambda ipfs_hash: None)
    assert registry.register_image("QmImage", "QmCompose", "") is True
    monkeypatch.setattr(registry, "get_image_details",
                        lambda ipfs_hash: types.SimpleNamespace(owner=registry.acct.address, public_key=""))
    assert registry.set_image_cert("QmImage", "certificate") is True
    registry.set_reward_address("QmImage", REWARD)
    for name, function in functions.items():
        assert [options["gas"] for options in function.built] == [GAS_LIMIT], name
        assert function.estimated == [{"from": registry.acct.address}], name


@pytest.mark.parametrize("error", [
    pytest.param(ContractLogicError(ALREADY), id="revert"),
    pytest.param(ValueError({"code": -32015, "message": "Transaction execution error."}), id="node error"),
])
@pytest.mark.parametrize("network", [BLOXBERG, POLYGON], ids=lambda member: member.name)
def test_an_estimate_the_node_does_not_give_stops_the_send_before_anything_is_signed(
        monkeypatch, tmp_path, network, error):
    """RegistryRefusal with the transaction and the node's reason; no nonce
    read, no fee read, nothing built, signed or sent."""
    w3 = _Chain()
    registry = _image_registry(monkeypatch, tmp_path, network, w3)
    function = _NoEstimate(error)
    with pytest.raises(_module().RegistryRefusal) as refusal:
        registry._send(function, "Registering demo v3 as QmImage")
    assert str(refusal.value) == (
        f"Registering demo v3 as QmImage: no gas estimate, the transaction would revert ({error})")
    assert function.estimated == [{"from": registry.acct.address}]
    assert function.built == []
    assert w3.eth.calls == []


def test_a_simulation_that_reverts_stops_the_send_before_the_estimate(monkeypatch, tmp_path):
    w3 = _Chain()
    registry = _image_registry(monkeypatch, tmp_path, BLOXBERG, w3)
    function = _Reverts()
    with pytest.raises(_module().RegistryRefusal) as refusal:
        registry._send(function, "Registering demo v3")
    assert str(refusal.value) == f"Registering demo v3: the image registry refuses it ({NOT_FOUND})"
    assert function.estimated == [] and function.built == []
    assert w3.eth.calls == []


def test_an_estimate_refused_at_the_addimage_registration_ends_it_at_once(monkeypatch, tmp_path):
    """One wait and one estimate: the refusal is not tried again, and nothing
    is built, signed or sent."""
    w3 = _Chain()
    registry, _, waits = _addimage_registration(monkeypatch, tmp_path, BLOXBERG, w3)
    function = _NoEstimate(ValueError("out of gas"))
    registry.image_registry_contract = types.SimpleNamespace(
        functions=types.SimpleNamespace(addImage=lambda *arguments: function))
    with pytest.raises(_module().RegistryRefusal) as refusal:
        registry.register_securelock_image("certificate")
    assert str(refusal.value) == (
        "Registering demo v3 as QmImage: no gas estimate, the transaction would revert (out of gas)")
    assert len(function.estimated) == 1 and function.built == []
    assert w3.eth.calls == []
    assert waits == [5]


def test_an_image_already_in_the_registry_is_skipped_at_the_estimate(monkeypatch, tmp_path, capsys):
    """Under each version key, with nothing sent."""
    w3 = _Chain()
    registry, _, waits = _addimage_registration(monkeypatch, tmp_path, BLOXBERG, w3)
    function = _NoEstimate(ContractLogicError(ALREADY))
    registry.image_registry_contract = types.SimpleNamespace(
        functions=types.SimpleNamespace(addImage=lambda *arguments: function))
    assert registry.register_securelock_image("certificate") is None
    out = capsys.readouterr().out
    for version_key in ("v3", "1"):
        assert f"securelock already registered under version '{version_key}' (skipping)" in out
    assert function.built == [] and w3.eth.calls == []
    assert waits == [5, 5]


def test_the_module_names_no_gas_limit_but_a_plain_transfers():
    """The only integer of five digits or more in image_registry.py is 21000,
    the gas of the native transfer of the ESR funding (transfer_native)."""
    source = Path(_module().__file__).read_text(encoding="utf-8")
    assert set(re.findall(r"\b\d[\d_]{4,}\b", source)) == {"21000"}
