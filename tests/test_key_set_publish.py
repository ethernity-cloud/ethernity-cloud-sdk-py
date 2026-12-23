"""The securelock's suite-2 key set at ecld-publish
(commands/pynithy/key_set_publish.py, the publish's _write_key_set and
_check_key_set, ImageRegistry's key-set reads and write) against
pox-smart-contract-litvm spec/key-set.json at SOURCE_COMMIT (read by
tests/litvm_checkout.suite2_spec): the road of every network of the SDK, a
network that is neither CAS-attested nor -unsafe refused (a self-signing
image of an entry that is not -unsafe gets no key set and no certificate),
and the refusal of a network type and a trustedzone name that disagree; the
session name that gets no record refused before anything starts; the key
of every harvest output; the value at the members' record's version, or at
keyVersion 1 on the -unsafe road, and a key that is not the members'
refused; the wait for the record; the read-back with the readers' checks,
and the read-back until the value is seen; the key set written once; and the
publish's steps on the -unsafe road (registration, EPC need, harvest, key
set, read-back, the network's pins, certificate), and on a registry without
key sets."""
import hashlib
import importlib
import json
from types import SimpleNamespace

import pytest

from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from ethernity_cloud_sdk_py.commands.pynithy import key_set_publish as ksp
from ethernity_cloud_sdk_py.commands.spinner import Spinner
from tests.litvm_checkout import suite2_spec
from tests.test_publish_build_gate import (COMPOSE_CID, DIGEST, IMAGE_CID, KEY, SESSION, SIGNED, _Chain, _IPFS,
                                           _Registry, _publish_module, _two_step_publish)


def unhex(text):
    return bytes.fromhex(text[2:] if text.startswith("0x") else text)


@pytest.fixture(scope="module")
def v():
    return suite2_spec("key-set.json")["vectors"]


def test_the_road_of_every_network_of_the_sdk():
    roads = {}
    for member in BlockchainNetworks:
        trustedzone = member.template_image["Pynithy"].trusted_zone_image
        try:
            roads[member.name] = ksp.road(member, trustedzone)
        except ksp.KeySetRefusal:
            roads[member.name] = "refused"
    assert roads == {
        "BLOXBERG_TESTNET": "attested", "BLOXBERG_TESTNET_UNSAFE": "unsafe",
        "POLYGON_AMOY": "refused", "POLYGON_AMOY_UNSAFE": "unsafe", "IOTEX_TESTNET": "refused",
        "ETHEREUM_SEPOLIA": "refused", "ETHEREUM_SEPOLIA_UNSAFE": "unsafe", "LITVM_LITEFORGE": "refused",
        "LITVM_LITEFORGE_UNSAFE": "unsafe"}


def test_a_self_signing_network_that_is_not_unsafe_is_refused():
    network = SimpleNamespace(display_name="A Testnet", is_unsafe=False, cas_provisioned=False,
                              runner_network=("A", "TESTNET"))
    with pytest.raises(ksp.KeySetRefusal, match="A Testnet has no SessionRegistry and is not an -unsafe network: "
                                                "a securelock of it would sign its own certificate, and such an "
                                                "image gets no key set and no certificate"):
        ksp.road(network, "a-trustedzone")


def test_a_network_type_and_a_trustedzone_name_that_disagree_are_refused():
    unsafe = BlockchainNetworks["BLOXBERG_TESTNET_UNSAFE"]
    with pytest.raises(ksp.KeySetRefusal, match="a trustedzone without -unsafe on a network type with _UNSAFE"):
        ksp.road(unsafe, "etny-pynithy-testnet-pox20")
    with pytest.raises(ksp.KeySetRefusal, match="an -unsafe trustedzone on a network type without _UNSAFE"):
        ksp.road(BlockchainNetworks["BLOXBERG_TESTNET"], "etny-pynithy-testnet-pox20-unsafe")


@pytest.mark.parametrize("session,refused", [("a" * 247, False), ("a" * 248, True), ("a/b", True), ("", True)])
def test_a_session_name_that_gets_no_record_is_refused_on_the_attested_road_alone(session, refused):
    assert (ksp.session_refusal("attested", session) is not None) is refused
    assert ksp.session_refusal("unsafe", session) is None


def test_the_key_of_every_harvest_output(v):
    for case in v["harvest"]["cases"] + v["unsafe"]["harvest"]["cases"]:
        expected = case["expected"]
        assert ksp.holds_key_line(case["output"]) is (expected["key"] is not None), case["name"]
        if expected["key"] is not None:
            assert ksp.harvested_key(case["output"]) == bytes.fromhex(expected["key"]), case["name"]
        else:
            with pytest.raises(ksp.KeySetRefusal) as refused:
                ksp.harvested_key(case["output"])
            assert (expected["why"] == "none") == ("printed no SUITE2_KEY:0051: line" in str(refused.value))
            if expected["why"] != "none":
                assert f"({expected['why']})" in str(refused.value), case["name"]


def test_a_harvested_key_that_fails_k4_is_refused(v):
    point_off = next(c for c in v["readers"]["cases"] if c["name"] == "point-off-curve")
    line = "SUITE2_KEY:0051:" + unhex(point_off["value"])[12:].hex()
    with pytest.raises(ksp.KeySetRefusal, match="fails K4"):
        ksp.harvested_key(line)


def test_the_value_is_built_at_the_record_s_version_or_at_1_on_the_unsafe_road(v):
    image = v["images"]["securelock"]
    key = unhex(image["publicKey"])
    record = (image["record"]["version"], unhex(image["record"]["key"]))
    assert ksp.value_of("attested", key, record) == unhex(image["value"])
    with pytest.raises(ksp.KeySetRefusal, match="is not the one the members recorded at version 1"):
        ksp.value_of("attested", key, (1, unhex(v["images"]["trustedzone"]["record"]["key"])))
    with pytest.raises(ksp.KeySetRefusal, match="at version 2"):
        ksp.value_of("attested", key, (2, record[1]))
    unsafe = v["images"]["unsafeSecurelock"]
    assert ksp.value_of("unsafe", unhex(unsafe["publicKey"])) == unhex(unsafe["value"])


def test_the_publish_waits_for_the_members_record(v):
    clock = SimpleNamespace(t=0.0)
    asked = []
    answers = [(0, b""), (0, b""), (1, b"\x01" * 32)]

    def read(name):
        asked.append(name)
        return answers.pop(0)

    sleep = lambda seconds: setattr(clock, "t", clock.t + seconds)
    assert ksp.wait_for_record(read, "demo_session", sleep=sleep, now=lambda: clock.t) == (1, b"\x01" * 32)
    assert asked == ["demo_session/keyset/2"] * 3 and clock.t == 2 * ksp.RECORD_POLL_SECONDS
    clock.t = 0.0
    with pytest.raises(ksp.KeySetRefusal, match="within 180 s"):
        ksp.wait_for_record(lambda name: (0, b""), "demo_session", sleep=sleep, now=lambda: clock.t)


def test_the_read_back_applies_the_readers_checks(v):
    image = v["images"]["securelock"]
    value = unhex(image["value"])
    record = (1, unhex(image["record"]["key"]))
    assert ksp.read_back_refusal("attested", value, image["session"], lambda name: record) is None
    assert ksp.read_back_refusal("attested", value, image["session"], lambda name: (0, b"")) == "K7a"
    assert ksp.read_back_refusal("attested", b"", image["session"], lambda name: record) == "K1"
    unsafe = unhex(v["images"]["unsafeSecurelock"]["value"])
    assert ksp.read_back_refusal("unsafe", unsafe, "", None) is None


class _Function:
    def __init__(self, contract, name, args):
        self.contract, self.fn_name, self.args = contract, name, args

    def call(self):
        answer = self.contract.answers[self.fn_name]
        if isinstance(answer, list):
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        if isinstance(answer, Exception):
            raise answer
        return answer(*self.args) if callable(answer) else answer


class _Provider:
    """web3's eth.contract over `answers` (function name: value, callable,
    exception, or a list of them answered in turn, its last one from then
    on), each contract's address and ABI names kept."""

    def __init__(self, answers):
        self.answers = answers
        self.contracts = []
        self.eth = SimpleNamespace(contract=self.contract)

    def contract(self, address, abi):
        self.contracts.append((address, sorted(entry["name"] for entry in abi)))
        provider = self
        return SimpleNamespace(answers=self.answers, functions=SimpleNamespace(**{
            entry["name"]: (lambda *args, n=entry["name"]: _Function(provider, n, args)) for entry in abi}))


@pytest.fixture
def registry_module(monkeypatch, tmp_path):
    """The registry module, imported, where it is first imported here, from
    a directory holding a .config.json: it binds its config to the CWD's
    .config.json at import."""
    (tmp_path / ".config.json").write_text(json.dumps({
        "PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "DAPP_TYPE": "Pynithy", "VERSION": 1}),
        encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    return importlib.import_module("ethernity_cloud_sdk_py.commands.pynithy.run.image_registry")


def _image_registry(module, answers):
    registry = object.__new__(module.ImageRegistry)
    registry.provider = _Provider(answers)
    registry.image_registry_address = "0x" + "aa" * 20
    registry.sent = []
    registry._send = lambda function, label: registry.sent.append((function.fn_name, function.args))
    return registry


def test_the_registry_s_key_set_is_read_written_once_and_the_record_read_from_the_key_store(registry_module):
    from web3.exceptions import BadFunctionCallOutput, ContractLogicError
    m = registry_module
    registry = _image_registry(m, {"imageKeySet": b""})
    assert registry.write_key_set("QmImage", b"ECKS value").startswith("The suite-2 key set of QmImage is written")
    assert registry.sent == [("setImageKeySet", ("QmImage", 2, b"ECKS value"))]
    assert registry.holds_key_sets() is True
    registry = _image_registry(m, {"imageKeySet": b"ECKS value"})
    assert registry.write_key_set("QmImage", b"ECKS value") == "The suite-2 key set of QmImage is held already."
    with pytest.raises(Exception, match="holds another suite-2 key set"):
        registry.write_key_set("QmImage", b"ECKS other")
    assert registry.sent == []
    for refusal in (ContractLogicError("reverted"), BadFunctionCallOutput("no data")):
        registry = _image_registry(m, {"imageKeySet": refusal})
        assert registry.image_key_set("QmImage") is None and registry.holds_key_sets() is False
        with pytest.raises(Exception, match="holds no key sets"):
            registry.write_key_set("QmImage", b"ECKS value")
    registry = _image_registry(m, {"keyStore": "0x" + "bb" * 20, "identityKey": (3, b"\x01" * 32, 7)})
    assert registry.members_record("0x" + "cc" * 20, "s/keyset/2") == (3, b"\x01" * 32)
    assert [names for _, names in registry.provider.contracts] == [["identityKey", "keyStore"]] * 2
    assert [e["name"] for e in m.KEY_SET_ABI] == ["setImageKeySet", "imageKeySet", "getImageSession"]


def test_the_key_set_is_read_back_until_its_value_is_seen(registry_module):
    """A replica behind answers the state before the write: an empty answer
    twice, then the value, read KEY_SET_READ_SECONDS apart; another value
    is refused at once; none within KEY_SET_WAIT_SECONDS is refused."""
    m = registry_module
    clock = SimpleNamespace(t=0.0)
    sleep = lambda seconds: setattr(clock, "t", clock.t + seconds)
    registry = _image_registry(m, {"imageKeySet": [b"", b"", b"ECKS value"]})
    told = registry.wait_for_key_set("QmImage", b"ECKS value", sleep=sleep, now=lambda: clock.t)
    assert told == "The suite-2 key set of QmImage reads back as written."
    assert clock.t == 2 * m.KEY_SET_READ_SECONDS == 30
    registry = _image_registry(m, {"imageKeySet": [b"ECKS other"]})
    with pytest.raises(Exception, match="holds another suite-2 key set"):
        registry.wait_for_key_set("QmImage", b"ECKS value", sleep=sleep, now=lambda: clock.t)
    clock.t = 0.0
    registry = _image_registry(m, {"imageKeySet": [b""]})
    with pytest.raises(Exception, match="answers no suite-2 key set for QmImage within 600 s"):
        registry.wait_for_key_set("QmImage", b"ECKS value", sleep=sleep, now=lambda: clock.t)
    assert clock.t == m.KEY_SET_WAIT_SECONDS == 600


def _unsafe_image(v):
    unsafe = v["images"]["unsafeSecurelock"]
    return SimpleNamespace(line=unsafe["harvestLine"], record=(0, b""), value=unhex(unsafe["value"]))


def _unsafe_publish(monkeypatch, tmp_path, chain, image):
    publish = _publish_module(monkeypatch, tmp_path, BLOCKCHAIN_NETWORK="BLOXBERG_TESTNET_UNSAFE",
                              SECURELOCK_SESSION="demo_SECURELOCK_V3_testnet_unsafe_1")
    return _two_step_publish(monkeypatch, publish, tmp_path, chain, image)[0]


def test_on_the_unsafe_road_the_key_set_is_written_read_back_and_held_before_the_certificate(monkeypatch, tmp_path,
                                                                                            v):
    chain = _Chain()
    image = _unsafe_image(v)
    assert _unsafe_publish(monkeypatch, tmp_path, chain, image) is None
    assert chain.steps == ["register", ("epc", IMAGE_CID, 1), "harvest", ("keyset", IMAGE_CID), "readback",
                           ("pin", IMAGE_CID), ("pin", COMPOSE_CID), "cert"]
    assert chain.key_sets[IMAGE_CID] == image.value and chain.asked == []


def test_without_the_harvest_s_key_no_key_set_and_no_certificate_is_written(monkeypatch, tmp_path, capsys, v):
    chain = _Chain()
    image = SimpleNamespace(line="", record=(0, b""))
    assert _unsafe_publish(monkeypatch, tmp_path, chain, image) == 1
    assert chain.certs == {} and chain.key_sets == {}
    assert "the enclave printed no SUITE2_KEY:0051: line" in capsys.readouterr().out
    chain = _Chain(held={IMAGE_CID: b"another value"})
    assert _unsafe_publish(monkeypatch, tmp_path, chain, _unsafe_image(v)) == 1
    assert chain.certs == {} and "setImageKeySet" not in chain.sends


class _NoKeySets(_Chain):
    def holds_key_sets(self):
        return False


def test_a_registry_without_key_sets_registers_nothing(monkeypatch, tmp_path, capsys, v):
    chain = _NoKeySets()
    assert _unsafe_publish(monkeypatch, tmp_path, chain, _unsafe_image(v)) == 1
    assert chain.steps == [] and chain.sends == []
    assert "holds no suite-2 key sets" in capsys.readouterr().out


def test_a_network_that_is_neither_cas_attested_nor_unsafe_ends_the_publish_before_anything_starts(
        monkeypatch, tmp_path, capsys):
    publish = _publish_module(monkeypatch, tmp_path, BLOCKCHAIN_NETWORK="IOTEX_TESTNET")
    started = []
    monkeypatch.setattr(publish, "get_docker_server_info", lambda: started.append("docker") or True)
    with pytest.raises(SystemExit) as exit_:
        publish._publish(KEY, Spinner(), _IPFS(), None, _Registry("demo", str(tmp_path)), (DIGEST, SIGNED))
    assert exit_.value.code == 1 and started == []
    assert ("IoTeX Testnet has no SessionRegistry and is not an -unsafe network: a securelock of it would sign its "
            "own certificate, and such an image gets no key set and no certificate") in capsys.readouterr().out


def test_a_session_name_that_gets_no_record_ends_the_publish_before_anything_starts(monkeypatch, tmp_path, capsys):
    publish = _publish_module(monkeypatch, tmp_path, SECURELOCK_SESSION="demo/SECURELOCK")
    started = []
    monkeypatch.setattr(publish, "get_docker_server_info", lambda: started.append("docker") or True)
    with pytest.raises(SystemExit) as exit_:
        publish._publish(KEY, Spinner(), _IPFS(), None, _Registry("demo", str(tmp_path)), (DIGEST, SIGNED))
    assert exit_.value.code == 1 and started == []
    assert "Refusing to publish: the session name 'demo/SECURELOCK' gets no key-set record" in capsys.readouterr().out


def test_on_the_attested_road_the_value_is_the_members_record_s(monkeypatch, tmp_path, capsys, v):
    image = v["images"]["securelock"]
    publish = _publish_module(monkeypatch, tmp_path, SECURELOCK_SESSION=image["session"])
    chain = _Chain(record=(1, unhex(image["record"]["key"])))
    chain.images[IMAGE_CID] = {"session": SESSION}
    monkeypatch.setattr(publish, "image_registry", chain)
    publish._write_key_set("attested", "INFO " + image["harvestLine"], IMAGE_CID, "BLOXBERG_TESTNET")
    assert chain.key_sets[IMAGE_CID] == unhex(image["value"])
    assert chain.steps == [("keyset", IMAGE_CID), "readback"]
    assert chain.asked == [(BlockchainNetworks.get_validator_registry_address("BLOXBERG_TESTNET"),
                            image["recordName"])]
    chain = _Chain(record=(1, hashlib.sha256(b"another value").digest()))
    monkeypatch.setattr(publish, "image_registry", chain)
    with pytest.raises(SystemExit):
        publish._write_key_set("attested", image["harvestLine"], IMAGE_CID, "BLOXBERG_TESTNET")
    assert chain.key_sets == {} and "is not the one the members recorded" in capsys.readouterr().out
    chain = _Chain(record=(1, unhex(image["record"]["key"])), held={IMAGE_CID: unhex(image["value"])})
    chain.images[IMAGE_CID] = {"session": SESSION}
    monkeypatch.setattr(publish, "image_registry", chain)
    publish._check_key_set("attested", IMAGE_CID, "BLOXBERG_TESTNET")
    chain.record = (0, b"")
    with pytest.raises(SystemExit):
        publish._check_key_set("attested", IMAGE_CID, "BLOXBERG_TESTNET")
    assert "fails K7a: the image takes no order" in capsys.readouterr().out
