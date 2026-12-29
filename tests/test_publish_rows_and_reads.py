"""ecld-publish's rules it holds as the JavaScript SDK holds them: the reads made again
after a mined registerImage (getRewardAddress answering `Image not found`,
the simulation of setImageEpcUnits reverting ImageEpcRefused(hash, 1), the
simulation of the session's register reverting NotImageNameOwner(project,
0x0, caller)), every 15 s for up to 600 s, and each still a refusal after
it; the developer's fee held to the registry's maximumFee() before anything
is started; the CAS the published compose names, the first /dns4 or /ip4
endpoint of the active validators; ECLD_ASSUME_YES and ECLD_NON_INTERACTIVE
read as 1, true or yes at each place that reads them. The bounds are held
through the clock and the sleep the step is given. No chain, no docker."""
import ast
import importlib
import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest
from eth_abi import encode
from web3 import Web3
from web3.exceptions import ContractCustomError, ContractLogicError

from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from ethernity_cloud_sdk_py.commands.pynithy import cas_resolver, replica_lag, session_registry
from tests.test_publish_build_gate import IMAGE_CID, _Chain, _publish_module, _two_step_publish, securelock_image
from tests.test_session_registry_fees import BLOXBERG, KEY, _Fn, _Web3

PACKAGE = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py"
CALLER = "0x" + "33" * 20
OWNER = "0x" + "44" * 20
ZERO = "0x" + "00" * 20


class _Clock:
    def __init__(self):
        self.t = 0.0
        self.sleeps = []

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.t += seconds


def _answers(*answers):
    """A call answering each of `answers` in turn: a value, or an exception
    raised; the calls made are counted."""
    left = list(answers)
    made = []

    def call(*arguments, **options):
        made.append(arguments)
        answer = left.pop(0) if len(left) > 1 else left[0]
        if isinstance(answer, Exception):
            raise answer
        return answer
    call.made = made
    return call


# ------------------------------------------------------------- the reads made again

def test_an_answer_from_the_state_before_is_asked_again_every_15_s_and_another_error_is_raised_at_once():
    clock = _Clock()
    stale = lambda error: "Image not found" in str(error)
    call = _answers(ValueError("Image not found"), ValueError("Image not found"), "the answer")
    assert replica_lag.until_current(call, stale, sleep=clock.sleep, now=clock.now) == "the answer"
    assert clock.sleeps == [15, 15] and len(call.made) == 3
    with pytest.raises(ValueError, match="another"):
        replica_lag.until_current(_answers(ValueError("another")), stale, sleep=clock.sleep, now=clock.now)
    assert clock.sleeps == [15, 15]
    clock = _Clock()
    with pytest.raises(ValueError, match="Image not found"):
        replica_lag.until_current(_answers(ValueError("Image not found")), stale, sleep=clock.sleep, now=clock.now)
    assert clock.t == 600 and (replica_lag.CURRENT_POLL_SECONDS, replica_lag.CURRENT_WAIT_SECONDS) == (15, 600)


@pytest.fixture
def registry_module(monkeypatch, tmp_path):
    (tmp_path / ".config.json").write_text(json.dumps({
        "PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "DAPP_TYPE": "Pynithy", "VERSION": 1}),
        encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    return importlib.import_module("ethernity_cloud_sdk_py.commands.pynithy.run.image_registry")


def _registry(module, **functions):
    """An ImageRegistry of `module` whose contract holds `functions` (each
    a callable giving a contract function) and whose sends are recorded by
    label in `sent`."""
    registry = module.ImageRegistry()
    registry.image_registry_contract = SimpleNamespace(functions=SimpleNamespace(**functions))
    registry.acct = SimpleNamespace(address=CALLER)
    registry.sent = []
    return registry


def _called(answer):
    return lambda *arguments: SimpleNamespace(call=lambda *options: answer(*arguments))


def test_get_reward_address_answering_image_not_found_twice_is_read_again_then_the_address_is_sent_where_it_differs(
        registry_module):
    clock = _Clock()
    read = _answers(ContractLogicError("execution reverted: Image not found"),
                    ContractLogicError("execution reverted: Image not found"), OWNER)
    registry = _registry(registry_module, getRewardAddress=_called(read),
                         changeImageRewardAddress=lambda *arguments: arguments)
    registry._send = lambda function, label, **retry: registry.sent.append((label, function))
    registry.set_reward_address(IMAGE_CID, Web3.to_checksum_address("0x" + "88" * 20), sleep=clock.sleep,
                                now=clock.now)
    assert clock.sleeps == [15, 15] and len(read.made) == 3
    assert [function for _, function in registry.sent] == [(IMAGE_CID, Web3.to_checksum_address("0x" + "88" * 20))]
    registry.sent.clear()
    registry.set_reward_address(IMAGE_CID, OWNER.upper().replace("0X", "0x"), sleep=clock.sleep, now=clock.now)
    assert registry.sent == [], "the address the registry holds is not sent again"
    clock = _Clock()
    registry = _registry(registry_module, getRewardAddress=_called(
        _answers(ContractLogicError("execution reverted: Image not found"))))
    with pytest.raises(ContractLogicError, match="Image not found"):
        registry.set_reward_address(IMAGE_CID, OWNER, sleep=clock.sleep, now=clock.now)
    assert clock.t == 600


def _epc_refused(module, ipfs_hash, reason, parity=False):
    abi = next(e for e in module.ImageRegistry().image_registry_abi if e.get("name") == "ImageEpcRefused")
    types_ = [argument["type"] for argument in abi["inputs"]]
    data = "0x" + Web3.keccak(text=f"ImageEpcRefused({','.join(types_)})")[:4].hex().removeprefix("0x") \
        + encode(types_, [ipfs_hash, reason]).hex()
    if parity:
        return ContractLogicError("Reverted " + data, data="Reverted " + data)
    return ContractCustomError(data, data=data)


class _Simulated(BaseException):
    """The send's step after its simulation, where the test stops it."""


def _epc_registry(module, simulation):
    registry = _registry(module, imageEpcUnits=_called(lambda ipfs_hash: 0),
                         setImageEpcUnits=lambda *arguments: SimpleNamespace(call=simulation))

    def gas_limit(function, label):
        raise _Simulated(label)
    registry._gas_limit = gas_limit
    return registry


@pytest.mark.parametrize("parity", [False, True], ids=["geth", "bloxberg"])
def test_image_epc_refused_hash_1_answered_once_from_the_state_before_is_simulated_again_then_sent(
        registry_module, parity):
    clock = _Clock()
    simulation = _answers(_epc_refused(registry_module, IMAGE_CID, 1, parity), None)
    registry = _epc_registry(registry_module, simulation)
    with pytest.raises(_Simulated):
        registry.record_epc_need(IMAGE_CID, 4, sleep=clock.sleep, now=clock.now)
    assert clock.sleeps == [15] and len(simulation.made) == 2


def test_image_epc_refused_still_after_600_s_and_any_other_reason_are_refusals(registry_module):
    clock = _Clock()
    registry = _epc_registry(registry_module, _answers(_epc_refused(registry_module, IMAGE_CID, 1)))
    with pytest.raises(registry_module.RegistryRefusal, match=r"refuses it \(ImageEpcRefused\(QmImage" ):
        registry.record_epc_need(IMAGE_CID, 4, sleep=clock.sleep, now=clock.now)
    assert clock.t == 600
    for refusal in (_epc_refused(registry_module, IMAGE_CID, 2), _epc_refused(registry_module, "QmOther", 1)):
        clock = _Clock()
        registry = _epc_registry(registry_module, _answers(refusal))
        with pytest.raises(registry_module.RegistryRefusal, match="ImageEpcRefused"):
            registry.record_epc_need(IMAGE_CID, 4, sleep=clock.sleep, now=clock.now)
        assert clock.sleeps == []


def _not_owner(project, owner, caller):
    types_ = session_registry.ERRORS["NotImageNameOwner"]
    data = "0x" + Web3.keccak(text=f"NotImageNameOwner({','.join(types_)})")[:4].hex().removeprefix("0x") \
        + encode(types_, [project, owner, caller]).hex()
    return ContractLogicError("execution reverted", data=data)


class _Refusing(_Fn):
    """A SessionRegistry function whose simulation answers `answers` in turn
    (None for one that passes)."""

    def __init__(self, *answers):
        self.simulate = _answers(*answers)

    def call(self, tx):
        return self.simulate(tx)


def test_not_image_name_owner_of_the_zero_owner_answered_from_the_state_before_is_simulated_again_then_sent():
    clock = _Clock()
    fn = _Refusing(_not_owner("demo", ZERO, CALLER), _not_owner("demo", ZERO, CALLER), None)
    session_registry._send(_Web3(), BLOXBERG, KEY, fn, label="demo_SECURELOCK_V3_testnet_1",
                           stale=session_registry.answers_before_registration, sleep=clock.sleep, now=clock.now)
    assert clock.sleeps == [15, 15] and len(fn.simulate.made) == 3 and _Fn.built["chainId"] == 8995


def test_not_image_name_owner_still_after_600_s_and_of_another_owner_are_refusals():
    clock = _Clock()
    with pytest.raises(SystemExit) as refused:
        session_registry._send(_Web3(), BLOXBERG, KEY, _Refusing(_not_owner("demo", ZERO, CALLER)), label="s",
                               stale=session_registry.answers_before_registration, sleep=clock.sleep, now=clock.now)
    assert clock.t == 600
    assert str(refused.value) == f"SessionRegistry refuses s: NotImageNameOwner(demo, {Web3.to_checksum_address(ZERO)}, " \
                                 f"{Web3.to_checksum_address(CALLER)})"
    clock = _Clock()
    with pytest.raises(SystemExit, match="NotImageNameOwner"):
        session_registry._send(_Web3(), BLOXBERG, KEY, _Refusing(_not_owner("demo", OWNER, CALLER)), label="s",
                               stale=session_registry.answers_before_registration, sleep=clock.sleep, now=clock.now)
    assert clock.sleeps == []
    import inspect
    assert "stale=answers_before_registration" in inspect.getsource(session_registry.register)


# ------------------------------------------------------------- the developer's fee

class _FeeRegistry:
    image_registry_address = "0x" + "aa" * 20

    def __init__(self, maximum=15):
        self.maximum = maximum

    def maximum_fee(self):
        if isinstance(self.maximum, Exception):
            raise self.maximum
        return self.maximum


def _publish_command(monkeypatch, tmp_path, fee):
    """commands/publish.py imported over a .config.json in tmp_path holding
    DEVELOPER_FEE `fee` (left out where None)."""
    stored = {"PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "DAPP_TYPE": "Pynithy", "VERSION": 1}
    if fee is not None:
        stored["DEVELOPER_FEE"] = fee
    (tmp_path / ".config.json").write_text(json.dumps(stored), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    for name in [m for m in sys.modules if m.startswith("ethernity_cloud_sdk_py.commands")]:
        monkeypatch.delitem(sys.modules, name)
    return importlib.import_module("ethernity_cloud_sdk_py.commands.publish")


def _fee(publish, value, registry=None):
    try:
        return publish.developer_fee(registry or _FeeRegistry(), value), None
    except SystemExit as exit_:
        return None, exit_.code


@pytest.mark.parametrize("value, fee", [(15, 15), ("15", 15), (0, 0), ("7", 7), ("015", 15)])
def test_a_developer_fee_from_0_to_maximum_fee_is_taken(monkeypatch, tmp_path, value, fee):
    publish = _publish_command(monkeypatch, tmp_path, None)
    assert _fee(publish, value) == (fee, None)


@pytest.mark.parametrize("value", [16, "16", -1, "-1", "x", "1.5", " 5", True, "1000"])
def test_a_developer_fee_outside_0_to_maximum_fee_ends_the_publish(monkeypatch, tmp_path, capsys, value):
    publish = _publish_command(monkeypatch, tmp_path, None)
    assert _fee(publish, value) == (None, 1)
    assert (f"DEVELOPER_FEE is '{value}', no whole number from 0 to 15, the most the image registry "
            f"0x{'aa' * 20} takes (maximumFee()).") in capsys.readouterr().out


def test_a_registry_that_does_not_answer_maximum_fee_ends_the_publish(monkeypatch, tmp_path, capsys):
    publish = _publish_command(monkeypatch, tmp_path, None)
    assert _fee(publish, 5, _FeeRegistry(ConnectionError("503 Service Unavailable"))) == (None, 1)
    assert f"the image registry 0x{'aa' * 20} could not be read: 503 Service Unavailable" in capsys.readouterr().out


def test_an_unset_fee_is_asked_at_a_terminal_and_is_0_without_one(monkeypatch, tmp_path, capsys):
    publish = _publish_command(monkeypatch, tmp_path, None)
    monkeypatch.delenv("ECLD_NON_INTERACTIVE", raising=False)
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: False))
    assert _fee(publish, None) == (0, None) and _fee(publish, "") == (0, None)
    assert capsys.readouterr().out.count(
        "DEVELOPER_FEE is not set and there is no terminal to ask for it: the fee is 0.") == 2
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True))
    typed = ["20", "x", "7"]
    asked = []
    monkeypatch.setattr("builtins.input", lambda question: asked.append(question) or typed.pop(0))
    assert _fee(publish, None) == (7, None) and len(asked) == 3
    assert asked[0] == "Your fee as the publisher of this image, in % of each task's base price, 0 to 15 (default 0): "
    out = capsys.readouterr().out
    assert "20 is no whole number from 0 to 15." in out and "x is no whole number from 0 to 15." in out
    monkeypatch.setattr("builtins.input", lambda question: "  ")
    assert _fee(publish, "") == (0, None), "an empty answer is 0"


def _main(monkeypatch, tmp_path, fee, registry):
    """ecld-publish's main over `registry` as the image registry, the
    environment's key, the chain stood in; the steps reached are recorded
    (the balance check starts the publish's work)."""
    publish = _publish_command(monkeypatch, tmp_path, fee)
    from ethernity_cloud_sdk_py.commands import pox_check
    monkeypatch.setattr(pox_check, "require", lambda name, esr_enabled: BlockchainNetworks[name])
    monkeypatch.setenv("ECLD_PRIVATE_KEY", "0x" + "11" * 32)
    monkeypatch.delenv("ECLD_KEY_PASSWORD", raising=False)
    reached = []
    registry.set_private_key = lambda key: None
    registry.check_balance = lambda: reached.append("balance") or 1
    registry.check_image_permissions = lambda: True
    monkeypatch.setattr(publish, "image_registry", registry)
    fake = types.ModuleType("ethernity_cloud_sdk_py.commands.pynithy.publish")
    fake.main = lambda key: (reached.append("publish"), exit(0))
    monkeypatch.setitem(sys.modules, fake.__name__, fake)
    import ethernity_cloud_sdk_py.commands.pynithy as package
    monkeypatch.setattr(package, "publish", fake, raising=False)
    with pytest.raises(SystemExit) as exit_:
        publish.main()
    return exit_.value.code, reached, json.loads((tmp_path / ".config.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("fee", [16, -1, "x"])
def test_a_refused_fee_ends_ecld_publish_with_nothing_started(monkeypatch, tmp_path, fee):
    code, reached, stored = _main(monkeypatch, tmp_path, fee, _FeeRegistry())
    assert code == 1 and reached == [] and stored["DEVELOPER_FEE"] == fee


def test_a_registry_without_an_answer_of_maximum_fee_ends_ecld_publish_with_nothing_started(monkeypatch, tmp_path):
    code, reached, _ = _main(monkeypatch, tmp_path, 3, _FeeRegistry(ConnectionError("no answer")))
    assert code == 1 and reached == []


def test_a_fee_of_15_is_kept(monkeypatch, tmp_path):
    code, reached, stored = _main(monkeypatch, tmp_path, "15", _FeeRegistry())
    assert code == 0 and reached == ["balance", "publish"] and stored["DEVELOPER_FEE"] == 15


def test_the_fee_kept_is_the_one_registered(monkeypatch, tmp_path, securelock_image):
    publish = _publish_module(monkeypatch, tmp_path, DEVELOPER_FEE=15)
    chain = _Chain()
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    assert chain.images[IMAGE_CID]["fee"] == 15


def test_an_unset_fee_without_a_terminal_is_kept_as_0(monkeypatch, tmp_path):
    monkeypatch.setenv("ECLD_NON_INTERACTIVE", "1")
    code, reached, stored = _main(monkeypatch, tmp_path, None, _FeeRegistry())
    assert code == 0 and stored["DEVELOPER_FEE"] == 0


# ------------------------------------------------------------- the CAS of the published compose

def _published(monkeypatch, multiaddrs):
    monkeypatch.delenv("ECLD_CAS_ADDR", raising=False)
    monkeypatch.setattr(cas_resolver, "_registry", lambda rpc, address: (None, None, len(multiaddrs)))
    monkeypatch.setattr(cas_resolver, "_multiaddrs_of", lambda reg, store, index: multiaddrs[index])
    return cas_resolver.published_cas_address("http://rpc.invalid", "0x" + "be" * 20)


def test_the_published_compose_names_the_first_dns4_or_ip4_endpoint_in_registry_order(monkeypatch):
    assert _published(monkeypatch, [["/ip6/fd00::1/tcp/19765", "/dns4/a.example/tcp/19766"],
                                    ["/ip4/10.0.0.5/tcp/19767"]]) == "a.example:19766"
    assert _published(monkeypatch, [[], ["/onion3/abc/tcp/19765", "/dns6/b.example/tcp/19765"],
                                    ["/ip4/10.0.0.5/tcp/19767"]]) == "10.0.0.5:19767"


def test_a_set_that_publishes_no_dns4_or_ip4_endpoint_ends_naming_what_it_found(monkeypatch):
    with pytest.raises(SystemExit) as ended:
        _published(monkeypatch, [["/ip6/fd00::1/tcp/19765", "/dns6/cas6.example/tcp/19765"]])
    # An /ip6/ endpoint's host holds colons: it is outside the form of an
    # endpoint, passed over and not named.
    assert str(ended.value) == (f"no active validator in 0x{'be' * 20} publishes a /dns4 or /ip4 endpoint "
                                "(found /dns6/cas6.example/tcp/19765)")
    with pytest.raises(SystemExit, match=r"endpoint \(found none\)$"):
        _published(monkeypatch, [[], ["garbage"]])
    monkeypatch.setenv("ECLD_CAS_ADDR", "cas.example:19787")
    assert cas_resolver.published_cas_address("http://rpc.invalid", "0x" + "be" * 20) == "cas.example:19787"


# ------------------------------------------------------------- the switches

def _build_switch():
    """build.py's _memory_non_interactive, compiled from its source."""
    tree = ast.parse((PACKAGE / "commands" / "pynithy" / "build.py").read_text(encoding="utf-8"))
    node = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_memory_non_interactive")
    namespace = {"os": __import__("os"), "sys": sys}
    exec(compile(ast.Module(body=[node], type_ignores=[]), "build.py", "exec"), namespace)
    return namespace["_memory_non_interactive"]


@pytest.mark.parametrize("text, on", [("YES", True), ("true", True), ("1", True), (" True ", True), ("y", False),
                                      ("on", False), ("no", False), ("", False)])
def test_ecld_assume_yes_and_ecld_non_interactive_are_on_for_1_true_or_yes_at_each_place(monkeypatch, tmp_path, text,
                                                                                       on):
    publish = _publish_command(monkeypatch, tmp_path, None)
    script = _publish_module(monkeypatch, tmp_path)
    from ethernity_cloud_sdk_py.commands import cli_env
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: True))
    for name in ("ECLD_ASSUME_YES", "ECLD_NON_INTERACTIVE"):
        monkeypatch.delenv("ECLD_ASSUME_YES", raising=False)
        monkeypatch.delenv("ECLD_NON_INTERACTIVE", raising=False)
        monkeypatch.setenv(name, text)
        readers = [publish.non_interactive(), script.non_interactive(), _build_switch()(),
                   cli_env.assume_yes() if name == "ECLD_ASSUME_YES" else cli_env.non_interactive()]
        assert readers == [on] * 4, (name, text)
