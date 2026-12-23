"""The network check ecld-build and ecld-publish make before anything else
(commands/pox_check.py): a network this release holds no row of, a mainnet's
word among them, is refused with the 1.x package; a row without the
addresses of its PoX 2.0 contracts is refused with no read made; the one
read of the PoX refuses a VERSION() other than 2.0, an image registry other
than the row's and, with saved state on, a state registry other than the
row's. ecld-build and ecld-publish end at a refusal with nothing else done;
ecld-init offers every row and ends at a mainnet's word. No chain: the read
of the PoX is replaced."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from eth_utils import keccak

from ethernity_cloud_sdk_py.commands import pox_check
from ethernity_cloud_sdk_py.commands.config import Config
from ethernity_cloud_sdk_py.commands.enums import ONE_X_PACKAGE, BlockchainNetworks
from tests.litvm_checkout import not_held, spec_json

REPO_ROOT = Path(__file__).resolve().parents[1]
BLOXBERG = BlockchainNetworks.BLOXBERG_TESTNET
REGISTRY = BLOXBERG.image_registry_contract_address
STATE = BlockchainNetworks.get_esr_contract_address("BLOXBERG_TESTNET")
OTHER = "0x" + "ab" * 20


@pytest.fixture
def reads(monkeypatch):
    """The reads of the PoX made, each answered by `answer` (a tuple, or an
    exception raised)."""
    made = []
    state = {"answer": ("2.0", REGISTRY, STATE)}

    def read(rpc_url, address, with_state):
        made.append((rpc_url, address, with_state))
        if isinstance(state["answer"], Exception):
            raise state["answer"]
        version, registry, state_registry = state["answer"]
        return version, registry, state_registry if with_state else None

    monkeypatch.setattr(pox_check, "read_pox", read)
    return made, state


def test_the_three_views_are_those_abi_selectors_lists_for_the_pox_2_0():
    selectors = spec_json("abi-selectors.json")
    if selectors is None:
        pytest.skip(not_held())
    listed = {e["name"]: e["selector"] for e in selectors["entries"]
              if e["abi"] == "EthernityImplementationV2_2_0.json" and e["kind"] == "function"}
    for entry in pox_check.POX_ABI:
        signature = f"{entry['name']}()"
        assert "0x" + keccak(text=signature)[:4].hex() == listed[entry["name"]], signature
    assert [e["name"] for e in pox_check.POX_ABI] == ["VERSION", "imageRegistryAddress", "stateRegistryAddress"]


@pytest.mark.parametrize("name", ["BLOXBERG_MAINNET", "POLYGON_MAINNET", "Bloxberg Testnet", "", None])
def test_a_network_this_release_holds_no_row_of_is_refused_with_the_1x_package(reads, name):
    why = pox_check.refusal(name, False)
    assert why.startswith(f"{name!r} is not a network of this release")
    assert why.endswith(f"the 1.x package: {ONE_X_PACKAGE}")
    assert ONE_X_PACKAGE == 'pip install "ethernity-cloud-sdk-py<2"'
    assert reads[0] == []


@pytest.mark.parametrize("member", [m for m in BlockchainNetworks if m is not BLOXBERG], ids=lambda m: m.name)
def test_a_row_without_its_contracts_is_refused_with_no_read(reads, member):
    assert pox_check.refusal(member.name, False) == f"This release holds no PoX 2.0 contract of {member.display_name}."
    assert reads[0] == []


def test_the_bloxberg_testnet_passes_by_one_read_of_its_pox(reads):
    made, _ = reads
    assert pox_check.refusal("BLOXBERG_TESTNET", False) is None
    assert made == [(BLOXBERG.rpc_url, BLOXBERG.protocol_contract_address, False)]
    assert pox_check.refusal("BLOXBERG_TESTNET", True) is None
    assert made[1][2] is True


@pytest.mark.parametrize("version", ["1.2", "1.0", "", "2.0 "])
def test_a_pox_whose_version_is_not_2_0_is_refused(reads, version):
    reads[1]["answer"] = (version, REGISTRY, STATE)
    why = pox_check.refusal("BLOXBERG_TESTNET", False)
    assert why == (f"The PoX {BLOXBERG.protocol_contract_address} of Bloxberg Testnet answers VERSION() {version!r}, "
                   f"not '2.0': this release builds for PoX 2.0 alone; the 1.x package serves the others: "
                   f"{ONE_X_PACKAGE}")


def test_a_pox_that_names_another_image_registry_is_refused(reads):
    reads[1]["answer"] = ("2.0", OTHER, STATE)
    assert pox_check.refusal("BLOXBERG_TESTNET", False) == (
        f"The PoX {BLOXBERG.protocol_contract_address} of Bloxberg Testnet names the image registry {OTHER}, "
        f"not this release's {REGISTRY}.")
    reads[1]["answer"] = ("2.0", REGISTRY.lower(), STATE)
    assert pox_check.refusal("BLOXBERG_TESTNET", False) is None


def test_with_saved_state_on_a_pox_that_names_another_state_registry_is_refused(reads):
    reads[1]["answer"] = ("2.0", REGISTRY, OTHER)
    assert pox_check.refusal("BLOXBERG_TESTNET", False) is None
    assert pox_check.refusal("BLOXBERG_TESTNET", True) == (
        f"The PoX {BLOXBERG.protocol_contract_address} of Bloxberg Testnet names the state registry {OTHER}, "
        f"not this release's {STATE}.")


def test_a_read_that_fails_is_a_refusal(reads):
    reads[1]["answer"] = ConnectionError("no answer")
    assert pox_check.refusal("BLOXBERG_TESTNET", False) == (
        f"The PoX {BLOXBERG.protocol_contract_address} of Bloxberg Testnet could not be read: no answer")


def _project(tmp_path, network, version=3):
    path = tmp_path / ".config.json"
    path.write_text(json.dumps({"PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": network, "DAPP_TYPE": "Pynithy",
                                "VERSION": version}), encoding="utf-8")
    cfg = Config(path)
    cfg.load()
    return cfg


@pytest.mark.parametrize("network", ["POLYGON_AMOY", "BLOXBERG_MAINNET"])
def test_ecld_build_ends_at_a_refused_network_with_the_project_as_it_stands(monkeypatch, tmp_path, capsys, reads,
                                                                            network):
    from ethernity_cloud_sdk_py.commands import build
    from ethernity_cloud_sdk_py.commands.pynithy import build as pynithy_build
    cfg = _project(tmp_path, network)
    monkeypatch.setattr(build, "config", cfg)
    built = []
    monkeypatch.setattr(pynithy_build, "main", lambda: built.append(True))
    with pytest.raises(SystemExit) as exit_:
        build.main()
    assert exit_.value.code == 1
    assert "\nERROR: " in "\n" + capsys.readouterr().out
    assert built == [] and Config(tmp_path / ".config.json").load()["VERSION"] == 3


class _Untouched:
    """An image registry no step may reach."""

    def __getattr__(self, name):
        raise AssertionError(f"the image registry was reached: {name}")


def test_ecld_publish_ends_at_a_refused_network_before_a_key_is_read(monkeypatch, tmp_path, capsys, reads):
    from ethernity_cloud_sdk_py.commands import publish
    monkeypatch.setattr(publish, "config", _project(tmp_path, "LITVM_LITEFORGE"))
    monkeypatch.setattr(publish, "image_registry", _Untouched())
    monkeypatch.setenv("ECLD_PRIVATE_KEY", "0x" + "11" * 32)
    with pytest.raises(SystemExit) as exit_:
        publish.main()
    assert exit_.value.code == 1
    assert capsys.readouterr().out.endswith("ERROR: This release holds no PoX 2.0 contract of LitVM LiteForge.\n")
    assert reads[0] == []


def _ecld_init(tmp_path, network):
    env = {name: value for name, value in os.environ.items() if not name.startswith("ECLD_")}
    env.update(PYTHONPATH=str(REPO_ROOT), PYTHONIOENCODING="utf-8", ECLD_NON_INTERACTIVE="1",
               ECLD_PROJECT_NAME="demo", ECLD_BLOCKCHAIN_NETWORK=network, ECLD_DAPP_TYPE="Pynithy",
               ECLD_APP_TEMPLATE="no")
    return subprocess.run(
        [sys.executable, "-c", "from ethernity_cloud_sdk_py.cli import main_init; main_init()"],
        cwd=tmp_path, env=env, capture_output=True, text=True, encoding="utf-8")


def test_ecld_init_ends_at_a_mainnets_word_with_the_1x_package(tmp_path):
    run = _ecld_init(tmp_path, "BLOXBERG_MAINNET")
    assert run.returncode == 2
    assert f"ERROR: 'BLOXBERG_MAINNET' is not a network of this release" in run.stdout
    assert ONE_X_PACKAGE in run.stdout
    assert "BLOCKCHAIN_NETWORK" not in json.loads((tmp_path / ".config.json").read_text())


@pytest.mark.parametrize("word", ["POLYGON_AMOY", "Polygon Amoy", "polygon_amoy"])
def test_ecld_init_offers_every_row_those_without_contracts_too(tmp_path, word):
    run = _ecld_init(tmp_path, word)
    assert run.returncode == 0, run.stdout + run.stderr
    assert json.loads((tmp_path / ".config.json").read_text())["BLOCKCHAIN_NETWORK"] == "POLYGON_AMOY"
    assert BlockchainNetworks.get_display_options() == [m.display_name for m in BlockchainNetworks]
