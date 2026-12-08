"""The -unsafe networks of the testnet PoX 1.0 networks:
BLOXBERG_TESTNET_POX10_UNSAFE (bloxberg_testnet_pox10_unsafe) and
POLYGON_AMOY_POX10_UNSAFE (polygon_amoy_pox10_unsafe). Each has the chain,
PoX, V1 image registry and fees of its PoX 1.0 network, for hardware SGX
platforms the CAS cannot attest. A dApp is built for one as for any -unsafe
network (the enclave network type "testnet", signed debug, its certificate
signed by itself from MR_ENCLAVE), published as <project>-unsafe on the PoX
1.0 network's V1 registry by addImage with no session anywhere and a compose
without a CAS or a LAS, and run by the runner's -unsafe type of the PoX 1.0
network. The certificate extraction service is named the PoX 1.0 network.
No chain: the registry, the image registry's chain and the runner are
stand-ins."""
import importlib
import types
from pathlib import Path

import pytest
import yaml

from ethernity_cloud_sdk_py.commands import run
from ethernity_cloud_sdk_py.commands.config import Config
from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from ethernity_cloud_sdk_py.commands.pynithy import build
from tests.test_fee_ceiling import _Fn, _Web3, _image_registry, gwei
from tests.test_pox10_testnets import API, _ecld_init, _Runner, ecld_run  # noqa: F401 (ecld_run is a fixture)
from tests.test_publish_build_gate import HOST, _publish_module
from tests.test_testnet_cas import _directive, _render_session

BLOXBERG = BlockchainNetworks.BLOXBERG_TESTNET_POX10_UNSAFE
AMOY = BlockchainNetworks.POLYGON_AMOY_POX10_UNSAFE
UNSAFE = pytest.mark.parametrize("network", [BLOXBERG, AMOY], ids=lambda member: member.name)
BLOXBERG_TESTNET_ESR = "0x0Ea1728EAE108FD3B9340ae91451348E2Cc6b4E4"
# The fields of a member that are its chain's and its contracts'.
SHARED_FIELDS = ("network", "protocol_contract_address", "image_registry_contract_address", "rpc_url", "chain_id",
                 "is_eip1559", "gas_price", "max_fee_per_gas", "max_priority_fee_per_gas")


@pytest.fixture(autouse=True)
def _network_default_ceiling(monkeypatch):
    monkeypatch.delenv("ECLD_MAX_FEE_PER_GAS", raising=False)


# ---- the members ----

@UNSAFE
def test_the_unsafe_network_has_its_pox_1_0_networks_chain_contracts_and_fees(network):
    copy = network.cas_variant
    assert copy is BlockchainNetworks[network.name[:-len("_UNSAFE")]]
    for field in SHARED_FIELDS:
        assert getattr(network, field) == getattr(copy, field), field
    assert (copy.network_type, network.network_type) == ("mainnet", "testnet")
    assert network.display_name == f"{copy.display_name} unsafe (no CAS)"
    trustedzone = network.template_image["Pynithy"].trusted_zone_image
    assert trustedzone == f"{copy.template_image['Pynithy'].trusted_zone_image}-unsafe"


def test_the_contracts():
    assert BLOXBERG.protocol_contract_address == "0x69A7bEB5Da2d3dA711d52E491D71e51296b08745"
    assert BLOXBERG.image_registry_contract_address == "0x7dBC1b591cc3b7136D863bc7430C6Db50E929665"
    assert BLOXBERG.chain_id == 8995
    assert AMOY.protocol_contract_address == "0x9Aad82557c84c11C4031382d8Bf2cacF8f256a02"
    assert AMOY.image_registry_contract_address == "0xa2EE2a9118d0011AF05a6196c862D37d8c29F8eC"
    assert AMOY.chain_id == 80002


@UNSAFE
def test_what_the_sdk_derives_from_it(network):
    word = network.name.lower()
    assert network.is_unsafe is True
    assert network.cas_provisioned is False
    assert network.securelock_name("demo") == network.securelock_name("demo-unsafe") == "demo-unsafe"
    assert network.session_tag == word
    assert network.trustedzone_tag == word
    assert network.runner_network == ({"BLOXBERG_TESTNET_POX10_UNSAFE": ("BLOXBERG", "TESTNET_POX10_UNSAFE"),
                                       "POLYGON_AMOY_POX10_UNSAFE": ("POLYGON", "AMOY_POX10_UNSAFE")}[network.name])
    assert network.extraction_network == network.cas_variant.name
    assert BlockchainNetworks.get_validator_registry_address(network.name) == ""
    assert BlockchainNetworks.get_session_registry_address(network.name) == ""
    assert (BlockchainNetworks.get_esr_contract_address(network.name)
            == BlockchainNetworks.get_esr_contract_address(network.cas_variant.name))
    # The other -unsafe networks keep the name the service takes for their sibling.
    assert BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE.extraction_network == "BLOXBERG_TESTNET"
    assert BlockchainNetworks.BLOXBERG_TESTNET_POX10.extraction_network == "BLOXBERG_TESTNET_POX10"


def test_the_esr_registries():
    assert BlockchainNetworks.get_esr_contract_address("BLOXBERG_TESTNET_POX10_UNSAFE") == BLOXBERG_TESTNET_ESR
    assert BlockchainNetworks.get_esr_contract_address("POLYGON_AMOY_POX10_UNSAFE") == ""


# ---- ecld-init ----

@pytest.mark.parametrize("given, name, display, sibling", [
    ("BLOXBERG_TESTNET_POX10_UNSAFE", "BLOXBERG_TESTNET_POX10_UNSAFE", "Bloxberg Testnet PoX 1.0 unsafe (no CAS)",
     "Bloxberg Testnet PoX 1.0"),
    ("Polygon Amoy PoX 1.0 unsafe (no CAS)", "POLYGON_AMOY_POX10_UNSAFE", "Polygon Amoy PoX 1.0 unsafe (no CAS)",
     "Polygon Amoy PoX 1.0"),
])
def test_ecld_init_takes_it_and_says_it_runs_without_a_cas(tmp_path, given, name, display, sibling):
    out, written = _ecld_init(tmp_path, given)
    assert written["BLOCKCHAIN_NETWORK"] == name
    assert f"{display} runs your dApp WITHOUT a CAS, on the chain and contracts of {sibling}," in out
    assert f"Checking if the project named demo-unsafe is available on the {display} network" in out


# ---- ecld-build ----

@pytest.mark.parametrize("network, session", [
    ("BLOXBERG_TESTNET_POX10_UNSAFE", "demo_app_SECURELOCK_V3_bloxberg_testnet_pox10_unsafe_3"),
    ("POLYGON_AMOY_POX10_UNSAFE", "demo_app_SECURELOCK_V3_polygon_amoy_pox10_unsafe_3"),
])
def test_the_build_names_the_securelock_session_with_the_tag(monkeypatch, tmp_path, network, session):
    cfg = Config(tmp_path / ".config.json")
    for key, value in {"PROJECT_NAME": "demo-app", "BLOCKCHAIN_NETWORK": network, "VERSION": 3,
                       "DOCKER_REPO_URL": "registry.example/apps", "BASE_IMAGE_TAG": "python"}.items():
        cfg.write(key, value)
    monkeypatch.setattr(build, "config", cfg)
    (tmp_path / "securelock").mkdir()
    (tmp_path / "securelock" / "Dockerfile.base.tpl").write_text(
        "FROM __DOCKER_REPO_URL__:__BASE_IMAGE_TAG__\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert build.update_dockerfile() is True
    assert cfg.read("SECURELOCK_SESSION") == session


def test_the_build_signs_debug_and_bakes_the_testnet_network_type():
    """build.main's choices for the member: __NETWORK_TYPE__ is the member's network_type, and
    --production is passed only where a CAS provisions the securelock."""
    text = Path(build.__file__).read_text(encoding="utf-8")
    assert '.replace("__NETWORK_TYPE__", BLOCKCHAIN_CONFIG.network_type)' in text
    assert "if BLOCKCHAIN_CONFIG.cas_provisioned:" in text
    assert 'f"{TRUSTED_ZONE_IMAGE}/trustedzone:{BLOCKCHAIN_CONFIG.trustedzone_tag}"' in text
    for network in (BLOXBERG, AMOY):
        assert network.network_type == "testnet" and not network.cas_provisioned


@UNSAFE
def test_an_esr_build_takes_its_pox_1_0_networks_registry_or_is_refused(monkeypatch, tmp_path, capsys, network):
    cfg = Config(tmp_path / ".config.json")
    cfg.write("BLOCKCHAIN_NETWORK", network.name)
    cfg.write_esr({"enabled": True, "contract_address": "", "wallet_address": ""})
    monkeypatch.setattr(build, "config", cfg)
    if network is BLOXBERG:
        assert build.validate_esr_config()["contract_address"] == BLOXBERG_TESTNET_ESR
        return
    with pytest.raises(SystemExit):
        build.validate_esr_config()
    assert f"no ESR registry is deployed on {network.name}" in capsys.readouterr().out


# ---- ecld-publish ----

@UNSAFE
def test_the_session_would_carry_the_testnet_rules(tmp_path, network):
    out = _render_session(tmp_path, network.name)
    assert _directive(out, "ignore_advisories") == 'ignore_advisories: ["*"]'


class _NoRegistry:
    """An image registry that answers nothing: a publish of a network no CAS provisions reads no
    trustedzone session."""

    def get_trusted_zone_hash(self, trusted_zone_image, version):
        raise AssertionError("the trustedzone session was read")

    def get_trustezone_image_session(self, ipfs_hash):
        raise AssertionError("the trustedzone session was read")


@UNSAFE
def test_both_composes_name_no_cas_no_session_and_no_las(monkeypatch, tmp_path, network):
    trustedzone = network.template_image["Pynithy"].trusted_zone_image
    publish = _publish_module(monkeypatch, tmp_path, BLOCKCHAIN_NETWORK=network.name,
                              SECURELOCK_SESSION=f"demo_SECURELOCK_V3_{network.session_tag}_1",
                              TRUSTED_ZONE_IMAGE=trustedzone)
    monkeypatch.setattr(publish, "image_registry", _NoRegistry())
    dest = tmp_path / "build" / "securelock" / "run"
    assert publish.update_docker_compose_files(dest, HOST) is True
    for name in ("docker-compose.yml", "docker-compose-final.yml"):
        services = yaml.safe_load((dest / name).read_text(encoding="utf-8"))["services"]
        assert list(services) == ["etny-securelock", "etny-trustedzone"], name
        for service in services.values():
            assert "depends_on" not in service, name
            assert not [entry for entry in service["environment"]
                        if entry.startswith(("SCONE_CAS_ADDR=", "SCONE_LAS_ADDR=", "SCONE_CONFIG_ID="))], name
        assert "SCONE_HEAP=256M" in services["etny-trustedzone"]["environment"], name


@UNSAFE
def test_the_securelock_is_registered_as_project_unsafe_on_the_v1_registry_by_add_image(monkeypatch, tmp_path,
                                                                                         network):
    w3 = _Web3(gwei(30))
    registry = _image_registry(monkeypatch, tmp_path, network, w3)
    assert registry.image_registry_address == network.image_registry_contract_address
    assert registry.enclave_name_securelock == "demo-unsafe"
    module = importlib.import_module("ethernity_cloud_sdk_py.commands.pynithy.run.image_registry")
    module.config.write("IPFS_HASH", "QmImage")
    module.config.write("IPFS_DOCKER_COMPOSE_HASH", "QmCompose")
    module.config.write("SECURELOCK_SESSION", f"demo_SECURELOCK_V3_{network.session_tag}_1")
    added, function = [], _Fn()
    registry.image_registry_contract = types.SimpleNamespace(functions=types.SimpleNamespace(
        addImage=lambda *arguments: added.append(arguments) or function))
    monkeypatch.setattr(registry, "_get_latest_image_version_public_key", lambda name, version: ("", "", ""))
    monkeypatch.setattr(module, "time", types.SimpleNamespace(sleep=lambda seconds: None))
    assert registry.register_securelock_image("certificate") is True
    assert added == [
        ("QmImage", "certificate", "v3", "demo-unsafe", "QmCompose", f"demo_SECURELOCK_V3_{network.session_tag}_1", 0),
        ("QmImage", "certificate", "1", "demo-unsafe", "QmCompose", f"demo_SECURELOCK_V3_{network.session_tag}_1", 0),
    ]
    assert {options["chainId"] for options in function.built} == {network.chain_id}


def test_the_publish_names_the_network_to_the_extraction_service_by_extraction_network():
    from ethernity_cloud_sdk_py.commands.pynithy import publish
    text = Path(publish.__file__).read_text(encoding="utf-8")
    assert "network=BLOCKCHAIN_CONFIG.extraction_network," in text
    assert 'network=config.read("BLOCKCHAIN_NETWORK")' not in text


# ---- ecld-run ----

@UNSAFE
def test_ecld_run_runs_it_on_the_runners_unsafe_type_and_its_trustedzone(ecld_run, network):
    trustedzone = network.template_image["Pynithy"].trusted_zone_image
    assert run._resolve_network(network.name, None) == network.runner_network
    assert ecld_run("--network", network.name, "--ipfs", "http://127.0.0.1:5001", "--ipfs-token", "writer-token") == 0
    assert _Runner.built == [network.runner_network]
    # The fixture names the securelock with --securelock, which is taken as given.
    assert _Runner.calls == [("ipfs", API, "writer-token"), ("run", "demo", trustedzone)]


@UNSAFE
def test_the_runner_holds_its_network(network):
    from ethernity_cloud_runner_py.enums import ECNetwork
    from ethernity_cloud_runner_py.runner import EthernityCloudRunner
    name, kind = network.runner_network
    entry = getattr(getattr(ECNetwork, name), kind)
    assert entry.PROTOCOL_ADDRESS == network.protocol_contract_address
    assert entry.IMAGE_REGISTRY_CONTRACT_ADDRESS == network.image_registry_contract_address
    assert entry.TRUSTEDZONE_IMAGE == network.template_image["Pynithy"].trusted_zone_image
    runner = EthernityCloudRunner(name, kind)
    assert runner.is_unsafe() is True
    assert runner._resolve_trustedzone(None) == network.template_image["Pynithy"].trusted_zone_image
