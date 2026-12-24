"""The networks of the table and their -unsafe variants: what the SDK
derives from the network member, checked without a chain. The bloxberg
testnet's row is held to the contracts of its PoX 2.0 as deployed on
2026-12-22; every other row holds no contract."""
import pytest

from ethernity_cloud_sdk_py.commands import run
from ethernity_cloud_sdk_py.commands.enums import ONE_X_PACKAGE, BlockchainNetworks, RUNNER_NETWORKS

POX_2_0 = "0x692De5b4AB4f782a97CCBf795903824710D4DB71"
IMAGE_REGISTRY_V4 = "0xB7542D799ACcC15b9d30254213C5FCB785402EBD"
SESSION_REGISTRY = "0xD072e75294549d4b0b418B72fFe08Edc659896c4"
VALIDATOR_REGISTRY = "0xb45C727484870C93Df477f1C6e93F6449f3ad76A"
STATE_REGISTRY = "0x375C4812Da3E13eE62F09bf3B12AB6067DbD238e"
# The trustedzone of each network: the names of the agent's table of PoX 2.0
# networks, a twin's the name beside it with -unsafe after it.
TRUSTEDZONES = {
    "BLOXBERG_TESTNET": "etny-pynithy-testnet-pox20",
    "BLOXBERG_TESTNET_UNSAFE": "etny-pynithy-testnet-pox20-unsafe",
    "POLYGON_AMOY": "ecld-pynithy-amoy-pox20",
    "POLYGON_AMOY_UNSAFE": "ecld-pynithy-amoy-pox20-unsafe",
    "IOTEX_TESTNET": "ecld-pynithy-iotex-testnet-pox20",
    "ETHEREUM_SEPOLIA": "ecld-pynithy-ethereum-sepolia-pox20",
    "ETHEREUM_SEPOLIA_UNSAFE": "ecld-pynithy-ethereum-sepolia-pox20-unsafe",
    "LITVM_LITEFORGE": "ecld-pynithy-litvm-testnet-pox20",
    "LITVM_LITEFORGE_UNSAFE": "ecld-pynithy-litvm-testnet-pox20-unsafe",
}


def test_the_table_holds_the_pox_2_0_testnets_and_their_twins_and_no_mainnet():
    assert [member.name for member in BlockchainNetworks] == list(TRUSTEDZONES)
    assert {member.name: member.network_type for member in BlockchainNetworks} == {
        name: "testnet" if name.endswith("_UNSAFE") else "testnet_cas" for name in TRUSTEDZONES}
    assert sorted(RUNNER_NETWORKS) == sorted(TRUSTEDZONES)
    assert ONE_X_PACKAGE == 'pip install "ethernity-cloud-sdk-py<2"'


def test_the_bloxberg_testnet_holds_the_contracts_of_its_pox_2_0():
    member = BlockchainNetworks.BLOXBERG_TESTNET
    assert (member.chain_id, member.rpc_url) == (8995, "https://bloxberg.ethernity.cloud")
    assert member.protocol_contract_address == POX_2_0
    assert member.image_registry_contract_address == IMAGE_REGISTRY_V4
    assert BlockchainNetworks.get_session_registry_address("BLOXBERG_TESTNET") == SESSION_REGISTRY
    assert BlockchainNetworks.get_session_rules_form("BLOXBERG_TESTNET") == 2
    assert BlockchainNetworks.get_validator_registry_address("BLOXBERG_TESTNET") == VALIDATOR_REGISTRY
    assert BlockchainNetworks.get_esr_contract_address("BLOXBERG_TESTNET") == STATE_REGISTRY
    assert member.template_image["Pynithy"].trusted_zone_image == "etny-pynithy-testnet-pox20"
    assert member.trustedzone_tag == "bloxberg_testnet_pox20"
    assert (member.is_eip1559, member.gas_price) == (False, 0.002)


def test_every_other_network_holds_no_contract():
    for member in BlockchainNetworks:
        if member is BlockchainNetworks.BLOXBERG_TESTNET:
            continue
        name = member.name
        assert (member.protocol_contract_address, member.image_registry_contract_address) == ("", ""), name
        assert BlockchainNetworks.get_session_registry_address(name) == "", name
        assert BlockchainNetworks.get_validator_registry_address(name) == "", name
        assert BlockchainNetworks.get_esr_contract_address(name) == "", name
        assert BlockchainNetworks.get_session_rules_form(name) is None, name


def test_every_network_bundles_its_trustedzone():
    assert {member.name: member.template_image["Pynithy"].trusted_zone_image
            for member in BlockchainNetworks} == TRUSTEDZONES


def test_the_unsafe_testnet_shares_the_testnet_chain():
    safe = BlockchainNetworks.BLOXBERG_TESTNET
    unsafe = BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE
    assert unsafe is not safe, "a member with the same values would be an alias"
    for field in ("network", "rpc_url", "chain_id"):
        assert getattr(unsafe, field) == getattr(safe, field), field
    assert (safe.network_type, unsafe.network_type) == ("testnet_cas", "testnet")


def test_the_unsafe_testnet_has_no_cas():
    unsafe = BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE
    assert unsafe.is_unsafe
    assert not unsafe.cas_provisioned
    assert unsafe.template_image["Pynithy"].trusted_zone_image == "etny-pynithy-testnet-pox20-unsafe"


def test_only_the_unsafe_members_are_unsafe():
    for member in BlockchainNetworks:
        assert member.is_unsafe == member.name.endswith("_UNSAFE"), member.name
        assert member.template_image["Pynithy"].trusted_zone_image.endswith("-unsafe") == member.is_unsafe
    assert {m.name for m in BlockchainNetworks if m.is_unsafe} == {
        "BLOXBERG_TESTNET_UNSAFE", "LITVM_LITEFORGE_UNSAFE", "ETHEREUM_SEPOLIA_UNSAFE",
        "POLYGON_AMOY_UNSAFE"}


def test_an_unsafe_network_names_the_cas_attested_one_beside_it():
    assert BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE.cas_variant is BlockchainNetworks.BLOXBERG_TESTNET
    assert BlockchainNetworks.LITVM_LITEFORGE_UNSAFE.cas_variant is BlockchainNetworks.LITVM_LITEFORGE
    assert BlockchainNetworks.ETHEREUM_SEPOLIA_UNSAFE.cas_variant is BlockchainNetworks.ETHEREUM_SEPOLIA
    assert BlockchainNetworks.POLYGON_AMOY_UNSAFE.cas_variant is BlockchainNetworks.POLYGON_AMOY
    for member in BlockchainNetworks:
        if not member.is_unsafe:
            assert member.cas_variant is None, member.name
        else:
            assert member.cas_variant.chain_id == member.chain_id, member.name
            assert member.cas_variant.rpc_url == member.rpc_url, member.name


def test_the_securelock_is_registered_as_project_unsafe():
    unsafe = BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE
    safe = BlockchainNetworks.BLOXBERG_TESTNET
    assert unsafe.securelock_name("demo") == "demo-unsafe"
    assert unsafe.securelock_name("demo-unsafe") == "demo-unsafe", "the runtime .env holds the registered name"
    assert safe.securelock_name("demo") == "demo"


def test_the_two_variants_never_share_a_session_name():
    assert BlockchainNetworks.BLOXBERG_TESTNET.session_tag == "testnet"
    assert BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE.session_tag == "testnet_unsafe"
    for member in BlockchainNetworks:
        assert member.session_tag == ("testnet_unsafe" if member.is_unsafe else "testnet"), member.name


def test_ethereum_sepolia_and_its_twin_take_the_javascript_row_s_rpc():
    for member in (BlockchainNetworks.ETHEREUM_SEPOLIA, BlockchainNetworks.ETHEREUM_SEPOLIA_UNSAFE):
        assert member.rpc_url == "https://sepolia.gateway.tenderly.co", member.name


def test_run_resolves_each_network_to_the_runners():
    assert run._resolve_network("BLOXBERG_TESTNET_UNSAFE", None) == ("BLOXBERG", "TESTNET_UNSAFE")
    assert run._resolve_network("BLOXBERG_TESTNET", None) == ("BLOXBERG", "TESTNET")
    assert run._resolve_network("POLYGON_AMOY", None) == ("POLYGON", "AMOY")
    assert run._resolve_network("ETHEREUM_SEPOLIA", None) == ("ETHEREUM", "SEPOLIA")
    assert run._resolve_network("ETHEREUM_SEPOLIA_UNSAFE", None) == ("ETHEREUM", "SEPOLIA_UNSAFE")
    assert run._resolve_network("LITVM_LITEFORGE", None) == ("LITVM", "LITEFORGE")
    assert run._resolve_network("LITVM_LITEFORGE_UNSAFE", None) == ("LITVM", "LITEFORGE_UNSAFE")


def test_every_network_is_one_the_runner_of_this_release_knows():
    """The runner's ECNetwork of this release holds each member's (name,
    type) on the member's chain, its PoX the member's (None where the member
    holds none) and its default trustedzone the member's. Skips where the
    installed runner is of another release: its bloxberg testnet names
    another PoX."""
    from ethernity_cloud_runner_py.enums import ECNetwork
    installed = getattr(getattr(ECNetwork, "BLOXBERG", None), "TESTNET", None)
    if installed is None or str(installed.PROTOCOL_ADDRESS).lower() != POX_2_0.lower():
        pytest.skip("the installed ethernity-cloud-runner-py is not of this release (its bloxberg testnet "
                    f"names the PoX {getattr(installed, 'PROTOCOL_ADDRESS', None)})")
    for member in BlockchainNetworks:
        name, kind = member.runner_network
        config = getattr(getattr(ECNetwork, name), kind, None)
        assert config is not None, f"{member.name} -> {name} {kind}"
        assert config.CHAIN_ID == member.chain_id, member.name
        assert (config.PROTOCOL_ADDRESS or "").lower() == member.protocol_contract_address.lower(), member.name
        assert config.TRUSTEDZONE_IMAGE == member.template_image["Pynithy"].trusted_zone_image, member.name


def test_the_unsafe_flag_selects_the_networks_unsafe_variant():
    member = run._network_member("BLOXBERG_TESTNET", None, unsafe=True)
    assert member is BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE
    assert run._network_member("BLOXBERG_TESTNET_UNSAFE", None, unsafe=True) is member
    assert (run._network_member("LITVM_LITEFORGE", None, unsafe=True)
            is BlockchainNetworks.LITVM_LITEFORGE_UNSAFE)
    assert (run._network_member("POLYGON_AMOY", None, unsafe=True)
            is BlockchainNetworks.POLYGON_AMOY_UNSAFE)
    with pytest.raises(ValueError):
        run._network_member("IOTEX_TESTNET", None, unsafe=True)


def test_the_unsafe_run_takes_the_unsafe_trustedzone():
    member = BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE
    assert run._trustedzone_for(member, None) == "etny-pynithy-testnet-pox20-unsafe"
    assert run._trustedzone_for(None, None) is None
