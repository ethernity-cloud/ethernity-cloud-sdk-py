"""The -unsafe variants of the bloxberg testnet and LitVM: what the SDK
derives from the network member, checked without a chain."""
import pytest

from ethernity_cloud_sdk_py.commands import run
from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks

V3_IMAGE_REGISTRY = "0xa372a6e1Eb7Fcf343AF6b91E809b900C55001CD1"
POX_2_0_IMPLEMENTATION = "0x830c781F0352050343211B6BFA83600B3e77647C"
VALIDATOR_REGISTRY_R3 = "0xc346BfFC83f318FbbC34987cEF85716a3f7dCcB0"
SESSION_REGISTRY = "0x78f0c5E92E7A9Ec2f2A36A4509ED4a75D0f9463B"
ESR = "0x0Ea1728EAE108FD3B9340ae91451348E2Cc6b4E4"


def test_the_unsafe_testnet_shares_the_testnet_chain_and_contracts():
    safe = BlockchainNetworks.BLOXBERG_TESTNET
    unsafe = BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE
    assert unsafe is not safe, "a member with the same values would be an alias"
    for field in ("network", "network_type", "protocol_contract_address",
                  "image_registry_contract_address", "rpc_url", "chain_id"):
        assert getattr(unsafe, field) == getattr(safe, field), field
    assert safe.image_registry_contract_address == V3_IMAGE_REGISTRY
    assert (BlockchainNetworks.get_esr_contract_address("BLOXBERG_TESTNET_UNSAFE")
            == BlockchainNetworks.get_esr_contract_address("BLOXBERG_TESTNET"))


def test_the_unsafe_testnet_has_no_cas():
    unsafe = BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE
    assert unsafe.is_unsafe
    assert not unsafe.cas_provisioned
    assert BlockchainNetworks.get_session_registry_address("BLOXBERG_TESTNET_UNSAFE") == ""
    assert BlockchainNetworks.get_validator_registry_address("BLOXBERG_TESTNET_UNSAFE") == ""
    assert unsafe.template_image["Pynithy"].trusted_zone_image == "etny-pynithy-testnet-unsafe"


def test_the_bloxberg_testnet_posts_to_the_pox_2_0_under_registry_r3():
    """Both testnet variants post to the PoX 2.0 implementation deployed
    2026-11-18, not to the legacy proxy, which stays the token; the set that
    judges them is the registry R3 of the cut of 2026-11-14. The session
    registry, the image registry and the ESR are the ones from before the
    cut."""
    for name in ("BLOXBERG_TESTNET", "BLOXBERG_TESTNET_UNSAFE"):
        member = BlockchainNetworks[name]
        assert member.protocol_contract_address == POX_2_0_IMPLEMENTATION, name
        assert member.image_registry_contract_address == V3_IMAGE_REGISTRY, name
        assert BlockchainNetworks.get_esr_contract_address(name) == ESR, name
    assert BlockchainNetworks.get_validator_registry_address("BLOXBERG_TESTNET") == VALIDATOR_REGISTRY_R3
    assert BlockchainNetworks.get_session_registry_address("BLOXBERG_TESTNET") == SESSION_REGISTRY


def test_the_bloxberg_mainnet_keeps_its_own_pox():
    """Mainnet is the same chain as the testnet (8995), served by its own PoX
    0x549A6E06..., which the testnet's move to PoX 2.0 leaves as it is."""
    mainnet = BlockchainNetworks.BLOXBERG_MAINNET
    assert mainnet.chain_id == BlockchainNetworks.BLOXBERG_TESTNET.chain_id == 8995
    assert mainnet.protocol_contract_address == "0x549A6E06BB2084100148D50F51CF77a3436C3Ae7"
    assert mainnet.image_registry_contract_address == "0x15D73a742529C3fb11f3FA32EF7f0CC3870ACA31"


def test_only_the_unsafe_members_are_unsafe():
    for member in BlockchainNetworks:
        assert member.is_unsafe == member.name.endswith("_UNSAFE"), member.name
    assert {m.name for m in BlockchainNetworks if m.is_unsafe} == {
        "BLOXBERG_TESTNET_UNSAFE", "LITVM_LITEFORGE_UNSAFE", "ETHEREUM_SEPOLIA_UNSAFE",
        "POLYGON_AMOY_UNSAFE", "BLOXBERG_TESTNET_POX10_UNSAFE", "POLYGON_AMOY_POX10_UNSAFE"}


def test_an_unsafe_network_names_the_cas_attested_one_beside_it():
    assert BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE.cas_variant is BlockchainNetworks.BLOXBERG_TESTNET
    assert BlockchainNetworks.LITVM_LITEFORGE_UNSAFE.cas_variant is BlockchainNetworks.LITVM_LITEFORGE
    assert BlockchainNetworks.ETHEREUM_SEPOLIA_UNSAFE.cas_variant is BlockchainNetworks.ETHEREUM_SEPOLIA
    for member in BlockchainNetworks:
        if not member.is_unsafe:
            assert member.cas_variant is None, member.name


def test_the_unsafe_litvm_shares_the_litvm_chain_and_contracts():
    safe = BlockchainNetworks.LITVM_LITEFORGE
    unsafe = BlockchainNetworks.LITVM_LITEFORGE_UNSAFE
    for field in ("network", "network_type", "protocol_contract_address",
                  "image_registry_contract_address", "rpc_url", "chain_id"):
        assert getattr(unsafe, field) == getattr(safe, field), field
    assert (BlockchainNetworks.get_esr_contract_address("LITVM_LITEFORGE_UNSAFE")
            == BlockchainNetworks.get_esr_contract_address("LITVM_LITEFORGE"))
    assert unsafe.template_image["Pynithy"].trusted_zone_image == "ecld-pynithy-litvm-testnet-unsafe"


def test_litvm_is_cas_attested_by_its_own_set_and_its_unsafe_variant_is_not():
    safe = BlockchainNetworks.LITVM_LITEFORGE
    unsafe = BlockchainNetworks.LITVM_LITEFORGE_UNSAFE
    assert safe.cas_provisioned
    assert (BlockchainNetworks.get_validator_registry_address("LITVM_LITEFORGE")
            == "0xbE3759f327e8643fC5A1717fb2072A0dAcBAD29E")
    assert (BlockchainNetworks.get_session_registry_address("LITVM_LITEFORGE")
            == "0xfA70B5Df7C773A21164cAc5413704117e4dEaB76")
    assert not unsafe.cas_provisioned
    assert BlockchainNetworks.get_session_registry_address("LITVM_LITEFORGE_UNSAFE") == ""
    assert BlockchainNetworks.get_validator_registry_address("LITVM_LITEFORGE_UNSAFE") == ""


def test_the_unsafe_sepolia_shares_the_sepolia_chain_and_contracts():
    safe = BlockchainNetworks.ETHEREUM_SEPOLIA
    unsafe = BlockchainNetworks.ETHEREUM_SEPOLIA_UNSAFE
    for field in ("network", "network_type", "protocol_contract_address",
                  "image_registry_contract_address", "rpc_url", "chain_id"):
        assert getattr(unsafe, field) == getattr(safe, field), field
    assert safe.protocol_contract_address == "0x798975F9FdD90A21Cb11Ac26F1377e1542c58f9c"
    assert safe.image_registry_contract_address == "0xa7E43a269E3307cf9d246b07df2B89CAA1b4C42F"
    assert (BlockchainNetworks.get_esr_contract_address("ETHEREUM_SEPOLIA_UNSAFE")
            == BlockchainNetworks.get_esr_contract_address("ETHEREUM_SEPOLIA")
            == "0x9927809B61122B2af3f3b3A3303875e0687b8eE3")
    assert unsafe.template_image["Pynithy"].trusted_zone_image == "ecld-pynithy-ethereum-sepolia-unsafe"


def test_sepolia_is_cas_attested_by_its_own_set_and_its_unsafe_variant_is_not():
    safe = BlockchainNetworks.ETHEREUM_SEPOLIA
    unsafe = BlockchainNetworks.ETHEREUM_SEPOLIA_UNSAFE
    assert safe.cas_provisioned
    assert (BlockchainNetworks.get_validator_registry_address("ETHEREUM_SEPOLIA")
            == "0x8ad24b3F406A41a0F8D3440021792EB203957F43")
    assert (BlockchainNetworks.get_session_registry_address("ETHEREUM_SEPOLIA")
            == "0xDbB249E108d19fC1691483Bf897bA8BA0dA99c06")
    assert not unsafe.cas_provisioned
    assert BlockchainNetworks.get_session_registry_address("ETHEREUM_SEPOLIA_UNSAFE") == ""
    assert BlockchainNetworks.get_validator_registry_address("ETHEREUM_SEPOLIA_UNSAFE") == ""


def test_the_securelock_is_registered_as_project_unsafe():
    unsafe = BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE
    safe = BlockchainNetworks.BLOXBERG_TESTNET
    assert unsafe.securelock_name("demo") == "demo-unsafe"
    assert unsafe.securelock_name("demo-unsafe") == "demo-unsafe", "the runtime .env holds the registered name"
    assert safe.securelock_name("demo") == "demo"


def test_the_two_variants_never_share_a_session_name():
    assert BlockchainNetworks.BLOXBERG_TESTNET.session_tag == "testnet"
    assert BlockchainNetworks.BLOXBERG_TESTNET_UNSAFE.session_tag == "testnet_unsafe"
    assert BlockchainNetworks.BLOXBERG_MAINNET.session_tag == "mainnet"


def test_run_resolves_each_network_to_the_runners():
    assert run._resolve_network("BLOXBERG_TESTNET_UNSAFE", None) == ("BLOXBERG", "TESTNET_UNSAFE")
    assert run._resolve_network("BLOXBERG_TESTNET", None) == ("BLOXBERG", "TESTNET")
    assert run._resolve_network("POLYGON_AMOY", None) == ("POLYGON", "AMOY")
    assert run._resolve_network("ETHEREUM_SEPOLIA", None) == ("ETHEREUM", "SEPOLIA")
    assert run._resolve_network("ETHEREUM_SEPOLIA_UNSAFE", None) == ("ETHEREUM", "SEPOLIA_UNSAFE")
    assert run._resolve_network("LITVM_LITEFORGE", None) == ("LITVM", "LITEFORGE")
    assert run._resolve_network("LITVM_LITEFORGE_UNSAFE", None) == ("LITVM", "LITEFORGE_UNSAFE")


def test_every_network_is_one_the_runner_knows():
    from ethernity_cloud_runner_py.enums import ECNetwork
    for member in BlockchainNetworks:
        name, kind = member.runner_network
        config = getattr(getattr(ECNetwork, name), kind, None)
        assert config is not None, f"{member.name} -> {name} {kind}"
        assert config.CHAIN_ID == member.chain_id, member.name
        assert config.PROTOCOL_ADDRESS.lower() == member.protocol_contract_address.lower(), member.name
        assert config.TRUSTEDZONE_IMAGE.endswith("-unsafe") == member.is_unsafe, member.name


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
    assert run._trustedzone_for(member, None) == "etny-pynithy-testnet-unsafe"
    assert run._trustedzone_for(None, None) is None
