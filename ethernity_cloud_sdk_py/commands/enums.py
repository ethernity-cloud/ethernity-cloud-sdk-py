from enum import Enum
from dataclasses import dataclass
from typing import Optional

@dataclass
class TemplateConfig:
    trusted_zone_image: Optional[str] = None
    docker_repo_url: Optional[str] = None
    docker_login: Optional[str] = None
    docker_password: Optional[str] = None
    base_image_tag: Optional[str] = None


class dAppTypes(Enum):
    PYNITHY = "Pynithy"
    CUSTOM = "Custom"


# The SDK registry the base images and the trustedzones are pulled from.
SDK_REGISTRY = "registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry"
BASE_IMAGES = f"{SDK_REGISTRY}/sconecuratedimages/apps"
# The SCONE Python base of the securelock, by its tag and its digest, as
# etny-pynithy's v3/build/trustedzone/Dockerfile.tmpl names it: the
# interpreter and the standard library of the enclave's root are its.
BASE_IMAGE_TAG = ("python-3.14.6-alpine3.24-scone6.0.7"
                  "@sha256:55b63a0ad36d77b30aec17a96db0a7dc44b0667c6e132f6b2b8e869c2adddf89")
# What a project of a network this release holds no row of runs with: the
# 1.x package, which serves the networks whose PoX is not 2.0.
ONE_X_PACKAGE = 'pip install "ethernity-cloud-sdk-py<2"'


def _pynithy(trusted_zone_image):
    """The template images of a network whose Pynithy trustedzone is
    `trusted_zone_image`."""
    return {dAppTypes.PYNITHY.value: TemplateConfig(
        trusted_zone_image=trusted_zone_image, docker_repo_url=BASE_IMAGES, docker_login="", docker_password="",
        base_image_tag=BASE_IMAGE_TAG)}


class BlockchainNetworks(Enum):
    """The PoX 2.0 networks of this release. A network's PoX and image
    registry address are empty until its PoX 2.0 contracts are deployed, as
    are its SessionRegistry, ValidatorRegistry and state registry in the maps
    below; ecld-build and ecld-publish refuse a network without them
    (commands/pox_check.py). The trustedzone of a network is its name in the
    agent's table of PoX 2.0 networks; an -unsafe network's is the name of
    the network beside it with -unsafe after it. The network type is the
    word the securelock bakes (`__NETWORK_TYPE__`) and the published compose
    and ecld-info read: testnet_cas on a network whose trustedzone attests,
    every network that is not -unsafe, as both trustedzone lines bake it,
    and testnet on an -unsafe network."""
    BLOXBERG_TESTNET = (
        "Bloxberg Testnet", # Network display name
        "bloxberg", # Network short name
        # CAS-attested: SESSION_REGISTRY_ADDRESSES names a SessionRegistry for
        # this network, so the securelock is provisioned by the ethernity-cas
        # validator set (see `cas_provisioned`).
        "testnet_cas", # Network type
        # PoX 2.0 (VERSION() answers "2.0"), deployed 2026-12-22.
        "0x692De5b4AB4f782a97CCBf795903824710D4DB71", # protocol contract address
        "0xB7542D799ACcC15b9d30254213C5FCB785402EBD", # Image Registry Contract Address (ECImageRegistryV4)
        # The endpoint the runner, the node and the CAS validators use.
        "https://bloxberg.ethernity.cloud",
        8995,  # Chain ID
        False, # EIP 1559 SUPPORT
        0.002,  # Gas Price in Gwei (2,000,000 wei)
        0.002,  # maxFeePerGas in Gwei
        0.0001,    # maxPriorityFeePerGas in Gwei
        _pynithy("etny-pynithy-testnet-pox20"),
    )
    BLOXBERG_TESTNET_UNSAFE = (
        "Bloxberg Testnet unsafe (no CAS)", # Network display name
        "bloxberg", # Network short name
        # The chain of BLOXBERG_TESTNET, for hardware SGX platforms the CAS
        # cannot attest (EPID-only, SGX1 with or without FLC). No CAS: the
        # securelock and the -unsafe trustedzone are debug-signed and
        # self-sign from MR_ENCLAVE, so a result proves which image ran, not
        # that an enclave ran it. The securelock is registered as
        # <project>-unsafe (UNSAFE_NETWORKS).
        "testnet", # Network type
        "", # protocol contract address
        "", # Image Registry Contract Address
        "https://bloxberg.ethernity.cloud",
        8995,  # Chain ID
        False, # EIP 1559 SUPPORT
        0.002,  # Gas Price in Gwei
        0.002,  # maxFeePerGas in Gwei
        0.0001,    # maxPriorityFeePerGas in Gwei
        _pynithy("etny-pynithy-testnet-pox20-unsafe"),
    )
    POLYGON_AMOY = (
        "Polygon Amoy", # Network display name
        "polygon", # Network short name
        "testnet_cas", # Network type
        "", # protocol contract address
        "", # Image Registry Contract Address
        "https://polygon-amoy-bor-rpc.publicnode.com",
        80002,  # Chain ID for Polygon Amoy Testnet
        True, # EIP 1559 SUPPORT
        100,  # Gas Price in Gwei
        64,  # maxFeePerGas in Gwei
        32,  # maxPriorityFeePerGas in Gwei
        _pynithy("ecld-pynithy-amoy-pox20"),
    )
    POLYGON_AMOY_UNSAFE = (
        "Polygon Amoy unsafe (no CAS)", # Network display name
        "polygon", # Network short name
        # The chain of POLYGON_AMOY, for hardware SGX platforms the CAS cannot
        # attest; no CAS, debug-signed enclaves that self-sign from
        # MR_ENCLAVE, the securelock registered as <project>-unsafe
        # (UNSAFE_NETWORKS), as BLOXBERG_TESTNET_UNSAFE.
        "testnet", # Network type
        "", # protocol contract address
        "", # Image Registry Contract Address
        "https://polygon-amoy-bor-rpc.publicnode.com",
        80002,  # Chain ID for Polygon Amoy Testnet
        True, # EIP 1559 SUPPORT
        100,  # Gas Price in Gwei
        64,  # maxFeePerGas in Gwei
        32,  # maxPriorityFeePerGas in Gwei
        _pynithy("ecld-pynithy-amoy-pox20-unsafe"),
    )
    IOTEX_TESTNET = (
        "IoTeX Testnet", # Network display name
        "iotex", # Network short name
        "testnet_cas", # Network type
        "", # protocol contract address
        "", # Image Registry Contract Address
        "https://babel-api.testnet.iotex.io",
        4690,  # Chain ID for IoTeX Testnet
        True, # EIP 1559 SUPPORT
        5,   # Gas Price in Gwei
        1500,  # maxFeePerGas in Gwei
        1,    # maxPriorityFeePerGas in Gwei
        _pynithy("ecld-pynithy-iotex-testnet-pox20"),
    )

    ETHEREUM_SEPOLIA = (
        "Ethereum Sepolia", # Network display name
        "ethereum", # Network short name
        "testnet_cas", # Network type
        "", # protocol contract address
        "", # Image Registry Contract Address
        "https://sepolia.gateway.tenderly.co",
        11155111,  # Chain ID for Ethreum Sepolia
        True, # EIP 1559 SUPPORT
        5,   # Gas Price in Gwei
        15,  # maxFeePerGas in Gwei
        1,    # maxPriorityFeePerGas in Gwei
        _pynithy("ecld-pynithy-ethereum-sepolia-pox20"),
    )

    ETHEREUM_SEPOLIA_UNSAFE = (
        "Ethereum Sepolia unsafe (no CAS)", # Network display name
        "ethereum", # Network short name
        # The chain of ETHEREUM_SEPOLIA, for hardware SGX platforms the CAS
        # cannot attest. No CAS: the securelock and the -unsafe trustedzone
        # are debug-signed and self-sign from MR_ENCLAVE. The securelock is
        # registered as <project>-unsafe (UNSAFE_NETWORKS).
        "testnet", # Network type
        "", # protocol contract address
        "", # Image Registry Contract Address
        "https://sepolia.gateway.tenderly.co",
        11155111,  # Chain ID for Ethreum Sepolia
        True, # EIP 1559 SUPPORT
        5,   # Gas Price in Gwei
        15,  # maxFeePerGas in Gwei
        1,    # maxPriorityFeePerGas in Gwei
        _pynithy("ecld-pynithy-ethereum-sepolia-pox20-unsafe"),
    )

    LITVM_LITEFORGE = (
        "LitVM LiteForge", # Network display name
        "litvm", # Network short name
        "testnet_cas", # Network type
        "", # protocol contract address
        "", # Image Registry Contract Address
        # The LiteForge HTTP RPC, hosted by Zeeve (docs.litvm.com
        # get-started-on-testnet/add-to-wallet); it refuses an eth_getLogs range
        # wider than 3000 blocks.
        "https://rpc.testnet.liteforge.zeeve.net/",
        4441,  # Chain ID for LitVM LiteForge
        True, # EIP 1559 SUPPORT
        2,   # Gas Price in Gwei
        2,  # maxFeePerGas in Gwei -- the default ceiling of the fee per gas
            # (commands/fees.py; ECLD_MAX_FEE_PER_GAS sets another); the fee is
            # the latest block's base fee * 1.1 + the priority fee, 0.011 gwei
            # at the chain's 0.01 gwei base fee.
        0,    # maxPriorityFeePerGas in Gwei -- LitVM suggests 0 (no tip needed)
        _pynithy("ecld-pynithy-litvm-testnet-pox20"),
    )

    LITVM_LITEFORGE_UNSAFE = (
        "LitVM LiteForge unsafe (no CAS)", # Network display name
        "litvm", # Network short name
        # The chain of LITVM_LITEFORGE, for hardware SGX platforms the CAS
        # cannot attest. No CAS: the securelock and the -unsafe trustedzone
        # are debug-signed and self-sign from MR_ENCLAVE. The securelock is
        # registered as <project>-unsafe (UNSAFE_NETWORKS).
        "testnet", # Network type
        "", # protocol contract address
        "", # Image Registry Contract Address
        # The LiteForge HTTP RPC of LITVM_LITEFORGE.
        "https://rpc.testnet.liteforge.zeeve.net/",
        4441,  # Chain ID for LitVM LiteForge
        True, # EIP 1559 SUPPORT
        2,   # Gas Price in Gwei
        2,  # maxFeePerGas in Gwei
        0,    # maxPriorityFeePerGas in Gwei
        _pynithy("ecld-pynithy-litvm-testnet-pox20-unsafe"),
    )

    def __init__(
        self,
        display_name,
        network,
        network_type,
        protocol_contract_address,
        image_registry_contract_address,
        rpc_url,
        chain_id,
        is_eip1559,
        gasprice,
        maxfeepergas,
        maxpriorityfeepergas,
        template_images
    ):
        self.display_name = display_name
        self.network = network
        self.network_type = network_type
        self.protocol_contract_address = protocol_contract_address
        self.image_registry_contract_address = image_registry_contract_address
        self.rpc_url = rpc_url
        self.chain_id = chain_id
        self.is_eip1559 = is_eip1559
        self.gas_price = gasprice
        self.max_fee_per_gas = maxfeepergas
        self.max_priority_fee_per_gas = maxpriorityfeepergas
        self.template_image = template_images

    @classmethod
    def get_display_options(cls):
        """
        Returns a list of display names for all enum members.
        """
        return [member.display_name for member in cls]

    @classmethod
    def get_network_details(cls, display_name):
        """
        Retrieves all internal values associated with a given display name.

        :param display_name: The display name of the blockchain network.
        :return: An instance of BlockchainNetwork or None if not found.
        """
        for member in cls:
            if member.display_name == display_name:
                return member
        return None  # Or raise an exception if preferred

    @classmethod
    def get_enum_name(cls, display_name):
        """
        ReturnsEnum member names for the requested display name.
        :param display_name: The display name of the blockchain network.
        """
        print("Available Blockchain Network Enums:")
        for member in cls:
            if member.display_name == display_name:
                return member.name

    @classmethod
    def get_details_by_enum_name(cls, enum_name):
        """
        Retrieves all internal values associated with a given Enum member name.

        :param enum_name: The name of the Enum member (e.g., "BLOXBERG_TESTNET").
        :return: An instance of BlockchainNetwork or None if not found.
        """
        try:
            member = cls[enum_name]
            return member
        except KeyError:
            print(f"Enum member '{enum_name}' does not exist.")
            return None

    @classmethod
    def member_of(cls, enum_name):
        """The member named `enum_name`, or None where this release holds
        none of that name."""
        return cls.__members__.get(enum_name) if isinstance(enum_name, str) else None

    @classmethod
    def get_esr_contract_address(cls, enum_name):
        """The state registry (EnclaveStateRegistry) of a network's PoX 2.0,
        which its PoX names as stateRegistryAddress(), or "" where none is
        deployed: an ESR-enabled enclave is not built for such a network."""
        return ESR_CONTRACT_ADDRESSES.get(enum_name, "")

    @classmethod
    def get_validator_registry_address(cls, enum_name):
        """The ethernity-cas ValidatorRegistry of a network, or "" (an -unsafe
        network has none, and a network has none before its cut)."""
        return VALIDATOR_REGISTRY_ADDRESSES.get(enum_name, "")

    @classmethod
    def get_session_registry_address(cls, enum_name):
        """The ethernity-cas SessionRegistry of a network, or "": the
        securelock session is registered there by `ecld-publish`."""
        return SESSION_REGISTRY_ADDRESSES.get(enum_name, "")

    @classmethod
    def get_session_rules_form(cls, enum_name):
        """The form of the rules of the network's SessionRegistry
        (SESSION_RULES_FORM), or None for a network without one."""
        return SESSION_RULES_FORM.get(enum_name)

    @property
    def cas_provisioned(self):
        """Whether the securelock takes its certificate from a CAS session: a
        network with a SessionRegistry (ethernity-cas)."""
        return bool(SESSION_REGISTRY_ADDRESSES.get(self.name, ""))

    @property
    def signs_own_certificate(self):
        """Whether the securelock of this network signs its own certificate,
        from the two values the build bakes into it (its network type and
        its ValidatorRegistry, get_validator_registry_address): type testnet
        and no ValidatorRegistry, the securelock's build_road
        ROAD_SELF_SIGNED."""
        return self.network_type == "testnet" and not VALIDATOR_REGISTRY_ADDRESSES.get(self.name, "")

    def runs_scripts(self, saved_state):
        """Whether a dApp of this network runs its payload as a script: where
        its securelock signs its own certificate (signs_own_certificate) and
        the dApp keeps no saved state (`saved_state` false). Every other
        dApp's payload is one call of a function of its backend, or a
        session's one assignment (payload_form)."""
        return self.signs_own_certificate and not saved_state

    @property
    def is_unsafe(self):
        """Whether this is an -unsafe variant (UNSAFE_NETWORKS): no CAS, the
        securelock registered as <project>-unsafe, and no LAS in its compose."""
        return self.name in UNSAFE_NETWORKS

    @property
    def cas_variant(self):
        """The CAS-attested network an -unsafe variant has the chain of
        (UNSAFE_NETWORKS); None for every other member."""
        sibling = UNSAFE_NETWORKS.get(self.name)
        return type(self)[sibling] if sibling else None

    def securelock_name(self, project_name):
        """The Image Registry name the project's securelock is published and
        run under on this network: <project>-unsafe on an -unsafe variant, so
        one dApp holds both variants under names of its own. A name that
        already carries the suffix (the runtime .env holds the registered
        name) is returned as it is."""
        if not self.is_unsafe or project_name.endswith("-unsafe"):
            return project_name
        return f"{project_name}-unsafe"

    @property
    def session_tag(self):
        """The network part of the securelock session name
        (<project>_SECURELOCK_V3_<session_tag>_<version>), apart from the
        network type: testnet, and testnet_unsafe on an -unsafe network, so
        the two testnet variants of one project never share a session name
        and a project's sessions keep their names."""
        return "testnet_unsafe" if self.is_unsafe else "testnet"

    @property
    def trustedzone_tag(self):
        """The tag the network's trustedzone is published under in the SDK
        registry (<SDK_REGISTRY>/<trusted_zone_image>/trustedzone:<tag>): the
        key the trustedzones' pipelines push the image under
        (TRUSTEDZONE_TAGS), or None for a network whose trustedzone no
        pipeline pushes."""
        return TRUSTEDZONE_TAGS.get(self.name)

    @property
    def runner_network(self):
        """(network name, network type) the runner knows this network by
        (RUNNER_NETWORKS): an -unsafe network is the runner's -unsafe type."""
        return RUNNER_NETWORKS[self.name]


# The state registries (EnclaveStateRegistry) of the networks' PoX 2.0,
# keyed by BlockchainNetworks member name: the address the PoX answers as
# stateRegistryAddress(), baked into an ESR-enabled enclave at build time and
# written into its session. A network not listed has none.
ESR_CONTRACT_ADDRESSES = {
    "BLOXBERG_TESTNET": "0x375C4812Da3E13eE62F09bf3B12AB6067DbD238e",
}

# The ethernity-cas ValidatorRegistry of each network, keyed like the map
# above. Baked into the enclave at build time so it can verify the CAS that
# provisions it (ECAS_CAS_QUOTE self-attestation); its keyStore() holds the
# members' records of the key sets. A network not listed has none.
VALIDATOR_REGISTRY_ADDRESSES = {
    "BLOXBERG_TESTNET": "0xb45C727484870C93Df477f1C6e93F6449f3ad76A",
}

# The ethernity-cas SessionRegistry of each network, keyed like the maps
# above. A network listed here is CAS-attested: `ecld-publish` registers the
# securelock session in it (body pinned to IPFS as CIDv1/raw/sha2-256) -- the
# validator set reads its sessions from the chain and accepts no POST -- and
# the securelock takes its certificate from the CAS session.
SESSION_REGISTRY_ADDRESSES = {
    "BLOXBERG_TESTNET": "0xD072e75294549d4b0b418B72fFe08Edc659896c4",
}

# The form of each SessionRegistry's rules above, as its RULES_FORM() numbers
# it: 1, a flat measurement list, or 2, a list per service
# (session_registry.py).
SESSION_RULES_FORM = {
    "BLOXBERG_TESTNET": 2,
}

# The -unsafe variants: networks whose enclaves run without a CAS on platforms
# the CAS cannot attest, each with the CAS-attested network it has the chain
# of. Keyed by member name; see BLOXBERG_TESTNET_UNSAFE.
UNSAFE_NETWORKS = {
    "BLOXBERG_TESTNET_UNSAFE": "BLOXBERG_TESTNET",
    "LITVM_LITEFORGE_UNSAFE": "LITVM_LITEFORGE",
    "ETHEREUM_SEPOLIA_UNSAFE": "ETHEREUM_SEPOLIA",
    "POLYGON_AMOY_UNSAFE": "POLYGON_AMOY",
}

# The tag each network's trustedzone is pushed under in the SDK registry
# (`trustedzone_tag`): the trustedzones' pipelines push the image under the
# key of the network's entry in their v3/networks.yaml.
TRUSTEDZONE_TAGS = {
    "BLOXBERG_TESTNET": "bloxberg_testnet_pox20",
}

# The (network name, network type) each member is in the runner's network
# tables (ethernity_cloud_runner_py ECNetwork). An -unsafe member is the
# runner's -unsafe type, which runs only -unsafe trustedzones.
RUNNER_NETWORKS = {
    "BLOXBERG_TESTNET": ("BLOXBERG", "TESTNET"),
    "BLOXBERG_TESTNET_UNSAFE": ("BLOXBERG", "TESTNET_UNSAFE"),
    "POLYGON_AMOY": ("POLYGON", "AMOY"),
    "POLYGON_AMOY_UNSAFE": ("POLYGON", "AMOY_UNSAFE"),
    "IOTEX_TESTNET": ("IOTEX", "TESTNET"),
    "ETHEREUM_SEPOLIA": ("ETHEREUM", "SEPOLIA"),
    "ETHEREUM_SEPOLIA_UNSAFE": ("ETHEREUM", "SEPOLIA_UNSAFE"),
    "LITVM_LITEFORGE": ("LITVM", "LITEFORGE"),
    "LITVM_LITEFORGE_UNSAFE": ("LITVM", "LITEFORGE_UNSAFE"),
}
