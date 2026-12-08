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

class BlockchainNetworks(Enum):
    BLOXBERG_MAINNET = (
        "Bloxberg Mainnet", # Network display name
        "bloxberg", # Network short name
        "mainnet", # Network type
        "0x549A6E06BB2084100148D50F51CF77a3436C3Ae7", # protocol contract address
        "0x15D73a742529C3fb11f3FA32EF7f0CC3870ACA31", # Image Registry Contract Address
        "https://core.bloxberg.org",
        8995,  # Example Chain ID
        False, # EIP-1559 SUPPORT
        0.002,  # Gas Price in Gwei for Legacy Mode
        0.002,  # maxFeePerGas in Gwei for EIP-1559
        0.0001,    # maxPriorityFeePerGas in Gwei for EIP-1559
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="etny-pynithy",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }        
    )
    BLOXBERG_TESTNET = (
        "Bloxberg Testnet", # Network display name
        "bloxberg", # Network short name
        # CAS-attested: SESSION_REGISTRY_ADDRESSES names a SessionRegistry for
        # this network, so the securelock is provisioned by the ethernity-cas
        # validator set exactly as on mainnet (see `cas_provisioned`).
        "testnet", # Network type
        # The PoX 2.0 implementation of pox-smart-contract-litvm,
        # deployed 2026-11-18 on the EthernityCloudStorage 0xEE3aAa1A... of
        # 2026-11-14 (PRICING-PLAN.md section 9); its compute figures are
        # whole GFLOPS. The token stays the legacy proxy 0x02882F03..., which
        # is also the old PoX: the orders placed through it stay on the legacy
        # path and are not served by PoX 2.0.
        "0x830c781F0352050343211B6BFA83600B3e77647C", # protocol contract address
        "0xa372a6e1Eb7Fcf343AF6b91E809b900C55001CD1", # Image Registry Contract Address (ECImageRegistryV3, deployed 2026-10-06)
        # The endpoint the runner, the node and the CAS validators use. The
        # public core.bloxberg.org lagged thousands of blocks and stalled
        # requests indefinitely on 2026-09-27, hanging a publish mid-way.
        "https://bloxberg.ethernity.cloud",
        8995,  # Example Chain ID
        False, # EIP 1559 SUPPORT
        0.002,  # Example Gas Price in Gwei
        0.002,  # maxFeePerGas in Gwei
        0.0001,    # maxPriorityFeePerGas in Gwei
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="etny-pynithy-testnet",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
    )
    BLOXBERG_TESTNET_UNSAFE = (
        "Bloxberg Testnet unsafe (no CAS)", # Network display name
        "bloxberg", # Network short name
        # The same chain and contracts as BLOXBERG_TESTNET, for hardware SGX
        # platforms the CAS cannot attest (EPID-only, SGX1 with or without
        # FLC). No CAS: the securelock and the -unsafe trustedzone are
        # debug-signed and self-sign from MR_ENCLAVE, so a result proves which
        # image ran, not that an enclave ran it. The securelock is registered
        # as <project>-unsafe (UNSAFE_NETWORKS).
        "testnet", # Network type
        "0x830c781F0352050343211B6BFA83600B3e77647C", # protocol contract address
        "0xa372a6e1Eb7Fcf343AF6b91E809b900C55001CD1", # Image Registry Contract Address (ECImageRegistryV3, deployed 2026-10-06)
        "https://bloxberg.ethernity.cloud",
        8995,  # Example Chain ID
        False, # EIP 1559 SUPPORT
        0.002,  # Example Gas Price in Gwei
        0.002,  # maxFeePerGas in Gwei
        0.0001,    # maxPriorityFeePerGas in Gwei
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="etny-pynithy-testnet-unsafe",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
    )
    POLYGON_MAINNET = (
        "Polygon Mainnet", # Network display name
        "polygon", # Network short name
        "mainnet", # Network type
        "0x439945BE73fD86fcC172179021991E96Beff3Cc4", # protocol contract address
        "0x689f3806874d3c8A973f419a4eB24e6fBA7E830F", # Image Registry Contract Address
        "https://polygon-bor-rpc.publicnode.com",
        137,  # Chain ID for Polygon Mainnet
        True, # EIP 1559 SUPPORT
        200,  # Gas Price in Gwei
        500,  # maxFeePerGas in Gwei -- the default ceiling of the fee per gas
              # (commands/fees.py; ECLD_MAX_FEE_PER_GAS sets another). The fee
              # is the latest block's base fee * 1.1 + the priority fee, so
              # this admits a base fee up to 425.4 gwei.
        32,  # maxPriorityFeePerGas in Gwei
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="ecld-pynithy",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }  
    )
    POLYGON_AMOY = (
        "Polygon Amoy", # Network display name
        "polygon", # Network short name
        "testnet", # Network type
        # The PoX 2.0 implementation deployed 2026-11-18, whose compute
        # figures are whole GFLOPS, on the storage and token of the
        # implementations 1.1 0xB8f46D2B... and 0x1579b37C.... A DO request
        # is escrowed by the implementation it was posted through, so only
        # this one is served.
        "0xd1182deA61CDa785C320cdBE5888EaC4178cAAF2", # protocol contract address
        "0x0C0f52ebd72cd2d2cBe94F385c9e23cec528b706", # Image Registry Contract Address (ECImageRegistryV3, deployed 2026-10-28)
        "https://polygon-amoy-bor-rpc.publicnode.com",
        80002,  # Chain ID for Polygon Amoy Testnet
        True, # EIP 1559 SUPPORT
        100,  # Gas Price in Gwei
        500,  # maxFeePerGas in Gwei -- the default ceiling of the fee per gas
              # (commands/fees.py; ECLD_MAX_FEE_PER_GAS sets another). The fee
              # is the latest block's base fee * 1.1 + the priority fee, so
              # this admits a base fee up to 425.4 gwei.
        32,  # maxPriorityFeePerGas in Gwei
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="ecld-pynithy-amoy",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
    )
    POLYGON_AMOY_UNSAFE = (
        "Polygon Amoy unsafe (no CAS)", # Network display name
        "polygon", # Network short name
        # The same chain and contracts as POLYGON_AMOY, for hardware SGX
        # platforms the CAS cannot attest; no CAS, debug-signed enclaves that
        # self-sign from MR_ENCLAVE, the securelock registered as
        # <project>-unsafe (UNSAFE_NETWORKS), as BLOXBERG_TESTNET_UNSAFE.
        "testnet", # Network type
        "0xd1182deA61CDa785C320cdBE5888EaC4178cAAF2", # protocol contract address
        "0x0C0f52ebd72cd2d2cBe94F385c9e23cec528b706", # Image Registry Contract Address (ECImageRegistryV3, deployed 2026-10-28)
        "https://polygon-amoy-bor-rpc.publicnode.com",
        80002,  # Chain ID for Polygon Amoy Testnet
        True, # EIP 1559 SUPPORT
        100,  # Gas Price in Gwei
        500,  # maxFeePerGas in Gwei -- the default ceiling of the fee per gas,
              # as POLYGON_AMOY's: it admits a base fee up to 425.4 gwei.
        32,  # maxPriorityFeePerGas in Gwei
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="ecld-pynithy-amoy-unsafe",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
    )
    IOTEX_TESTNET = (
        "IoTeX Testnet", # Network display name
        "iotex", # Network short name
        "testnet", # Network type
        "0xD56385A97413Ed80E28B1b54A193b98F2C49c975", # protocol contract address
        "0xa7467A6391816be9367a1cC52E0ef0c15FfE3cCC", # Image Registry Contract Address
        "https://babel-api.testnet.iotex.io",
        4690,  # Chain ID for IoTeX Testnet
        True, # EIP 1559 SUPPORT
        5,   # Gas Price in Gwei
        1500,  # maxFeePerGas in Gwei
        1,    # maxPriorityFeePerGas in Gwei
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="ecld-pynithy-iotex-testnet",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
    )

    ETHEREUM_SEPOLIA = (
        "Ethereum Sepolia", # Network display name
        "ethereum", # Network short name
        "testnet", # Network type
        # Ethereum Sepolia. The PoX is the EthernityImplementationV2 1.1 of
        # 2026-10-14 (pox-smart-contract feature/fee-splitters), the one
        # Sepolia's CAS set validates orders on; the image registry is the
        # ECImageRegistryV3 of the same day, which records an image before its
        # certificate and owns securelock names per wallet. Both are owned by
        # 0xA247...; the previous family (PoX 0x29D3eC87..., V1 registry
        # 0x55e0ad45...) is abandoned. CAS-attested by Sepolia's own
        # ethernity-cas set: SESSION_REGISTRY_ADDRESSES names its SessionRegistry
        # (`cas_provisioned`).
        "0x798975F9FdD90A21Cb11Ac26F1377e1542c58f9c", # protocol contract address
        "0xa7E43a269E3307cf9d246b07df2B89CAA1b4C42F", # Image Registry Contract Address (ECImageRegistryV3, deployed 2026-10-14)
        "https://ethereum-sepolia-rpc.publicnode.com",
        11155111,  # Chain ID for Ethreum Sepolia
        True, # EIP 1559 SUPPORT
        5,   # Gas Price in Gwei
        15,  # maxFeePerGas in Gwei
        1,    # maxPriorityFeePerGas in Gwei
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="ecld-pynithy-ethereum-sepolia",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
    )

    ETHEREUM_SEPOLIA_UNSAFE = (
        "Ethereum Sepolia unsafe (no CAS)", # Network display name
        "ethereum", # Network short name
        # The same chain and contracts as ETHEREUM_SEPOLIA, for hardware SGX
        # platforms the CAS cannot attest. No CAS: the securelock and the
        # -unsafe trustedzone are debug-signed and self-sign from MR_ENCLAVE.
        # The securelock is registered as <project>-unsafe (UNSAFE_NETWORKS).
        "testnet", # Network type
        "0x798975F9FdD90A21Cb11Ac26F1377e1542c58f9c", # protocol contract address
        "0xa7E43a269E3307cf9d246b07df2B89CAA1b4C42F", # Image Registry Contract Address (ECImageRegistryV3, deployed 2026-10-14)
        "https://ethereum-sepolia-rpc.publicnode.com",
        11155111,  # Chain ID for Ethreum Sepolia
        True, # EIP 1559 SUPPORT
        5,   # Gas Price in Gwei
        15,  # maxFeePerGas in Gwei
        1,    # maxPriorityFeePerGas in Gwei
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="ecld-pynithy-ethereum-sepolia-unsafe",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
    )

    LITVM_LITEFORGE = (
        "LitVM LiteForge", # Network display name
        "litvm", # Network short name
        "testnet", # Network type
        # LitVM (LiteForge) testnet -- Litecoin EVM ZK-rollup (Arbitrum Orbit),
        # gas token zkLTC. The PoX is the EthernityImplementationV2 1.1 of
        # 2026-10-11 (pox-smart-contract feature/fee-splitters), the one LitVM's
        # CAS set validates orders on. The image registry is the ECImageRegistryV3
        # of 2026-10-12, which records an image before its certificate and owns
        # securelock names per wallet (the V1 before it, 0x55e0ad45..., holds
        # the images published up to that day). CAS-attested by LitVM's own
        # ethernity-cas set: SESSION_REGISTRY_ADDRESSES names its SessionRegistry
        # (`cas_provisioned`).
        "0xE35991de1f2A435e29E70406FA2781b1AffCb168", # protocol contract address
        "0xAf8Ce29103E1f59feDD49688ff070Ffc2346AF1D", # Image Registry Contract Address (ECImageRegistryV3, deployed 2026-10-12)
        # The LiteForge HTTP RPC, hosted by Zeeve since 2026-11-12 (docs.litvm.com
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
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="ecld-pynithy-litvm-testnet",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
    )

    LITVM_LITEFORGE_UNSAFE = (
        "LitVM LiteForge unsafe (no CAS)", # Network display name
        "litvm", # Network short name
        # The same chain and contracts as LITVM_LITEFORGE, for hardware SGX
        # platforms the CAS cannot attest. No CAS: the securelock and the
        # -unsafe trustedzone are debug-signed and self-sign from MR_ENCLAVE.
        # The securelock is registered as <project>-unsafe (UNSAFE_NETWORKS).
        "testnet", # Network type
        "0xE35991de1f2A435e29E70406FA2781b1AffCb168", # protocol contract address
        "0xAf8Ce29103E1f59feDD49688ff070Ffc2346AF1D", # Image Registry Contract Address (ECImageRegistryV3, deployed 2026-10-12)
        # The LiteForge HTTP RPC of LITVM_LITEFORGE, hosted by Zeeve since 2026-11-12.
        "https://rpc.testnet.liteforge.zeeve.net/",
        4441,  # Chain ID for LitVM LiteForge
        True, # EIP 1559 SUPPORT
        2,   # Gas Price in Gwei
        2,  # maxFeePerGas in Gwei
        0,    # maxPriorityFeePerGas in Gwei
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="ecld-pynithy-litvm-testnet-unsafe",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
    )

    BLOXBERG_TESTNET_POX10 = (
        "Bloxberg Testnet PoX 1.0", # Network display name
        "bloxberg", # Network short name
        # The bloxberg testnet PoX 1.0 network, bloxberg_testnet_pox10: a copy
        # of the bloxberg mainnet's PoX 1.0 contracts on the same chain (8995),
        # deployed 2026-11-21 from block 30867912. The PoX proxy is also its
        # token (tE10), and the image registry is a V1 ECImageRegistry, which
        # records an image with its certificate. The network type is the one
        # baked into the securelock as NETWORK_TYPE: "mainnet" is a securelock
        # signed --production and provisioned by Scontain's CAS, which is how
        # the trustedzones of this network are built, as BLOXBERG_MAINNET's
        # are. No SessionRegistry and no ValidatorRegistry. The session tag
        # and the trustedzone tag are the network's word (SESSION_TAGS,
        # `trustedzone_tag`).
        "mainnet", # Network type
        "0x69A7bEB5Da2d3dA711d52E491D71e51296b08745", # protocol contract address
        "0x7dBC1b591cc3b7136D863bc7430C6Db50E929665", # Image Registry Contract Address (V1 ECImageRegistry)
        "https://bloxberg.ethernity.cloud",
        8995,  # Chain ID for bloxberg
        False, # EIP-1559 SUPPORT
        0.002,  # Gas Price in Gwei for Legacy Mode
        0.002,  # maxFeePerGas in Gwei for EIP-1559
        0.0001,    # maxPriorityFeePerGas in Gwei for EIP-1559
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="etny-pynithy-testnet-pox10",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
    )

    POLYGON_AMOY_POX10 = (
        "Polygon Amoy PoX 1.0", # Network display name
        "polygon", # Network short name
        # The Polygon Amoy PoX 1.0 network, polygon_amoy_pox10: a copy of
        # Polygon mainnet's PoX 1.0 contracts on Amoy (80002), deployed
        # 2026-11-21 from block 53417996, on the storage 0x20B9fDBD... and
        # Amoy's test ECLD 0x9927809B.... The image registry is a V1
        # ECImageRegistry. The network type "mainnet" is a securelock signed
        # --production and provisioned by Scontain's CAS, which is how the
        # trustedzones of this network are built, as POLYGON_MAINNET's are. No
        # SessionRegistry, no ValidatorRegistry and no ESR. The session tag
        # and the trustedzone tag are the network's word. The RPC, the chain
        # id and the fees are POLYGON_AMOY's.
        "mainnet", # Network type
        "0x9Aad82557c84c11C4031382d8Bf2cacF8f256a02", # protocol contract address
        "0xa2EE2a9118d0011AF05a6196c862D37d8c29F8eC", # Image Registry Contract Address (V1 ECImageRegistry)
        "https://polygon-amoy-bor-rpc.publicnode.com",
        80002,  # Chain ID for Polygon Amoy Testnet
        True, # EIP 1559 SUPPORT
        100,  # Gas Price in Gwei
        500,  # maxFeePerGas in Gwei -- the default ceiling of the fee per gas,
              # as POLYGON_AMOY's: it admits a base fee up to 425.4 gwei.
        32,  # maxPriorityFeePerGas in Gwei
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="ecld-pynithy-amoy-pox10",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
    )

    BLOXBERG_TESTNET_POX10_UNSAFE = (
        "Bloxberg Testnet PoX 1.0 unsafe (no CAS)", # Network display name
        "bloxberg", # Network short name
        # The -unsafe network of BLOXBERG_TESTNET_POX10,
        # bloxberg_testnet_pox10_unsafe: its chain, PoX (the tE10 proxy) and
        # V1 image registry, for hardware SGX platforms the CAS cannot attest.
        # No CAS: the securelock and the -unsafe trustedzone are debug-signed
        # and self-sign from MR_ENCLAVE, so a result proves which image ran,
        # not that an enclave ran it. The securelock is registered as
        # <project>-unsafe (UNSAFE_NETWORKS) on the V1 registry, with its
        # certificate in one addImage call.
        "testnet", # Network type
        "0x69A7bEB5Da2d3dA711d52E491D71e51296b08745", # protocol contract address
        "0x7dBC1b591cc3b7136D863bc7430C6Db50E929665", # Image Registry Contract Address (V1 ECImageRegistry)
        "https://bloxberg.ethernity.cloud",
        8995,  # Chain ID for bloxberg
        False, # EIP-1559 SUPPORT
        0.002,  # Gas Price in Gwei for Legacy Mode
        0.002,  # maxFeePerGas in Gwei for EIP-1559
        0.0001,    # maxPriorityFeePerGas in Gwei for EIP-1559
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="etny-pynithy-testnet-pox10-unsafe",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
    )

    POLYGON_AMOY_POX10_UNSAFE = (
        "Polygon Amoy PoX 1.0 unsafe (no CAS)", # Network display name
        "polygon", # Network short name
        # The -unsafe network of POLYGON_AMOY_POX10, polygon_amoy_pox10_unsafe:
        # its chain, PoX, token and V1 image registry, with no CAS,
        # debug-signed enclaves that self-sign from MR_ENCLAVE and the
        # securelock registered as <project>-unsafe, as
        # BLOXBERG_TESTNET_POX10_UNSAFE. The RPC, the chain id and the fees
        # are POLYGON_AMOY_POX10's.
        "testnet", # Network type
        "0x9Aad82557c84c11C4031382d8Bf2cacF8f256a02", # protocol contract address
        "0xa2EE2a9118d0011AF05a6196c862D37d8c29F8eC", # Image Registry Contract Address (V1 ECImageRegistry)
        "https://polygon-amoy-bor-rpc.publicnode.com",
        80002,  # Chain ID for Polygon Amoy Testnet
        True, # EIP 1559 SUPPORT
        100,  # Gas Price in Gwei
        500,  # maxFeePerGas in Gwei -- the default ceiling of the fee per gas,
              # as POLYGON_AMOY_POX10's: it admits a base fee up to 425.4 gwei.
        32,  # maxPriorityFeePerGas in Gwei
        {  # template_images
            dAppTypes.PYNITHY.value: TemplateConfig(
                trusted_zone_image="ecld-pynithy-amoy-pox10-unsafe",
                docker_repo_url="registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/apps",
                docker_login="",
                docker_password="",
                base_image_tag="python-3.14.6-alpine3.24-scone6.0.7"
            ),
        }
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

        :param enum_name: The name of the Enum member (e.g., "BLOXBERG_MAINNET").
        :return: An instance of BlockchainNetwork or None if not found.
        """
        try:
            member = cls[enum_name]
            return member
        except KeyError:
            print(f"Enum member '{enum_name}' does not exist.")
            return None

    @classmethod
    def get_esr_contract_address(cls, enum_name):
        """Canonical Enclave State Registry address for a network, or "".

        Kept as a side map rather than another positional field in the tuples
        above: those entries are unlabelled, so inserting a value would mean
        editing every one and risking a silent shift that assigns, say, an RPC
        URL to a contract address.

        Empty string = ESR is not deployed on that network yet. Callers must
        treat that as "ESR unavailable here" and fail loudly rather than baking
        an empty address into a sealed enclave (which is exactly the
        empty-result class of bug ESR is meant to close).
        """
        return ESR_CONTRACT_ADDRESSES.get(enum_name, "")

    @classmethod
    def get_validator_registry_address(cls, enum_name):
        """ethernity-cas ValidatorRegistry address for a network, or "".

        Same side-map pattern as the ESR address above. "" = no registry on
        that network; the built enclave then SKIPS CAS self-attestation
        (log-only absence, never a refusal), so networks without a validator
        fleet keep working unchanged.
        """
        return VALIDATOR_REGISTRY_ADDRESSES.get(enum_name, "")

    @classmethod
    def get_session_registry_address(cls, enum_name):
        """ethernity-cas SessionRegistry address for a network, or "".

        Set for a CAS-attested testnet: the securelock session is registered
        there by `ecld-publish`. "" on the other networks, whose sessions go
        to the Scontain CAS (network type "mainnet") or nowhere (a testnet
        with no CAS).
        """
        return SESSION_REGISTRY_ADDRESSES.get(enum_name, "")

    @property
    def cas_provisioned(self):
        """Whether the securelock takes its certificate from a CAS session:
        a network of type "mainnet" (Scontain CAS: the mainnets and the
        testnet PoX 1.0 networks), and any testnet with a SessionRegistry
        (ethernity-cas). A testnet without one self-signs from MR_ENCLAVE."""
        return self.network_type == "mainnet" or bool(SESSION_REGISTRY_ADDRESSES.get(self.name, ""))

    @property
    def is_unsafe(self):
        """Whether this is an -unsafe variant (UNSAFE_NETWORKS): no CAS, the
        securelock registered as <project>-unsafe, and no LAS in its compose."""
        return self.name in UNSAFE_NETWORKS

    @property
    def cas_variant(self):
        """The CAS-attested network an -unsafe variant has the chain and
        contracts of (UNSAFE_NETWORKS); None for every other member."""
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
        """The network part of the securelock session name: the member's
        entry in SESSION_TAGS (the network's word, on the testnet PoX 1.0
        networks), else the network type, with the variant on an -unsafe
        network, so the two testnet variants of one project never share a
        session name."""
        if self.name in SESSION_TAGS:
            return SESSION_TAGS[self.name]
        return f"{self.network_type}_unsafe" if self.is_unsafe else self.network_type

    @property
    def trustedzone_tag(self):
        """The tag the network's trustedzone is published under in the SDK
        registry (registry.ethernity.cloud:443/debuggingdelight/
        ethernity-cloud-sdk-registry/<trusted_zone_image>/trustedzone:<tag>):
        the network's key in etny-pynithy's v3/networks.yaml, which its CI
        pushes (.gitlab/build.sh ETH_TZ_TAG). The key is the member name in
        lower case, except the mainnets' and Polygon Amoy's (TRUSTEDZONE_TAGS)."""
        return TRUSTEDZONE_TAGS.get(self.name, self.name.lower())

    @property
    def runner_network(self):
        """(network name, network type) the runner knows this network by
        (RUNNER_NETWORKS): an -unsafe network is the runner's -unsafe type."""
        return RUNNER_NETWORKS[self.name]

    @property
    def extraction_network(self):
        """The network name the certificate extraction service
        (publickey.ethernity.cloud) is sent: the member name, and for an
        -unsafe variant the name of the network it is the variant of, whose
        image registry it publishes to. The -unsafe variant's compose names
        no CAS, so the service runs its securelock without one."""
        return UNSAFE_NETWORKS.get(self.name, self.name)


# Canonical ESR (Enclave State Registry) deployments, keyed by BlockchainNetworks
# member name. See contracts/esr/ for the contract, its ABI and the design
# decisions; the address is baked into the enclave at build time so developers
# never hand-wire it.
#
# "" means not deployed on that network yet -- ecld-build refuses to build an
# ESR-enabled enclave for such a network instead of sealing in an empty value.
ESR_CONTRACT_ADDRESSES = {
    # EXTENDED registry (adds commitFor: node-relayed, signature-verified state
    # commits so enclaves need no gas -- see contracts/esr/RELAY-DESIGN.md).
    # Replaces the original bloxberg 0x4f6c... / litvm 0xb0D2... which had only
    # the direct commit() path.
    #
    # Bloxberg "mainnet" and "testnet" are the SAME CHAIN (both chainId 8995),
    # separated by different PROTOCOL contracts, so each keeps its own ESR.
    #
    # Nonce-aware enumerable registries (2026-08-15): the PUBLIC per-
    # (enclave, key) nonce (getNonce view) advances by exactly 1 on every
    # commit -- omitted (wire 0) is auto-assigned by the registry itself,
    # a pinned value must be exactly stored + 1 (no gaps, no reuse).
    "BLOXBERG_MAINNET": "0x4Bf5cDE3BFD73dd10B707f8B123Ba631D2EBEAD2",
    "BLOXBERG_TESTNET": "0x0Ea1728EAE108FD3B9340ae91451348E2Cc6b4E4",
    "BLOXBERG_TESTNET_UNSAFE": "0x0Ea1728EAE108FD3B9340ae91451348E2Cc6b4E4",
    "LITVM_LITEFORGE": "0x709052Fe77Af543d3d9FE2Ac06a15c635c8D4Be5",
    "LITVM_LITEFORGE_UNSAFE": "0x709052Fe77Af543d3d9FE2Ac06a15c635c8D4Be5",
    # Deployed 2026-10-14 with Sepolia's PoX family (pox-smart-contract
    # deploy/08-deploy-esr.js, the same source as contracts/esr).
    "ETHEREUM_SEPOLIA": "0x9927809B61122B2af3f3b3A3303875e0687b8eE3",
    "ETHEREUM_SEPOLIA_UNSAFE": "0x9927809B61122B2af3f3b3A3303875e0687b8eE3",
    # Deployed 2026-10-28 with Amoy's PoX implementation 1.1 (pox-smart-contract
    # deploy/08-deploy-esr.js).
    "POLYGON_AMOY": "0x1DC58496ed1cA66FD1E0b51fA28A9E7451970843",
    "POLYGON_AMOY_UNSAFE": "0x1DC58496ed1cA66FD1E0b51fA28A9E7451970843",
    # Not deployed yet on these chains. ecld-build must refuse to build an
    # ESR-enabled enclave here rather than sealing in an empty address.
    "POLYGON_MAINNET": "",
    "IOTEX_TESTNET": "",
    # The testnet PoX 1.0 networks. The bloxberg one's trustedzones bake the
    # bloxberg testnet's registry; the Amoy one's bake none, as
    # POLYGON_MAINNET's, and ecld-build refuses an ESR-enabled enclave there.
    "BLOXBERG_TESTNET_POX10": "0x0Ea1728EAE108FD3B9340ae91451348E2Cc6b4E4",
    "POLYGON_AMOY_POX10": "",
    # Their -unsafe networks, whose trustedzones bake the same values
    # (etny-pynithy branch pox-1.0, v3/networks.yaml).
    "BLOXBERG_TESTNET_POX10_UNSAFE": "0x0Ea1728EAE108FD3B9340ae91451348E2Cc6b4E4",
    "POLYGON_AMOY_POX10_UNSAFE": "",
}

# ethernity-cas ValidatorRegistry deployments, keyed like the ESR map above
# (same side-map rationale). Baked into the enclave at build time so it can
# verify the CAS that provisions it (ECAS_CAS_QUOTE self-attestation) --
# build-side on purpose: a rogue CAS must not choose the registry that judges
# it. "" means no registry on that network; the enclave skips the check.
VALIDATOR_REGISTRY_ADDRESSES = {
    # The registry R3 of 2026-11-14 (ethernity-cas CAS-SETUP.md "The cut of
    # 2026-11-14 on bloxberg testnet"), seeded from the sealed Phase 2
    # registry 0x8CC8B1dc... of 2026-10-21; its set judges the PoX 2.0 above.
    "BLOXBERG_TESTNET": "0xc346BfFC83f318FbbC34987cEF85716a3f7dCcB0",
    "LITVM_LITEFORGE": "0xbE3759f327e8643fC5A1717fb2072A0dAcBAD29E",
    "ETHEREUM_SEPOLIA": "0x8ad24b3F406A41a0F8D3440021792EB203957F43",
    # Amoy's ValidatorRegistry R2 of 2026-11-12 (ethernity-cas CAS-SETUP.md
    # "The cut of 2026-11-12"); R1 0x70bfdf41... holds no serving member.
    "POLYGON_AMOY": "0x48079D66B39cD3213587d3b5300BCEc401df6676",
}

# ethernity-cas SessionRegistry deployments, keyed like the maps above. A
# testnet listed here is CAS-attested: `ecld-publish` registers the securelock
# session in it (body pinned to IPFS as CIDv1/raw/sha2-256) instead of posting
# it to a CAS -- the validator set reads its sessions from the chain and
# accepts no POST -- and the securelock takes its certificate from the CAS
# session. A testnet NOT listed here has no CAS: its securelock self-signs
# from MR_ENCLAVE.
SESSION_REGISTRY_ADDRESSES = {
    # The SessionRegistry with image binding of 2026-10-22; it links an image
    # only once the Image Registry records it under the session's name.
    "BLOXBERG_TESTNET": "0x78f0c5E92E7A9Ec2f2A36A4509ED4a75D0f9463B",
    # Bound to the ECImageRegistryV3 of 2026-10-12: securelock session names
    # only from the wallet that owns the image name.
    "LITVM_LITEFORGE": "0xfA70B5Df7C773A21164cAc5413704117e4dEaB76",
    # Bound to Sepolia's ECImageRegistryV3 of 2026-10-14, the same way.
    "ETHEREUM_SEPOLIA": "0xDbB249E108d19fC1691483Bf897bA8BA0dA99c06",
    # Bound to Amoy's ECImageRegistryV3 of 2026-10-28, the same way.
    "POLYGON_AMOY": "0x059662030fEeB4Ea8Fc7b05951A578d527a827e5",
}

# The -unsafe variants: networks whose enclaves run without a CAS on platforms
# the CAS cannot attest, each with the CAS-attested network it has the chain
# and contracts of. Keyed by member name; see BLOXBERG_TESTNET_UNSAFE.
UNSAFE_NETWORKS = {
    "BLOXBERG_TESTNET_UNSAFE": "BLOXBERG_TESTNET",
    "LITVM_LITEFORGE_UNSAFE": "LITVM_LITEFORGE",
    "ETHEREUM_SEPOLIA_UNSAFE": "ETHEREUM_SEPOLIA",
    "POLYGON_AMOY_UNSAFE": "POLYGON_AMOY",
    "BLOXBERG_TESTNET_POX10_UNSAFE": "BLOXBERG_TESTNET_POX10",
    "POLYGON_AMOY_POX10_UNSAFE": "POLYGON_AMOY_POX10",
}

# The members whose etny-pynithy networks.yaml key is not the member name in
# lower case (see `trustedzone_tag`): the two mainnets and Polygon Amoy. The
# SDK registry's polygon_amoy tag holds a trustedzone of 2024 that no network
# registers.
TRUSTEDZONE_TAGS = {
    "BLOXBERG_MAINNET": "bloxberg",
    "POLYGON_MAINNET": "polygon",
    "POLYGON_AMOY": "amoy",
    "POLYGON_AMOY_UNSAFE": "amoy_unsafe",
}

# The members whose securelock session name carries the network's word instead
# of the network type (see `session_tag`): the testnet PoX 1.0 networks, whose
# sessions are posted to Scontain's CAS, where the mainnets' sessions of the
# same project are named <project>_SECURELOCK_V3_mainnet_<version>, and their
# -unsafe networks, whose word ends in _unsafe and which post no session.
SESSION_TAGS = {
    "BLOXBERG_TESTNET_POX10": "bloxberg_testnet_pox10",
    "POLYGON_AMOY_POX10": "polygon_amoy_pox10",
    "BLOXBERG_TESTNET_POX10_UNSAFE": "bloxberg_testnet_pox10_unsafe",
    "POLYGON_AMOY_POX10_UNSAFE": "polygon_amoy_pox10_unsafe",
}

# The (network name, network type) each member is in the runner's network
# tables (ethernity_cloud_runner_py ECNetwork). An -unsafe member is the
# runner's -unsafe type, which runs only -unsafe trustedzones.
RUNNER_NETWORKS = {
    "BLOXBERG_MAINNET": ("BLOXBERG", "MAINNET"),
    "BLOXBERG_TESTNET": ("BLOXBERG", "TESTNET"),
    "BLOXBERG_TESTNET_UNSAFE": ("BLOXBERG", "TESTNET_UNSAFE"),
    "POLYGON_MAINNET": ("POLYGON", "MAINNET"),
    "POLYGON_AMOY": ("POLYGON", "AMOY"),
    "POLYGON_AMOY_UNSAFE": ("POLYGON", "AMOY_UNSAFE"),
    "IOTEX_TESTNET": ("IOTEX", "TESTNET"),
    "ETHEREUM_SEPOLIA": ("ETHEREUM", "SEPOLIA"),
    "ETHEREUM_SEPOLIA_UNSAFE": ("ETHEREUM", "SEPOLIA_UNSAFE"),
    "LITVM_LITEFORGE": ("LITVM", "LITEFORGE"),
    "LITVM_LITEFORGE_UNSAFE": ("LITVM", "LITEFORGE_UNSAFE"),
    "BLOXBERG_TESTNET_POX10": ("BLOXBERG", "TESTNET_POX10"),
    "POLYGON_AMOY_POX10": ("POLYGON", "AMOY_POX10"),
    "BLOXBERG_TESTNET_POX10_UNSAFE": ("BLOXBERG", "TESTNET_POX10_UNSAFE"),
    "POLYGON_AMOY_POX10_UNSAFE": ("POLYGON", "AMOY_POX10_UNSAFE"),
}