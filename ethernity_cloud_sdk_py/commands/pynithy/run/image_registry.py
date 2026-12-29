import hashlib
import os
import sys
import json
import pathlib
import time
from dotenv import load_dotenv
from eth_utils.address import to_checksum_address
from web3 import Web3
#from web3.middleware.geth_poa import geth_poa_middleware
from web3.exceptions import BadFunctionCallOutput, ContractLogicError, TimeExhausted
from web3.middleware import ExtraDataToPOAMiddleware
from eth_account import Account

from pathlib import Path
from eth_abi import decode
from ethernity_cloud_sdk_py.commands import fees
from ethernity_cloud_sdk_py.commands.config import Config, config
from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from ethernity_cloud_sdk_py.commands.pynithy import replica_lag

config = Config(Path(".config.json").resolve())
config.load()

# The gas limit of an image registry transaction is the node's gas estimate
# times GAS_HEADROOM_NUMERATOR / GAS_HEADROOM_DENOMINATOR (plus 30%), the rule
# of @ethernity-cloud/sdk-js's registry writes (nodenithy/run/image_registry.js
# write) and of the SessionRegistry's transactions (session_registry._send): a
# registry write's gas depends on the registry's state, which other publishers
# change between the estimate and the block.
GAS_HEADROOM_NUMERATOR = 13
GAS_HEADROOM_DENOMINATOR = 10
# The longest wait for a sent transaction's receipt, and the pause before a
# wait that failed is made again (ImageRegistry.process_transaction).
RECEIPT_WAIT_SECONDS = 600
RECEIPT_PAUSE_SECONDS = 5


class RegistryRefusal(Exception):
    """An image registry transaction that is not signed or sent: its
    simulation reverts, or the node gives no gas estimate for it, which is a
    call that would revert. str() names the transaction and the node's
    reason."""


# ECImageRegistryV4's seedingOpen() (pox-smart-contract-litvm
# ECImageRegistryV4.sol): true while the registry imports the owners of the
# securelock names from its seed source, when registerImage and addImage
# revert SeedingOpen(), until its owner calls closeSeeding.
SEEDING_ABI = [{"type": "function", "name": "seedingOpen", "stateMutability": "view",
                "inputs": [], "outputs": [{"name": "", "type": "bool"}]}]


def reward_address_of(text):
    """REWARD_ADDRESS's `text`: where the image's developer fee is paid when
    it is not the publishing wallet, checksummed; "" where it is unset or
    empty. Raises ValueError for a text that is no address and for the zero
    address, which the registry refuses."""
    value = str(text or "").strip()
    if not value:
        return ""
    if not Web3.is_address(value):
        raise ValueError(f"REWARD_ADDRESS {value} is not an address")
    if int(value, 16) == 0:
        raise ValueError("REWARD_ADDRESS is the zero address; leave it empty to be paid at the publishing wallet")
    return Web3.to_checksum_address(value)


def seeding_refusal(address):
    """Why a publish on the registry at `address` stops while it is seeding."""
    return (f"The image registry {address} is seeding its securelock name owners (seedingOpen() answers true): "
            "it refuses registerImage and addImage with SeedingOpen() until its owner closes seeding. "
            "Publish once seeding is closed.")


# The EPC need ecld-publish records for a securelock image. ECImageRegistryV4
# (pox-smart-contract-litvm ECImageRegistryV4.sol; spec matching.md section
# 16 item 41) holds per securelock image its EPC need in units of 64
# MiB: imageEpcUnits(ipfsHash) answers it, 0 for none recorded, and
# setImageEpcUnits(ipfsHash, epcUnits), 1 to 65,535 units, writes it once,
# from the wallet that registered the image while it owns the image's name.
# A runner states at least that need in every request for the image. The
# setting ECLD_EPC_MIB of the environment is the need in MiB, rounded up to
# whole units; a need of one unit (64 MiB, the setting's absence) records
# none. A need recorded already is never written again: one equal to the
# publish's is left as it is, and one that differs stops the publish. A
# registry without imageEpcUnits (ECImageRegistry V1 to V3) reverts the read
# and records no need, which the developer is told. The rules and the words
# are ethernity-cloud-sdk-js registryEpc.js's.
EPC_SETTING = "ECLD_EPC_MIB"
EPC_UNIT_MIB = 64
# setImageEpcUnits takes the units as a uint16.
EPC_MAX_UNITS = 2 ** 16 - 1
EPC_MAX_MIB = EPC_MAX_UNITS * EPC_UNIT_MIB


def epc_units_of_setting(text):
    """The publish's EPC need in units of 64 MiB from ECLD_EPC_MIB's text: 1
    when it is unset or empty, else the MiB rounded up to whole units. Raises
    ValueError for a text that is not a whole number of 1 to EPC_MAX_MIB."""
    if text is None or str(text).strip() == "":
        return 1
    value = str(text).strip()
    if not (value.isascii() and value.isdigit()) or not 1 <= int(value) <= EPC_MAX_MIB:
        raise ValueError(f"{EPC_SETTING} is the EPC the securelock needs, in MiB: a whole number of 1 to "
                         f"{EPC_MAX_MIB}, not {json.dumps(str(text), ensure_ascii=False)}")
    return -(-int(value) // EPC_UNIT_MIB)


def epc_step(recorded, units):
    """What the publish does with a need of `units` when the registry records
    `recorded` units for the image (None: the registry has no
    imageEpcUnits): "write" the need, "keep" the equal need recorded, "stop"
    on a recorded need that differs, "none" when nothing is recorded or
    written."""
    if recorded is None:
        return "none"
    if recorded == 0:
        return "write" if units > 1 else "none"
    return "keep" if recorded == units else "stop"


# An image's suite-2 key set in ECImageRegistryV4 (pox-smart-contract-litvm
# spec key-set.json registry, its selectors in abi-selectors.json at
# c7e8f4a9: setImageKeySet 0x91ff82ca, imageKeySet 0x797bd6fe,
# getImageSession 0xd4cd39c4), and the members' record of a key set's
# digest in the key store of a ValidatorRegistry (ethernity-cas
# ValidatorRegistry keyStore(); CasKeyStore identityKey(string) answers the
# newest recorded version, its key and when it was recorded, version 0 for
# none, ethernity-cas feature/matching c773922).
KEY_SET_SUITE = 2
# How often, and how long, the key set written is read back before the
# certificate: set_image_cert's 15 s and 600 s, the bound of a replica
# behind the chain.
KEY_SET_READ_SECONDS = 15
KEY_SET_WAIT_SECONDS = 600
KEY_SET_ABI = [
    {"type": "function", "name": "setImageKeySet", "stateMutability": "nonpayable",
     "inputs": [{"name": "ipfsHash", "type": "string"}, {"name": "suite", "type": "uint8"},
                {"name": "value", "type": "bytes"}], "outputs": []},
    {"type": "function", "name": "imageKeySet", "stateMutability": "view",
     "inputs": [{"name": "ipfsHash", "type": "string"}, {"name": "suite", "type": "uint8"}],
     "outputs": [{"name": "", "type": "bytes"}]},
    {"type": "function", "name": "getImageSession", "stateMutability": "view",
     "inputs": [{"name": "ipfsHash", "type": "string"}], "outputs": [{"name": "", "type": "string"}]},
]
# The state registry's keyCount(enclave) (pox-smart-contract-litvm
# abi/EnclaveStateRegistry.json): the number of keys the state wallet
# `enclave` committed.
KEY_COUNT_ABI = [{"type": "function", "name": "keyCount", "stateMutability": "view",
                  "inputs": [{"name": "enclave", "type": "address"}],
                  "outputs": [{"name": "", "type": "uint256"}]}]
KEY_STORE_ABI = [
    {"type": "function", "name": "keyStore", "stateMutability": "view", "inputs": [],
     "outputs": [{"name": "", "type": "address"}]},
    {"type": "function", "name": "identityKey", "stateMutability": "view",
     "inputs": [{"name": "name", "type": "string"}],
     "outputs": [{"name": "version", "type": "uint32"}, {"name": "publicKey", "type": "bytes"},
                 {"name": "recordedAt", "type": "uint64"}]},
]


class ImageRegistry:
    def __init__(self):
        """The image registry of .config.json's network. A network this
        release holds no row of gets nothing but an empty address, and one
        whose row holds no image registry no provider and no contract:
        ecld-build and ecld-publish refuse both before anything reads the
        registry (commands/pox_check.py)."""
        self.blockchain_config = BlockchainNetworks.member_of(config.read("BLOCKCHAIN_NETWORK"))
        self.image_registry_contract = None
        self.image_registry_address = ""
        if self.blockchain_config is None:
            return
        try:

            self.blockchain_network = config.read("BLOCKCHAIN_NETWORK")
            self.project_name = config.read("PROJECT_NAME")
            # The name the securelock is registered under: the project name,
            # <project>-unsafe on an -unsafe network (enums.securelock_name).
            self.enclave_name_securelock = self.blockchain_config.securelock_name(self.project_name or "")
            self.securelock_session = config.read("SECURELOCK_SESSION")
            # This is the PROTOCOL version used as the Image Registry key (what
            # the runner queries with getLatestImageVersionPublicKey(name, "v3")),
            # NOT the enclave/template VERSION. It must be "v3" to match the read
            # side (check_image_permissions) and the runner; config VERSION (e.g.
            # "21") wrote/read the "latest" pointer under the wrong key.
            self.securelock_version = "v3"
            self.enclave_name_trustedzone = config.read("TRUSTED_ZONE_IMAGE")
            self.trustedzone_version = "v3"
            self.image_registry_address = self.blockchain_config.image_registry_contract_address
            self.network_rpc = self.blockchain_config.rpc_url
            self.chain_id = self.blockchain_config.chain_id
            self.is_eip1559 = self.blockchain_config.is_eip1559
            self.gas_price = self.blockchain_config.gas_price
            self.max_fee_per_gas = self.blockchain_config.max_fee_per_gas
            self.max_priority_fee_per_gas = self.blockchain_config.max_priority_fee_per_gas

            self.image_registry_abi = self.read_contract_abi("image_registry.abi")
            if not self.image_registry_address:
                return
            self.provider = self.new_provider(self.network_rpc)

            
            # # Inject middleware if needed
            # if "Bloxberg" in BLOCKCHAIN_NETWORK or "Polygon" in BLOCKCHAIN_NETWORK:
            #     self.provider.middleware_onion.inject(geth_poa_middleware, layer=0)

            self.image_registry_contract = self.provider.eth.contract(
                address=to_checksum_address(self.image_registry_address),
                abi=self.image_registry_abi,
            )

        except Exception as e:
            raise Exception("Error initializing image registry: " + str(e))

    def set_private_key(self, private_key):
        self.private_key = private_key
        self.acct = Account().from_key(self.private_key)
        self.provider.eth.default_account = self.acct.address

        
    def check_balance(self):
        try:
            balance = self.provider.eth.get_balance(self.acct.address)
            return Web3.from_wei(balance, "ether")
        except Exception as e:
            print(e)
            return 0

    def check_image_permissions(self):
        # On a registry with name owners the name's owner answers, whether or
        # not an image is certified under the name yet.
        name_owner = self.image_name_owner(self.enclave_name_securelock)
        if name_owner is not None:
            if int(name_owner, 16) == 0:
                return True
            if name_owner.lower() != self.acct.address.lower():
                print(
                    f"\t✘  Enclave '{self.enclave_name_securelock}' is owned by '{name_owner}'.\nYou are not the account holder of the image.\nPlease change the project name and try again.\n"
                )
                return False
            return f"\t✔  Project ownership verified on {self.blockchain_network}"

        try:
            image_hash = self._get_latest_image_version_public_key(
                self.enclave_name_securelock, self.securelock_version
            )

        except Exception as e:
            print(f"Error recovering public key for enclave {self.enclave_name_securelock} version {self.securelock_version}: {e}")
            return False

        if not image_hash[0] or image_hash[0] == "":
            #print(f"\t\u2714  Project is available on the {self.blockchain_network}")
            return True
            
        try:
            # image_hash is the (ipfs_hash, cert, docker_compose_hash) tuple
            # getLatestImageVersionPublicKey returns; imageDetails is keyed by
            # the ipfs hash alone. Passing the tuple raises MismatchedABI, which
            # was swallowed here and reported as an ownership failure, so every
            # republish by the rightful owner was refused.
            image_owner = self.get_image_details(image_hash[0]).owner
        except Exception as e:
            print(f"Error recovering image owner for image hash {image_hash[0]}: {e}")
            return False
    
        if image_owner.lower() != self.acct.address.lower():
            print(
                f"\t\u2718  Enclave '{self.enclave_name_securelock}' is owned by '{image_owner}'.\nYou are not the account holder of the image.\nPlease change the project name and try again.\n"
            )
            return False
            
        return f"\t\u2714  Project ownership verified on {self.blockchain_network}"
        


    def new_provider(self, url: str) -> Web3:
        w3 = Web3(Web3.HTTPProvider(url))
        #_w3.enable_unstable_package_management_api()
        w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
        return w3

    def read_contract_abi(self, contract_name):
        file_path = pathlib.Path(__file__).parent / contract_name
        with open(file_path, "r") as f:
            return json.load(f)

    def check_fee_per_gas(self):
        """On an EIP-1559 network, whether a transaction would be built at the
        latest block's base fee: fees.eip1559_fee_fields raises FeeCeilingError
        when the fee per gas is above its ceiling, as it does at a send.
        ecld-publish calls it on such a network beside the gas balance
        check."""
        fees.eip1559_fee_fields(self.provider, self.blockchain_config)
        return True

    def _gas_limit(self, function, label):
        """The gas limit of `function` (a contract function) sent from the
        publishing wallet: the node's gas estimate plus 30%
        (GAS_HEADROOM_NUMERATOR / GAS_HEADROOM_DENOMINATOR). An estimate the
        node does not give is a call that would revert: RegistryRefusal is
        raised with the node's reason, before anything is signed or sent."""
        try:
            estimate = function.estimate_gas({"from": self.acct.address})
        except Exception as e:
            raise RegistryRefusal(f"{label}: no gas estimate, the transaction would revert ({e})")
        return estimate * GAS_HEADROOM_NUMERATOR // GAS_HEADROOM_DENOMINATOR

    def _transaction_options(self, gas_limit):
        """The options of a transaction from the publishing wallet: its pending
        nonce, `gas_limit` as its gas and the network's fee model. On an
        EIP-1559 network the fee fields are those of fees.eip1559_fee_fields,
        which raises FeeCeilingError above the ceiling of the fee per gas; a
        network of legacy transactions takes its gas price."""
        nonce = self.provider.eth.get_transaction_count(
            self.acct.address, "pending"
        )
        options = {
            "nonce": nonce,
            "chainId": self.blockchain_config.chain_id,
            "from": self.acct.address,
            "gas": gas_limit,
        }
        if self.blockchain_config.is_eip1559:
            options.update(fees.eip1559_fee_fields(self.provider, self.blockchain_config))
        else:
            options["gasPrice"] = self.provider.to_wei(self.blockchain_config.gas_price, 'gwei')
        return options

    def process_transaction(self, txn, sleep=time.sleep, now=time.monotonic):
        """Sends the signed transaction `txn` once and waits for its receipt
        RECEIPT_WAIT_SECONDS at the most (`now` the clock): a wait that fails
        otherwise than by the bound is made again RECEIPT_PAUSE_SECONDS later
        (`sleep`). True for a receipt of status 1. A send the node refuses
        raises as it is; a receipt of status 0 raises the revert, and no
        receipt within the bound raises TimeoutError, each naming the
        transaction's hash, the transaction sent once."""
        tx_hash = self.provider.eth.send_raw_transaction(txn.raw_transaction)
        deadline = now() + RECEIPT_WAIT_SECONDS
        receipt = None
        while receipt is None:
            left = deadline - now()
            if left <= 0:
                raise TimeoutError(f"transaction {tx_hash.hex()} has no receipt after {RECEIPT_WAIT_SECONDS} s")
            try:
                receipt = self.provider.eth.wait_for_transaction_receipt(tx_hash, timeout=left)
            except TimeExhausted:
                raise TimeoutError(
                    f"transaction {tx_hash.hex()} has no receipt after {RECEIPT_WAIT_SECONDS} s") from None
            except Exception as e:
                print(f"\n\t\tThe receipt of transaction {tx_hash.hex()} was not read ({type(e).__name__}); "
                      "it is read again.\n")
                sleep(RECEIPT_PAUSE_SECONDS)
        if receipt.status != 1:
            raise Exception(f"transaction {tx_hash.hex()} reverted (status 0)")
        return True

                
    def get_image_public_key(self, ipfs_hash):
        try:
            print("Getting image cert from image registry")
            public_key = self.image_registry_contract.functions.getImageCertPublicKey(
                ipfs_hash
            ).call()
            return public_key
        except Exception as e:
            print(f"Error retrieving image public key certificate: {str(e)}")
            return None
        

    def get_trusted_zone_hash(self, trusted_zone_image, version):
        try:
            public_key = self.image_registry_contract.functions.getLatestTrustedZoneImageCertPublicKey(
                trusted_zone_image, version
            ).call()
            return public_key[0]
        except Exception as e:
            print(f"Error retrieving image public key certificate: {str(e)}")
            return None

    def get_trustezone_image_session(self, ipfs_hash):
        try:
            public_key = self.image_registry_contract.functions.getTrustedZoneImageSession(
                ipfs_hash
            ).call()
            return public_key
        except Exception as e:
            print(f"Error retrieving image public key certificate: {str(e)}")
            return None

    def get_image_details(self, ipfs_hash):
        try:
            result = self.image_registry_contract.functions.imageDetails(
                ipfs_hash
            ).call()

            details = lambda:None
            details.owner = result[0]
            details.name = result[10]
            details.ipfs_hash = result[1]
            details.session = result[3]
            details.public_key = result[8]
            details.docker_compose_hash = result[9]

            return details
        except Exception as e:
            # print(f"Error: {str(e)}")
            return None

    def _get_latest_image_version_public_key(self, project_name, version):
        try:
            public_key_tuple = (
                self.image_registry_contract.functions.getLatestImageVersionPublicKey(
                    project_name, version
                ).call()
            )
            # The function returns a tuple, extract the fields as needed
            return public_key_tuple
        except Exception as e:
            # Uncomment to see the actual error
            # print(f"Error: {str(e)}")
            return ("", "", "")
        
    def get_trusted_zone_public_key(self):
        public = self._get_latest_image_version_public_key(
            self.enclave_name_trustedzone, self.trustedzone_version
        )[1]
        return public


    def holds_key_sets(self):
        """Whether the network's registry holds suite-2 key sets:
        imageKeySet("", 2) answers (ECImageRegistryV4 answers empty bytes for
        a hash it does not hold); a registry before it has no such view and
        reverts or answers no data. A node that does not answer raises."""
        try:
            self._key_set_contract().functions.imageKeySet("", KEY_SET_SUITE).call()
            return True
        except (ContractLogicError, BadFunctionCallOutput):
            return False

    def get_trusted_zone_certificate(self, trusted_zone_image):
        """The certificate of the newest certified image of
        `trusted_zone_image` (the second string
        getLatestTrustedZoneImageCertPublicKey(name, "v3") answers); "" where
        the name has none."""
        try:
            return self.image_registry_contract.functions.getLatestTrustedZoneImageCertPublicKey(
                trusted_zone_image, self.trustedzone_version).call()[1]
        except ContractLogicError:
            return ""

    def seeding_open(self):
        """Whether the network's registry is seeding its securelock name
        owners (SEEDING_ABI), so that it refuses the securelock's
        registration. A registry without seeding (ECImageRegistry V1 to V3)
        has no seedingOpen() and reverts: False. A node that does not answer
        raises."""
        registry = self.provider.eth.contract(address=to_checksum_address(self.image_registry_address),
                                              abi=SEEDING_ABI)
        try:
            return bool(registry.functions.seedingOpen().call())
        except ContractLogicError:
            return False

    def image_epc_units(self, ipfs_hash):
        """The EPC need the network's registry records for `ipfs_hash`, in
        units of 64 MiB; None for a registry whose imageEpcUnits reverts. A
        node that does not answer raises."""
        try:
            return int(self.image_registry_contract.functions.imageEpcUnits(ipfs_hash).call())
        except ContractLogicError:
            return None

    def maximum_fee(self):
        """The most DEVELOPER_FEE the registry takes, in percent of a task's
        base price (maximumFee()). A node that does not answer and a call
        that reverts raise."""
        return int(self.image_registry_contract.functions.maximumFee().call())

    def record_epc_need(self, ipfs_hash, units, sleep=time.sleep, now=time.monotonic):
        """Records the publish's EPC need of `units` for the registered image
        `ipfs_hash` (epc_step), with setImageEpcUnits from the publishing
        wallet. Returns what the developer is told, "" for nothing; raises
        when a need recorded already differs. Simulated directly after the
        registration, setImageEpcUnits reverting ImageEpcRefused(ipfs_hash,
        1) is an answer from the state before it and is simulated again
        (_send, `sleep` and `now` the pause and the clock)."""
        address = self.image_registry_address
        recorded = self.image_epc_units(ipfs_hash)
        step = epc_step(recorded, units)
        if step == "stop":
            raise Exception(
                f"the image registry {address} records an EPC need of {recorded} units of {EPC_UNIT_MIB} MiB "
                f"({recorded * EPC_UNIT_MIB} MiB) for {ipfs_hash}, and this publish states {units} "
                f"({units * EPC_UNIT_MIB} MiB, {EPC_SETTING}): the need is written once. Set {EPC_SETTING} to "
                f"{recorded * EPC_UNIT_MIB}, or publish a new image.")
        if step == "keep":
            return f"The EPC need of {ipfs_hash} is recorded: {recorded} units of {EPC_UNIT_MIB} MiB."
        if step == "write":
            self._send(self.image_registry_contract.functions.setImageEpcUnits(ipfs_hash, units),
                       f"Recording the EPC need of {ipfs_hash}",
                       stale=lambda error: self.custom_error(error) == ("ImageEpcRefused", (ipfs_hash, 1)),
                       sleep=sleep, now=now)
            return (f"The EPC need of {ipfs_hash} is recorded: {units} units of {EPC_UNIT_MIB} MiB "
                    f"({units * EPC_UNIT_MIB} MiB).")
        if recorded is None and units > 1:
            return (f"The image registry {address} records no EPC need (imageEpcUnits reverts): the need of {units} "
                    f"units of {EPC_UNIT_MIB} MiB ({EPC_SETTING}) is not recorded.")
        return ""

    def _key_set_contract(self):
        return self.provider.eth.contract(address=to_checksum_address(self.image_registry_address),
                                          abi=KEY_SET_ABI)

    def image_key_set(self, ipfs_hash):
        """The suite-2 key set the registry holds for the securelock image
        `ipfs_hash` (empty for none); None for a registry without key sets,
        whose imageKeySet reverts or answers no data. A node that does not
        answer raises."""
        try:
            return bytes(self._key_set_contract().functions.imageKeySet(ipfs_hash, KEY_SET_SUITE).call())
        except (ContractLogicError, BadFunctionCallOutput):
            return None

    def image_session(self, ipfs_hash):
        """The session name the registry holds for the securelock image."""
        return self._key_set_contract().functions.getImageSession(ipfs_hash).call()

    def wait_for_key_set(self, ipfs_hash, value, sleep=time.sleep, now=time.monotonic):
        """Reads the image's suite-2 key set every KEY_SET_READ_SECONDS until
        it is `value`, for up to KEY_SET_WAIT_SECONDS: a replica behind the
        chain answers the state before the write. Raises where the registry
        answers another value, or none by then."""
        deadline = now() + KEY_SET_WAIT_SECONDS
        while True:
            held = self.image_key_set(ipfs_hash) or b""
            if held == bytes(value):
                return f"The suite-2 key set of {ipfs_hash} reads back as written."
            if held:
                raise Exception(f"the image registry holds another suite-2 key set for {ipfs_hash} "
                                f"(SHA-256 {hashlib.sha256(held).hexdigest()})")
            if now() >= deadline:
                raise Exception(f"the image registry answers no suite-2 key set for {ipfs_hash} within "
                                f"{KEY_SET_WAIT_SECONDS} s: no certificate is written; publish again")
            sleep(KEY_SET_READ_SECONDS)

    def write_key_set(self, ipfs_hash, value):
        """Writes `value` as the image's suite-2 key set with setImageKeySet
        from the publishing wallet, once (spec key-set.json registry once).
        A value held already and equal is left as it is; raises for a value
        held that differs and for a registry without key sets."""
        held = self.image_key_set(ipfs_hash)
        if held is None:
            raise Exception(f"the image registry {self.image_registry_address} holds no key sets (imageKeySet "
                            f"reverts): an image with no key set takes no order")
        if held == bytes(value):
            return f"The suite-2 key set of {ipfs_hash} is held already."
        if held:
            raise Exception(f"the image registry holds another suite-2 key set for {ipfs_hash} "
                            f"(SHA-256 {hashlib.sha256(held).hexdigest()}); a key set is written once")
        self._send(self._key_set_contract().functions.setImageKeySet(ipfs_hash, KEY_SET_SUITE, bytes(value)),
                   f"Writing the suite-2 key set of {ipfs_hash}")
        return f"The suite-2 key set of {ipfs_hash} is written (SHA-256 {hashlib.sha256(bytes(value)).hexdigest()})."

    def members_record(self, validator_registry, name):
        """(version, key) of the key store's newest record at `name`, the
        key store the ValidatorRegistry at `validator_registry` names; version
        0 for none."""
        registry = self.provider.eth.contract(address=to_checksum_address(validator_registry), abi=KEY_STORE_ABI)
        store = self.provider.eth.contract(address=registry.functions.keyStore().call(), abi=KEY_STORE_ABI)
        version, key, _ = store.functions.identityKey(name).call()
        return int(version), bytes(key)

    def state_key_count(self, state_registry, wallet):
        """The number of keys the state wallet `wallet` committed in the
        state registry at `state_registry` (keyCount). A node that does not
        answer and a call that reverts raise."""
        registry = self.provider.eth.contract(address=to_checksum_address(state_registry), abi=KEY_COUNT_ABI)
        return int(registry.functions.keyCount(to_checksum_address(wallet)).call())

    def image_name_owner(self, image_name):
        """The wallet that owns the securelock name on an ECImageRegistryV3 or
        later (the zero address while nobody does), or None on a registry
        without name owners. Only the owner publishes under the name, and a
        name and its -unsafe twin have one owner."""
        try:
            return self.image_registry_contract.functions.imageNameOwner(image_name).call()
        except ContractLogicError:
            return None

    def custom_error(self, error):
        """(name, arguments) of the registry's custom error the revert
        `error` carries in its data (the bloxberg node's "Reverted 0x..."
        among them), or None for any other revert."""
        data = getattr(error, "data", None)
        if isinstance(data, (bytes, bytearray)):
            data = "0x" + bytes(data).hex()
        if not isinstance(data, str):
            return None
        data = data.removeprefix("Reverted ")
        if not data.startswith("0x") or len(data) < 10:
            return None
        for entry in self.image_registry_abi:
            if entry.get("type") != "error":
                continue
            types = [argument["type"] for argument in entry["inputs"]]
            selector = Web3.keccak(text=f"{entry['name']}({','.join(types)})")[:4].hex().removeprefix("0x")
            if data[2:10].lower() == selector:
                try:
                    return entry["name"], tuple(decode(types, bytes.fromhex(data[10:])))
                except Exception:
                    return None
        return None

    def _reason(self, error):
        """The registry's reason of the revert `error`: its custom error and
        arguments where it carries one, else its text."""
        custom = self.custom_error(error)
        if custom is None:
            return str(error)
        return f"{custom[0]}({', '.join(str(argument) for argument in custom[1])})"

    def _send(self, function, label, stale=lambda error: False, sleep=time.sleep, now=time.monotonic):
        """Sign and send `function` (a contract function) from the publishing
        wallet with its gas estimate plus 30% (_gas_limit), waiting for its
        receipt; a transaction that reverts raises. The call is simulated
        first, which reports the registry's reason for a refusal; a revert
        for which stale(error) is true is an answer from the state before a
        mined send and is simulated again (replica_lag.until_current, `sleep`
        and `now` its pause and clock). A simulation that reverts or an
        estimate the node does not give raises RegistryRefusal, with nothing
        signed or sent."""
        try:
            replica_lag.until_current(lambda: function.call({"from": self.acct.address}),
                                      lambda error: isinstance(error, ContractLogicError) and stale(error),
                                      sleep=sleep, now=now)
        except ContractLogicError as e:
            raise RegistryRefusal(f"{label}: the image registry refuses it ({self._reason(e)})")
        gas_limit = self._gas_limit(function, label)
        txn = function.build_transaction(self._transaction_options(gas_limit))
        signed = self.provider.eth.account.sign_transaction(txn, private_key=self.private_key)
        print(f"\t   {label}: transaction 0x{signed.hash.hex()}")
        return self.process_transaction(signed)

    def register_image(self, ipfs_hash, docker_compose_hash, ipfs_peer, fee):
        """Record the securelock on a V2 registry before its certificate
        exists: name, protocol version v3, compose, session, the publisher's
        fee (`fee`, percent of a task's base price, held to maximumFee()
        before the publish starts) and the IPFS node that holds the image
        (`ipfs_peer`, a multiaddr or an empty string). A hash this wallet already registered with the
        same name, compose and session is left as it is; a hash another
        wallet registered is refused, and so is a name another wallet owns.
        The record cannot be changed, so a hash registered with another
        compose or session is refused too: the nodes would fetch the compose
        the record names."""
        session = config.read("SECURELOCK_SESSION") or ""
        details = self.get_image_details(ipfs_hash)
        if details is not None and details.owner != "0x0000000000000000000000000000000000000000":
            if details.owner.lower() != self.acct.address.lower():
                raise Exception(f"{ipfs_hash} is registered by {details.owner}, not by this wallet")
            differing = [(field, recorded, wanted) for field, recorded, wanted in (
                ("name", details.name, self.enclave_name_securelock),
                ("compose", details.docker_compose_hash, docker_compose_hash),
                ("session", details.session, session),
            ) if recorded != wanted]
            if differing:
                recorded = ", ".join(f"{field} {value}" for field, value, _ in differing)
                wanted = ", ".join(f"{field} {value}" for field, _, value in differing)
                raise Exception(f"{ipfs_hash} is registered with {recorded}, and this publish has {wanted}; "
                                f"run ecld-build to publish a new version")
            print(f"\t✔  {ipfs_hash} is already registered")
            return False
        name_owner = self.image_name_owner(self.enclave_name_securelock)
        if name_owner is not None and int(name_owner, 16) != 0 and name_owner.lower() != self.acct.address.lower():
            raise Exception(f"the image name {self.enclave_name_securelock} belongs to {name_owner}; "
                            f"publish under another PROJECT_NAME")
        self._send(
            self.image_registry_contract.functions.registerImage(
                ipfs_hash, self.securelock_version, self.enclave_name_securelock,
                docker_compose_hash, session, int(fee), ipfs_peer or ""),
            f"Registering {self.enclave_name_securelock} {self.securelock_version} as {ipfs_hash}")
        return True

    def set_image_cert(self, ipfs_hash, cert, wait_secs=600):
        """Write the certificate of a registered image, once, from the wallet
        that registered it. A certificate already there is left as it is.

        The RPC endpoint balances requests over nodes that can lag the chain
        by several blocks, and a read can fail outright, so an image this
        publish registered minutes earlier can read as missing, or be refused
        as "Image not found" by the simulation or the gas estimate: both are
        tried again every 15 seconds for `wait_secs` before the image is
        called missing."""
        deadline = time.time() + wait_secs
        while True:
            details = self.get_image_details(ipfs_hash)
            if details is not None and details.owner != "0x0000000000000000000000000000000000000000":
                if details.public_key:
                    if details.public_key.strip() == cert.strip():
                        print(f"\t✔  the certificate of {ipfs_hash} is already registered")
                        return False
                    raise Exception(f"{ipfs_hash} already has a certificate, and it differs from the extracted one")
                try:
                    self._send(
                        self.image_registry_contract.functions.setImageCert(ipfs_hash, cert),
                        f"Registering the certificate of {ipfs_hash}")
                    return True
                except Exception as e:
                    if "Image not found" not in str(e) or time.time() >= deadline:
                        raise
            elif time.time() >= deadline:
                raise Exception(f"{ipfs_hash} is not registered")
            time.sleep(15)

    def set_reward_address(self, ipfs_hash, reward_address, sleep=time.sleep, now=time.monotonic):
        """Name `reward_address` (reward_address_of's answer) where the
        image's developer fee is paid, sent only where the registry answers
        another (getRewardAddress). The registry records the publishing
        wallet at registration; only the image's owner, the publisher,
        changes it. Read directly after the registration, `Image not found`
        is an answer from the state before it and is read again
        (replica_lag.until_current, `sleep` and `now` its pause and clock)."""
        current = replica_lag.until_current(
            lambda: self.image_registry_contract.functions.getRewardAddress(ipfs_hash).call(),
            lambda error: "Image not found" in str(error), sleep=sleep, now=now)
        if str(current).lower() == reward_address.lower():
            print(f"\t✔  reward address is already {reward_address}")
            return
        self._send(
            self.image_registry_contract.functions.changeImageRewardAddress(ipfs_hash, reward_address),
            f"Setting the reward address to {reward_address}")
