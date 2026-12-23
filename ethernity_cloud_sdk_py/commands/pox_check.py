"""The network a project is built and published for, checked before
anything else by ecld-build and ecld-publish.

This release builds for the PoX 2.0 networks of commands/enums.py alone. A
network it holds no row of (a mainnet among them) is refused with the 1.x
package, which serves the others; so is a row that holds no address of the
network's PoX 2.0 contracts: its PoX and its image registry, on a network
that is not -unsafe its SessionRegistry and its ValidatorRegistry, and with
saved state on its state registry. Then one read of the PoX: VERSION() has to
answer POX_VERSION, imageRegistryAddress() the row's image registry and,
with saved state on, stateRegistryAddress() the row's state registry. The
three views are those of pox-smart-contract-litvm
abi/EthernityImplementationV2_2_0.json (tests/test_pox_check.py holds their
selectors to spec/abi-selectors.json).
"""
from web3 import Web3

from ethernity_cloud_sdk_py.commands.cli_env import die
from ethernity_cloud_sdk_py.commands.enums import ONE_X_PACKAGE, BlockchainNetworks

# What VERSION() of a PoX 2.0 answers.
POX_VERSION = "2.0"
# How long one request of the read may take.
READ_SECONDS = 30

POX_ABI = [
    {"type": "function", "name": "VERSION", "stateMutability": "view", "inputs": [],
     "outputs": [{"name": "", "type": "string"}]},
    {"type": "function", "name": "imageRegistryAddress", "stateMutability": "view", "inputs": [],
     "outputs": [{"name": "", "type": "address"}]},
    {"type": "function", "name": "stateRegistryAddress", "stateMutability": "view", "inputs": [],
     "outputs": [{"name": "", "type": "address"}]},
]


def no_contract(member):
    """The refusal of a network whose row holds no address of its PoX 2.0."""
    return f"This release holds no PoX 2.0 contract of {member.display_name}."


def unknown_network(name):
    """The refusal of a network this release holds no row of."""
    known = ", ".join(member.name for member in BlockchainNetworks)
    return (f"{name!r} is not a network of this release, which builds for the PoX 2.0 networks {known} alone. "
            f"A project of another network is built and published with the 1.x package: {ONE_X_PACKAGE}")


def missing_contracts(member, esr_enabled):
    """The contracts `member`'s row holds no address of, among those a build
    and a publish for it need."""
    name = member.name
    needed = [("its PoX", member.protocol_contract_address),
              ("its image registry", member.image_registry_contract_address)]
    if not member.is_unsafe:
        needed += [("its SessionRegistry", BlockchainNetworks.get_session_registry_address(name)),
                   ("its ValidatorRegistry", BlockchainNetworks.get_validator_registry_address(name))]
    if esr_enabled:
        needed.append(("its state registry", BlockchainNetworks.get_esr_contract_address(name)))
    return [label for label, address in needed if not address]


def read_pox(rpc_url, address, state):
    """(VERSION(), imageRegistryAddress(), stateRegistryAddress() or None)
    of the PoX at `address`, the last read only with `state`."""
    w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": READ_SECONDS}))
    pox = w3.eth.contract(address=Web3.to_checksum_address(address), abi=POX_ABI)
    return (pox.functions.VERSION().call(), pox.functions.imageRegistryAddress().call(),
            pox.functions.stateRegistryAddress().call() if state else None)


def _same(address, other):
    return str(address).lower() == str(other).lower()


def refusal(name, esr_enabled):
    """Why the network named `name` (a member name of .config.json's
    BLOCKCHAIN_NETWORK) is refused, or None where its PoX is the row's PoX
    2.0."""
    member = BlockchainNetworks.member_of(name)
    if member is None:
        return unknown_network(name)
    if missing_contracts(member, esr_enabled):
        return no_contract(member)
    pox = member.protocol_contract_address
    try:
        version, image_registry, state_registry = read_pox(member.rpc_url, pox, bool(esr_enabled))
    except Exception as e:
        return f"The PoX {pox} of {member.display_name} could not be read: {e}"
    if version != POX_VERSION:
        return (f"The PoX {pox} of {member.display_name} answers VERSION() {version!r}, not {POX_VERSION!r}: "
                f"this release builds for PoX {POX_VERSION} alone; the 1.x package serves the others: "
                f"{ONE_X_PACKAGE}")
    if not _same(image_registry, member.image_registry_contract_address):
        return (f"The PoX {pox} of {member.display_name} names the image registry {image_registry}, "
                f"not this release's {member.image_registry_contract_address}.")
    row_state = BlockchainNetworks.get_esr_contract_address(member.name)
    if esr_enabled and not _same(state_registry, row_state):
        return (f"The PoX {pox} of {member.display_name} names the state registry {state_registry}, "
                f"not this release's {row_state}.")
    return None


def require(name, esr_enabled):
    """The member named `name`, or the end of the command with its refusal
    (exit 1) before anything else is done."""
    why = refusal(name, esr_enabled)
    if why is not None:
        die(why, 1)
    return BlockchainNetworks[name]
