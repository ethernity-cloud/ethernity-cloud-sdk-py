"""The RPC of a chain that holds a ValidatorRegistry and the CasKeyStore it
names, for web3 itself: Web3(ValidatorsRpc(...)) calls the two contracts and
decodes their answers with its own codec. Each answer is encoded as the
contract encodes it; a member's endpoints are the bytes the key store holds
of them, so that one may be no text at all (NO_TEXT)."""
from eth_abi import decode, encode
from eth_utils import keccak
from web3.providers.base import JSONBaseProvider

from tests.cas_answers import KEY_STORE, RECORD, VALIDATORS

# Two endpoints that are no UTF-8 text.
NO_TEXT = (b"/ip4/\xff", b"/dns4/ab\xff/tcp/19769")
RECORD_TYPES = ["bytes", "bytes32", "bool", "uint64", "uint64", "uint16", "address"]


class ValidatorsRpc(JSONBaseProvider):
    """`members`: each (address, its endpoints, bytes each), an active
    validator, in registry order. `calls` holds (the function, its
    argument) of every call; a function named in `failing` raises its
    exception."""

    def __init__(self, members):
        super().__init__()
        self.members = [(address.lower(), list(endpoints)) for address, endpoints in members]
        self.calls = []
        self.failing = {}
        self.functions = {
            (VALIDATORS, "validatorCount"): ([], ["uint256"], lambda: [len(self.members)]),
            (VALIDATORS, "validatorSet"): (["uint256"], ["address"], lambda index: [self.members[index][0]]),
            (VALIDATORS, "isValidator"): (["address"], ["bool"], lambda address: [address in dict(self.members)]),
            (VALIDATORS, "validators"): (["address"], RECORD_TYPES, lambda address: list(RECORD)),
            (VALIDATORS, "keyStore"): ([], ["address"], lambda: [KEY_STORE]),
            (KEY_STORE, "multiaddrsOf"): (["address"], ["bytes[]"], lambda address: [dict(self.members)[address]]),
        }

    def make_request(self, method, params):
        if method == "eth_chainId":
            return {"jsonrpc": "2.0", "id": 1, "result": "0x1"}
        assert method == "eth_call", method
        contract, data = params[0]["to"].lower(), bytes.fromhex(params[0]["data"][2:])
        (name, (inputs, outputs, answer)), = [
            (name, function) for (address, name), function in self.functions.items()
            if address == contract and keccak(text=f"{name}({','.join(function[0])})")[:4] == data[:4]]
        arguments = decode(inputs, data[4:])
        self.calls.append((name, *arguments))
        if name in self.failing:
            raise self.failing[name]
        return {"jsonrpc": "2.0", "id": 1, "result": "0x" + encode(outputs, answer(*arguments)).hex()}
