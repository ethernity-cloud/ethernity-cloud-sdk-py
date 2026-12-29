"""The log side of the local emulation's registry, which the tests read and
no command does: subclasses of commands/local/esr_local.py's MemRegistry and
MemWeb3, made over the esr_local module a test loaded (logging_side).

The chain's block height is the registry's `block_number`; a commit lands at
that height and `land_at(block)` moves it, so a test places landings on the
blocks it needs. The registry's StateCommitted logs are served both ways
web3 reads them: `w3.eth.get_logs(params)` answers eth_getLogs (address,
topics, fromBlock, toBlock; raw logs with the ABI-encoded topics and data),
and `contract.events.StateCommitted.get_logs` / `process_log` decode them to
web3's EventData shape. A block bound that is absent or "latest" is the chain
head, as eth_getLogs defaults it.
"""
import hashlib
from types import SimpleNamespace

# The event's signature, whose keccak256 is topic 0 of every StateCommitted
# log.
STATE_COMMITTED = b"StateCommitted(address,bytes32,uint8,bytes32,uint64,uint256,uint64,uint64)"
# The non-indexed fields of StateCommitted, one word each, in their order.
EVENT_FIELDS = ("kind", "digest", "version", "sequence", "previousKeyBlock", "previousCommitBlock")


class AttributeDict(dict):
    """A dict readable by attribute, as web3's AttributeDict is."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)


def topic_hex(topic):
    """A topic given as bytes or as 0x-hex, as 64 lower-case hex digits."""
    if isinstance(topic, (bytes, bytearray)):
        return bytes(topic).hex()
    t = str(topic).lower()
    return t[2:] if t.startswith("0x") else t


def encode_event_data(log):
    """ABI encoding of the non-indexed fields: six static words, the digest
    as its 32 bytes and every other field a big-endian integer."""
    return b"".join(bytes.fromhex(log[f]) if f == "digest" else int(log[f]).to_bytes(32, "big")
                    for f in EVENT_FIELDS)


def decode_event_data(data):
    words = [data[32 * i:32 * i + 32] for i in range(len(EVENT_FIELDS))]
    return {f: (bytes(w) if f == "digest" else int.from_bytes(w, "big")) for f, w in zip(EVENT_FIELDS, words)}


def logging_side(esr_local):
    """SimpleNamespace(Registry, Web3, StateCommitted, topic) over the
    module `esr_local`: Registry its MemRegistry with land_at, get_logs and
    logs; Web3 its MemWeb3 whose eth answers get_logs and whose contract has
    events.StateCommitted; StateCommitted that event's class; topic topic 0
    of its logs."""
    topic = esr_local._keccak256(STATE_COMMITTED)

    class StateCommitted:
        """contract.events.StateCommitted: get_logs and process_log over the
        registry's logs.

        get_logs takes web3 v7's from_block / to_block and v6's fromBlock /
        toBlock, and argument_filters on the indexed fields `enclave` and
        `key`; it builds the eth_getLogs filter as web3 does (the event
        topic, one topic per indexed filter, the contract address) and
        decodes each raw log with process_log to web3's EventData: args
        (enclave, key, kind, digest, version, sequence, previousKeyBlock,
        previousCommitBlock), event, logIndex, transactionIndex,
        transactionHash, address, blockHash and blockNumber.
        """

        def __init__(self, reg):
            self._reg = reg

        def __call__(self):
            return self

        def get_logs(self, argument_filters=None, from_block=None, to_block=None, **kwargs):
            if from_block is None:
                from_block = kwargs.get("fromBlock")
            if to_block is None:
                to_block = kwargs.get("toBlock")
            filters = argument_filters or {}
            topics = [topic]
            enclave, key = filters.get("enclave"), filters.get("key")
            if enclave is not None or key is not None:
                topics.append(None if enclave is None else bytes(12) + esr_local._address_bytes(enclave))
            if key is not None:
                topics.append(bytes.fromhex(esr_local.MemRegistry._kh(key)))
            params = {"address": self._reg.address, "topics": topics}
            if from_block is not None:
                params["fromBlock"] = from_block
            if to_block is not None:
                params["toBlock"] = to_block
            return [self.process_log(log) for log in self._reg.get_logs(params)]

        @staticmethod
        def process_log(log):
            topics = log["topics"]
            if len(topics) != 3 or topic_hex(topics[0]) != topic.hex():
                raise ValueError("not a StateCommitted log")
            return AttributeDict(
                args=AttributeDict(
                    enclave=esr_local._checksum_address(bytes.fromhex(topic_hex(topics[1]))[12:]),
                    key=bytes.fromhex(topic_hex(topics[2])),
                    **decode_event_data(log["data"])),
                event="StateCommitted",
                logIndex=log["logIndex"],
                transactionIndex=log["transactionIndex"],
                transactionHash=log["transactionHash"],
                address=log["address"],
                blockHash=log["blockHash"],
                blockNumber=log["blockNumber"])

    class Registry(esr_local.MemRegistry):
        """esr_local.MemRegistry with the chain head moved by land_at and its
        logs read by get_logs and logs."""

        def land_at(self, block):
            """Move the chain head to `block`: every commit landed from now on
            lands there. The head never moves backwards."""
            block = int(block)
            if block < self._block:
                raise ValueError("land_at(%d): the head is already at block %d" % (block, self._block))
            self._block = block
            self._persist()

        def _block_bound(self, value):
            """A block bound of eth_getLogs: absent or "latest" is the chain
            head, "earliest" is block 0, otherwise the block number."""
            if value in (None, "latest"):
                return self._block
            if value == "earliest":
                return 0
            return int(value)

        def get_logs(self, filter_params):
            """eth_getLogs over the StateCommitted logs, in landing order.

            `filter_params` is web3's: `address` (one or a list; a log is
            served only when the list names this registry), `topics`
            (positionally, each None, one topic or a list of alternatives, as
            bytes or 0x-hex), `fromBlock` and `toBlock` (inclusive; see
            _block_bound). Each raw log carries address, topics (bytes32: the
            event topic, the enclave left padded, the key), data (the
            ABI-encoded non-indexed fields), blockNumber, blockHash,
            transactionHash, transactionIndex, logIndex and removed."""
            address = filter_params.get("address")
            if address is not None:
                wanted = address if isinstance(address, (list, tuple)) else [address]
                if str(self.address).lower() not in [str(a).lower() for a in wanted]:
                    return []
            lo = self._block_bound(filter_params.get("fromBlock"))
            hi = self._block_bound(filter_params.get("toBlock"))
            wanted_topics = []
            for wanted in filter_params.get("topics") or []:
                if wanted is None:
                    wanted_topics.append(None)
                elif isinstance(wanted, (list, tuple)):
                    wanted_topics.append([topic_hex(t) for t in wanted])
                else:
                    wanted_topics.append([topic_hex(wanted)])
            out = []
            for log in self._logs:
                block = int(log["blockNumber"])
                if block < lo or block > hi:
                    continue
                topics = [topic, bytes(12) + esr_local._address_bytes(log["enclave"]), bytes.fromhex(log["key"])]
                if any(wanted is not None and topics[i].hex() not in wanted
                       for i, wanted in enumerate(wanted_topics)):
                    continue
                out.append(AttributeDict(
                    address=self.address,
                    topics=topics,
                    data=encode_event_data(log),
                    blockNumber=block,
                    blockHash=hashlib.sha256(b"esr-local block %d" % block).digest(),
                    transactionHash=bytes.fromhex(log["transactionHash"]),
                    transactionIndex=0,
                    logIndex=int(log["logIndex"]),
                    removed=False))
            return out

        def logs(self, enclave=None, key_hash=None, from_block=None, to_block=None):
            """The decoded StateCommitted logs for the indexed-field filters
            and the block range: contract.events.StateCommitted.get_logs."""
            filters = {}
            if enclave is not None:
                filters["enclave"] = enclave
            if key_hash is not None:
                filters["key"] = key_hash
            return StateCommitted(self).get_logs(argument_filters=filters, from_block=from_block, to_block=to_block)

    class Web3(esr_local.MemWeb3):
        """esr_local.MemWeb3 over a Registry: eth.get_logs is the registry's
        eth_getLogs, and the contract eth.contract binds has
        events.StateCommitted."""

        def __init__(self, reg):
            super().__init__(reg)
            plain = self.eth

            class _Eth:
                def contract(_self, address=None, abi=None):
                    contract = plain.contract(address, abi)
                    contract.events = SimpleNamespace(StateCommitted=StateCommitted(reg))
                    return contract

                @property
                def block_number(_self):
                    return plain.block_number

                def get_logs(_self, filter_params):
                    return reg.get_logs(filter_params)
            self.eth = _Eth()

    return SimpleNamespace(Registry=Registry, Web3=Web3, StateCommitted=StateCommitted, topic=topic)
