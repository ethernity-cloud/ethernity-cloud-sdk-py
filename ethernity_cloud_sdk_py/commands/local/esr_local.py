"""Local ESR emulator for `ecld-test` -- run state-using backends with no chain.

In-memory stand-ins for the two external things StateRegistry talks to, so
get/commit/esr_grant/... behave as on chain but in-process and at once, with
zero orders and zero gas:

  * MemSwift    -- the store (replaces the SwiftStream service):
                   put_file_content / get_file_content_bytes over a dict,
                   optionally mirrored to a JSON file so state survives across
                   `ecld-test` runs.
  * MemRegistry -- the EnclaveStateRegistry of pox-smart-contract-litvm
                   (abi/EnclaveStateRegistry.json, esr.abi): its views
                   getState (the CID's pointer kind and digest, the version
                   and the committed block), getVersion, exists, keyCount,
                   keysOf, commitSeq, lastCommitBlock and commitDigest, the
                   StateCommitted logs, and its one write commitFor, keyed by
                   (enclave, keccak(key)).

commitFor(orderId, enclave, key, kind, digest, expectedVersion, signature)
tests in the registry's order: the stored version (VersionMismatch), the kind
(UnknownKind), and the signature, which has to recover the enclave over
commitDigest with the digest of the pointer the registry holds for the key,
32 zero bytes for a key never committed (BadSignature); then the version
plus one, the key listed at version 1, the sequence plus one and
StateCommitted. commitDigest is the registry's: ecld_state.pointer_digest
under this registry's chain id and address (spec/session-commits.json
record.digestRule).

The chain's block height is the registry's `block_number`; a commit lands at
that height and `land_at(block)` moves it, so a test places landings on the
blocks it needs. The logs are served both ways web3 reads them:
`w3.eth.get_logs(params)` answers eth_getLogs (address, topics, fromBlock,
toBlock; raw logs with the ABI-encoded topics and data), and
`contract.events.StateCommitted.get_logs` / `process_log` decode them to
web3's EventData shape. A block bound that is absent or "latest" is the chain
head, as eth_getLogs defaults it.

`install(ecld_state, caller=..., ...)` configures ecld_state for one run over
these, with the emulator's chain id, registry and order id, and its own put
of an output, which lands each record of the envelope as the trustedzone and
the PoX land it: the state object put as state.<cid>.enc, then commitFor with
the run's order id, a refusal of VersionMismatch, BadSignature or
UnknownKind passed over (spec/session-commits.json refused.rule). This
module stands beside the securelock's sources, outside the image: ecld-test
and the local test API (local_api.py) load it with those sources on
sys.path.
"""

import base64
import hashlib
import io
import json
import os

from ecld_state import cid_pointer, pointer_cid, pointer_digest


def _keccak256(data):
    try:
        from Crypto.Hash import keccak

        h = keccak.new(digest_bits=256)
        h.update(data)
        return h.digest()
    except ImportError:
        from eth_hash.auto import keccak as eth_keccak

        return eth_keccak(data)


# keccak256 of the event signature: topic 0 of every StateCommitted log.
_STATE_COMMITTED_TOPIC = _keccak256(
    b"StateCommitted(address,bytes32,uint8,bytes32,uint64,uint256,uint64,uint64)")
# The non-indexed fields of StateCommitted, one word each, in their order.
_EVENT_FIELDS = ("kind", "digest", "version", "sequence", "previousKeyBlock", "previousCommitBlock")
# The registry an install binds when none is named, the chain id of the
# registry's commitDigest (Hardhat's local network), the order id of a local
# run and the bucket of its store.
LOCAL_REGISTRY = "0x000000000000000000000000000000000000e5e5"
LOCAL_CHAIN_ID = 31337
LOCAL_ORDER_ID = 1
LOCAL_BUCKET = "ecld-local"
# A fixed, well-known local test identity: a stable wallet_address across
# runs, for local runs alone.
LOCAL_IDENTITY = b"ecld-local-test-identity-key-0001"
# The refusals of commitFor the PoX passes over (session-commits.json
# refused.rule).
PASSED_OVER = ("VersionMismatch", "BadSignature", "UnknownKind")
_KINDS = (1, 2, 3)


class Refused(RuntimeError):
    """A refusal of the registry: `name` the name of its error, its
    arguments in the message."""

    def __init__(self, name, detail=""):
        super().__init__(f"{name}: {detail}" if detail else name)
        self.name = name


def _address_bytes(address):
    """The 20 bytes of a 0x-prefixed hex address."""
    return bytes.fromhex(str(address)[2:].rjust(40, "0"))


def _checksum_address(address_bytes):
    """EIP-55 spelling of 20 address bytes, as web3 decodes an address."""
    hex_addr = address_bytes.hex()
    digest = _keccak256(hex_addr.encode("ascii")).hex()
    return "0x" + "".join(c.upper() if int(digest[i], 16) >= 8 else c
                          for i, c in enumerate(hex_addr))


def _topic_hex(topic):
    """A topic given as bytes or as 0x-hex, as 64 lower-case hex digits."""
    if isinstance(topic, (bytes, bytearray)):
        return bytes(topic).hex()
    t = str(topic).lower()
    return t[2:] if t.startswith("0x") else t


def _encode_event_data(log):
    """ABI encoding of the non-indexed fields: six static words, the digest
    as its 32 bytes and every other field a big-endian integer."""
    return b"".join(bytes.fromhex(log[f]) if f == "digest" else int(log[f]).to_bytes(32, "big")
                    for f in _EVENT_FIELDS)


def _decode_event_data(data):
    words = [data[32 * i:32 * i + 32] for i in range(len(_EVENT_FIELDS))]
    return {f: (bytes(w) if f == "digest" else int.from_bytes(w, "big")) for f, w in zip(_EVENT_FIELDS, words)}


# ---- storage ---------------------------------------------------------------

class NoSuchKey(Exception):
    """The answer of SwiftStreamService for an object the store does not
    hold: an S3 error of the code NoSuchKey."""

    code = "NoSuchKey"


class MemSwift:
    """SwiftStream stand-in: (bucket, object) -> bytes, over a dict, its
    calls answered in the forms of SwiftStreamService's: an object it does
    not hold is (False, NoSuchKey) to a read and to a presence check.

    Mirrors to `file` (base64 JSON) when given, so committed state persists
    across separate `ecld-test` invocations.
    """

    def __init__(self, file=None):
        self._file = file
        self._store = {}
        if file and os.path.exists(file):
            try:
                with open(file, encoding="utf-8") as f:
                    raw = json.load(f)
                self._store = {k: base64.b64decode(v) for k, v in raw.items()}
            except Exception:
                self._store = {}

    def _persist(self):
        if not self._file:
            return
        try:
            enc = {k: base64.b64encode(v).decode("ascii") for k, v in self._store.items()}
            tmp = self._file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(enc, f)
            os.replace(tmp, self._file)
        except Exception:
            pass

    def put_file_content(self, bucket, object_name, _prefix, io_obj):
        data = io_obj.getvalue() if hasattr(io_obj, "getvalue") else bytes(io_obj)
        self._store["%s/%s" % (bucket, object_name)] = data
        self._persist()
        return True, None

    def get_file_content_bytes(self, bucket, object_name):
        data = self._store.get("%s/%s" % (bucket, object_name))
        if data is None:
            return False, NoSuchKey(object_name)
        return True, data

    # Some code paths use the string variant; provide it too.
    def get_file_content(self, bucket, object_name):
        ok, data = self.get_file_content_bytes(bucket, object_name)
        return (ok, data.decode("utf-8") if ok else None)

    def is_object_in_bucket(self, bucket, object_name):
        if "%s/%s" % (bucket, object_name) in self._store:
            return True, "%s exists inside %s." % (object_name, bucket)
        return False, NoSuchKey(object_name)

    def create_bucket(self, bucket):
        return True, "Bucket, %s successfully created!" % bucket


# ---- registry --------------------------------------------------------------

class _Callable:
    """A web3-style bound function: .call() returns the precomputed value."""

    def __init__(self, value):
        self._value = value

    def call(self, *a, **k):
        return self._value


class _Functions:
    def __init__(self, reg):
        self._reg = reg

    def getState(self, enclave, key_hash):
        return _Callable(self._reg.pointer_state(enclave, key_hash))

    def getVersion(self, enclave, key_hash):
        _cid, version, _block = self._reg.state(enclave, key_hash)
        return _Callable(version)

    def exists(self, enclave, key_hash):
        return _Callable(self._reg.state(enclave, key_hash)[1] > 0)

    def commitDigest(self, order_id, enclave, key_hash, kind, digest, expected_version, previous_digest):
        return _Callable(self._reg.commit_digest(order_id, enclave, key_hash, kind, digest, expected_version,
                                                 previous_digest))

    def keyCount(self, enclave):
        return _Callable(self._reg.keys_of(enclave, 0, 0)[1])

    def keysOf(self, enclave, start, limit):
        return _Callable(self._reg.keys_of(enclave, start, limit))

    def commitSeq(self):
        return _Callable(self._reg.commit_seq())

    def lastCommitBlock(self):
        return _Callable(self._reg.last_commit_block())


class _AttributeDict(dict):
    """A dict readable by attribute, as web3's AttributeDict is."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)


class _StateCommittedEvent:
    """contract.events.StateCommitted: get_logs and process_log over the
    registry's logs.

    get_logs takes web3 v7's from_block / to_block and v6's fromBlock /
    toBlock, and argument_filters on the indexed fields `enclave` and `key`;
    it builds the eth_getLogs filter as web3 does (the event topic, one topic
    per indexed filter, the contract address) and decodes each raw log with
    process_log to web3's EventData: args (enclave, key, kind, digest,
    version, sequence, previousKeyBlock, previousCommitBlock), event,
    logIndex, transactionIndex, transactionHash, address, blockHash and
    blockNumber.
    """

    def __init__(self, reg):
        self._reg = reg

    def __call__(self):
        return self

    def get_logs(self, argument_filters=None, from_block=None, to_block=None,
                 **kwargs):
        if from_block is None:
            from_block = kwargs.get("fromBlock")
        if to_block is None:
            to_block = kwargs.get("toBlock")
        filters = argument_filters or {}
        topics = [_STATE_COMMITTED_TOPIC]
        enclave, key = filters.get("enclave"), filters.get("key")
        if enclave is not None or key is not None:
            topics.append(None if enclave is None
                          else bytes(12) + _address_bytes(enclave))
        if key is not None:
            topics.append(bytes.fromhex(MemRegistry._kh(key)))
        params = {"address": self._reg.address, "topics": topics}
        if from_block is not None:
            params["fromBlock"] = from_block
        if to_block is not None:
            params["toBlock"] = to_block
        return [self.process_log(log) for log in self._reg.get_logs(params)]

    @staticmethod
    def process_log(log):
        topics = log["topics"]
        if len(topics) != 3 or _topic_hex(topics[0]) != _STATE_COMMITTED_TOPIC.hex():
            raise ValueError("not a StateCommitted log")
        return _AttributeDict(
            args=_AttributeDict(
                enclave=_checksum_address(bytes.fromhex(_topic_hex(topics[1]))[12:]),
                key=bytes.fromhex(_topic_hex(topics[2])),
                **_decode_event_data(log["data"])),
            event="StateCommitted",
            logIndex=log["logIndex"],
            transactionIndex=log["transactionIndex"],
            transactionHash=log["transactionHash"],
            address=log["address"],
            blockHash=log["blockHash"],
            blockNumber=log["blockNumber"])


class _Events:
    def __init__(self, reg):
        self.StateCommitted = _StateCommittedEvent(reg)


class _Contract:
    def __init__(self, reg):
        self.functions = _Functions(reg)
        self.events = _Events(reg)


class MemRegistry:
    """In-memory EnclaveStateRegistry: (enclave, keyHash) -> (cid, version,
    block), landed by commit_for."""

    def __init__(self, file=None, address=LOCAL_REGISTRY, chain_id=LOCAL_CHAIN_ID):
        self._file = file
        # The contract address every log carries and eth_getLogs filters on,
        # and the chain id and address commitDigest is computed under.
        self.address = address
        self.chain_id = int(chain_id)
        # key: "enclave|keyhash" -> {"cid":..., "version":int, "block":int};
        # keyhash is the 64-hex-digit keccak without 0x.
        self._entries = {}
        # Every distinct (enclave, key) in first-commit order, as [enclave,
        # keyhash] pairs: keysOf lists an enclave's keys in this order.
        self._refs = []
        # One StateCommitted log per landed commit, in landing order.
        self._logs = []
        # The contract's commitSeq.
        self._seq = 0
        # The chain head: the block the next landing is recorded at.
        self._block = 1
        if file and os.path.exists(file):
            try:
                with open(file, encoding="utf-8") as f:
                    d = json.load(f)
            except Exception:
                d = None
            # A file whose logs do not each carry a pointer and no nonce was
            # written by a registry of another form: it is not loaded and the
            # registry starts empty.
            logs = d.get("logs") if isinstance(d, dict) else None
            if isinstance(logs, list) and all(isinstance(log, dict) and "digest" in log and "nonce" not in log
                                               for log in logs):
                self._entries = d["entries"]
                self._refs = d["refs"]
                self._logs = d["logs"]
                self._seq = int(d["seq"])
                self._block = int(d["block"])

    def _persist(self):
        if not self._file:
            return
        try:
            tmp = self._file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"entries": self._entries, "refs": self._refs, "logs": self._logs,
                           "seq": self._seq, "block": self._block}, f)
            os.replace(tmp, self._file)
        except Exception:
            pass

    @staticmethod
    def _kh(key_hash):
        if isinstance(key_hash, (bytes, bytearray)):
            return key_hash.hex()
        kh = str(key_hash)
        return kh[2:] if kh.startswith("0x") else kh

    @classmethod
    def _k(cls, enclave, key_hash):
        return "%s|%s" % (str(enclave).lower(), cls._kh(key_hash))

    # -- chain height ------------------------------------------------------

    @property
    def block_number(self):
        return self._block

    def land_at(self, block):
        """Move the chain head to `block`: every commit landed from now on
        lands there. The head never moves backwards."""
        block = int(block)
        if block < self._block:
            raise ValueError("land_at(%d): the head is already at block %d"
                             % (block, self._block))
        self._block = block
        self._persist()

    # -- views ---------------------------------------------------------------

    def keys_of(self, enclave, start, limit):
        """The contract's keysOf: the key hashes of `enclave` [start, start +
        limit) in first-commit order, and the enclave's key count."""
        keys = [bytes.fromhex(kh) for e, kh in self._refs if e.lower() == str(enclave).lower()]
        start, limit = int(start), int(limit)
        return keys[start:start + limit], len(keys)

    def commit_seq(self):
        return self._seq

    def last_commit_block(self):
        return int(self._logs[-1]["blockNumber"]) if self._logs else 0

    def commit_digest(self, order_id, enclave, key_hash, kind, digest, expected_version, previous_digest):
        """The contract's commitDigest of a record of order `order_id` under
        this registry's chain id and address."""
        return pointer_digest(self.chain_id, self.address, order_id, enclave, bytes.fromhex(self._kh(key_hash)),
                              kind, digest, expected_version, previous_digest)

    def _block_bound(self, value):
        """A block bound of eth_getLogs: absent or "latest" is the chain head,
        "earliest" is block 0, otherwise the block number."""
        if value in (None, "latest"):
            return self._block
        if value == "earliest":
            return 0
        return int(value)

    def get_logs(self, filter_params):
        """eth_getLogs over the StateCommitted logs, in landing order.

        `filter_params` is web3's: `address` (one or a list; a log is served
        only when the list names this registry), `topics` (positionally, each
        None, one topic or a list of alternatives, as bytes or 0x-hex),
        `fromBlock` and `toBlock` (inclusive; see _block_bound). Each raw log
        carries address, topics (bytes32: the event topic, the enclave left
        padded, the key), data (the ABI-encoded non-indexed fields),
        blockNumber, blockHash, transactionHash, transactionIndex, logIndex
        and removed."""
        address = filter_params.get("address")
        if address is not None:
            wanted = address if isinstance(address, (list, tuple)) else [address]
            if str(self.address).lower() not in [str(a).lower() for a in wanted]:
                return []
        lo = self._block_bound(filter_params.get("fromBlock"))
        hi = self._block_bound(filter_params.get("toBlock"))
        wanted_topics = []
        for topic in filter_params.get("topics") or []:
            if topic is None:
                wanted_topics.append(None)
            elif isinstance(topic, (list, tuple)):
                wanted_topics.append([_topic_hex(t) for t in topic])
            else:
                wanted_topics.append([_topic_hex(topic)])
        out = []
        for log in self._logs:
            block = int(log["blockNumber"])
            if block < lo or block > hi:
                continue
            topics = [_STATE_COMMITTED_TOPIC,
                      bytes(12) + _address_bytes(log["enclave"]),
                      bytes.fromhex(log["key"])]
            if any(wanted is not None and topics[i].hex() not in wanted
                   for i, wanted in enumerate(wanted_topics)):
                continue
            out.append(_AttributeDict(
                address=self.address,
                topics=topics,
                data=_encode_event_data(log),
                blockNumber=block,
                blockHash=hashlib.sha256(b"esr-local block %d" % block).digest(),
                transactionHash=bytes.fromhex(log["transactionHash"]),
                transactionIndex=0,
                logIndex=int(log["logIndex"]),
                removed=False))
        return out

    def logs(self, enclave=None, key_hash=None, from_block=None, to_block=None):
        """The decoded StateCommitted logs for the indexed-field filters and
        the block range: contract.events.StateCommitted.get_logs."""
        filters = {}
        if enclave is not None:
            filters["enclave"] = enclave
        if key_hash is not None:
            filters["key"] = key_hash
        return _StateCommittedEvent(self).get_logs(
            argument_filters=filters, from_block=from_block, to_block=to_block)

    def state(self, enclave, key_hash):
        """(cid, version, committed block) of (enclave, key); ("", 0, 0) for
        none."""
        e = self._entries.get(self._k(enclave, key_hash))
        if not e:
            return ("", 0, 0)
        return (e["cid"], int(e["version"]), int(e["block"]))

    def pointer_state(self, enclave, key_hash):
        """The contract's getState: (kind, digest, version, committedBlock),
        kind 0 and 32 zero bytes for none."""
        cid, version, block = self.state(enclave, key_hash)
        kind, digest = cid_pointer(cid) if cid else (0, bytes(32))
        return [kind, digest, version, block]

    # -- the write ----------------------------------------------------------

    def commit_for(self, order_id, enclave, key_hash, kind, digest, expected_version, signature):
        """The registry's commitFor, sent by the PoX for `order_id`: Refused
        with VersionMismatch where expectedVersion is not the key's version,
        UnknownKind for a kind that is not 1 to 3, BadSignature where the
        signature does not recover the enclave over the digest of the pointer
        the registry holds for the key (32 zero bytes for none), in that
        order, nothing changing; else the key's next version lands at the
        current block with StateCommitted(enclave, key, kind, digest,
        version, sequence, the key's previous commit block, the registry's
        previous commit block). Answers the version."""
        from eth_account import Account
        from eth_account.messages import encode_defunct

        k = self._k(enclave, key_hash)
        entry = self._entries.get(k)
        actual = int(entry["version"]) if entry else 0
        if int(expected_version) != actual:
            raise Refused("VersionMismatch", "expected %s, actual %s" % (expected_version, actual))
        if int(kind) not in _KINDS:
            raise Refused("UnknownKind", str(kind))
        held = cid_pointer(entry["cid"])[1] if entry else bytes(32)
        signed = self.commit_digest(order_id, enclave, key_hash, kind, digest, expected_version, held)
        try:
            signer = Account.recover_message(encode_defunct(primitive=signed), signature=signature)
        except Exception:
            raise Refused("BadSignature") from None
        if signer.lower() != str(enclave).lower():
            raise Refused("BadSignature")
        kh = self._kh(key_hash)
        version = actual + 1
        previous_key_block = int(entry["block"]) if entry else 0
        previous_commit_block = self.last_commit_block()
        self._entries[k] = {"cid": pointer_cid(int(kind), bytes(digest)), "version": version, "block": self._block}
        if not entry:
            # Stored in the EIP-55 spelling web3 decodes an address to.
            self._refs.append([_checksum_address(_address_bytes(enclave)), kh])
        self._seq += 1
        # One transaction per landing; the log index counts the landings
        # already recorded at the head block.
        self._logs.append({
            "enclave": str(enclave), "key": kh, "kind": int(kind), "digest": bytes(digest).hex(),
            "version": version, "sequence": self._seq,
            "previousKeyBlock": previous_key_block, "previousCommitBlock": previous_commit_block,
            "blockNumber": self._block,
            "transactionHash": hashlib.sha256(b"esr-local commit %d" % self._seq).hexdigest(),
            "logIndex": sum(1 for log in self._logs if log["blockNumber"] == self._block),
        })
        self._persist()
        return version

    def land(self, order_id, record):
        """A record of an envelope sent as the PoX sends it for `order_id`:
        True where it lands, False where the registry refuses it with one of
        PASSED_OVER; any other refusal raises."""
        kind, digest = cid_pointer(record["cid"])
        try:
            self.commit_for(order_id, record["enclave"], record["keyHash"], kind, digest,
                            record["expectedVersion"], record["signature"])
            return True
        except Refused as refused:
            if refused.name in PASSED_OVER:
                return False
            raise


# ---- web3 stand-in ---------------------------------------------------------

class MemWeb3:
    """Just enough of a web3 for ecld_state and ecld-info: eth.contract binds
    the registry, eth.block_number is the registry's chain head and
    eth.get_logs is the registry's eth_getLogs."""

    def __init__(self, reg):
        self._reg = reg

        class _Eth:
            def contract(_self, address=None, abi=None):
                return _Contract(reg)

            @property
            def block_number(_self):
                return reg.block_number

            def get_block_number(_self):
                return reg.block_number

            def get_logs(_self, filter_params):
                return reg.get_logs(filter_params)
        self.eth = _Eth()

    @staticmethod
    def to_checksum_address(addr):
        return addr


# ---- installer -------------------------------------------------------------

def land_envelope(swift, bucket, registry, order_id, text):
    """The records of the envelope `text` landed as the trustedzone and the
    PoX land them: each record's state object put as state.<cid>.enc, then
    the record sent to commitFor for `order_id`, a refusal of PASSED_OVER
    passed over."""
    esr = json.loads(text)["esr"]
    for record in esr["commits"]:
        swift.put_file_content(bucket, f"state.{record['cid']}.enc", "",
                               io.BytesIO(base64.b64decode(esr["objects"][record["cid"]])))
        registry.land(order_id, record)


def install(ecld_state, caller=None, identity_priv=None, bucket=LOCAL_BUCKET, contract_address=LOCAL_REGISTRY,
            file_prefix=".ecld-esr-local", order_id=LOCAL_ORDER_ID, swift=None, registry=None, **run):
    """Configures `ecld_state` for one local run of order `order_id` over
    `swift` and `registry` where given, else over a fresh MemSwift and
    MemRegistry (mirrored to two JSON files `file_prefix`.*.json where
    `file_prefix` is given, so state persists across runs): the emulator's
    chain id, registry and order id, its store and registry in the place of
    the chain, and its put of an output (land_envelope). `run` holds further
    options of ecld_state.configure for the run (session, declared, answer,
    wait, floor, attested). Answers the store, the registry and the web3."""
    swift_file = (file_prefix + ".swift.json") if file_prefix else None
    reg_file = (file_prefix + ".registry.json") if file_prefix else None
    swift = swift if swift is not None else MemSwift(file=swift_file)
    registry = registry if registry is not None else MemRegistry(file=reg_file, address=contract_address)
    web3 = MemWeb3(registry)

    def seal_output(text):
        return lambda: land_envelope(swift, bucket, registry, order_id, text)

    ecld_state.configure(
        identity_priv=LOCAL_IDENTITY if identity_priv is None else identity_priv,
        swift_stream_service=swift,
        bucket=bucket,
        contract_address=registry.address,
        web3=web3,
        caller=caller,
        chain_id=registry.chain_id,
        order_id=order_id,
        seal_output=seal_output,
        **run,
    )
    return {"swift": swift, "registry": registry, "web3": web3}
