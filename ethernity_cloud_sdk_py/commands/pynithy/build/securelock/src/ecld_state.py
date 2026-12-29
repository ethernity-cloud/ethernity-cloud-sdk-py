"""Enclave State Registry (ESR): the in-enclave state API.

Gives the code of a dApp's backend durable, encrypted state across tasks:

    from ecld_state import StateRegistry

    state = StateRegistry()
    data = state.get("my-key")                    # {} the first time
    state.commit("my-key", lambda s: {**s, "n": s.get("n", 0) + 1})

State is encrypted inside the enclave and stored as an IPFS object; only its
POINTER (the CID's kind and digest) and a version go on chain, through the
EnclaveStateRegistry of pox-smart-contract-litvm (abi/EnclaveStateRegistry.json,
esr.abi; spec/session-commits.json). The registry keeps one entry per
(enclave, key) with monotonic versions.

## A save

A save is a record the enclave signs: the eight members of
session-commits.json record.fields, its digest computed in the enclave
(commit_digest, record.digestRule) over the baked chain id, the registry, the
order, the key, the pointer of the state object's CID, the version the save
is made on and the pointer it is made on (record.previousRule), signed as a
personal message by the ESR wallet. The CID is the pointer the enclave
computes from the bytes it encrypted (unixfs_cid), so the node pins and
checks but never chooses it. A record and its state object leave the
securelock in the sealed envelope of an output alone, {ack, code, data, esr:
{wallet, commits, objects}} (envelope.layout): a save signed while a session
step is in hand is that step's and leaves in its envelope (step_output); a
save signed while no step is in hand leaves at once in a save envelope of its
own (ack 0 on a plain task, -1 on a session, code 0, data empty). The
trustedzone puts each state object as state.<cid>.enc and the PoX lands each
record with the row that carries it.

The saves of a run are made one after the other, each in its turn, in the
order they were asked: each is signed over the version and the pointer the
one before it gave the key. The securelock refuses a save to the program,
before it signs it, in this order: a save asked inside the mutate of another
save, on the thread that runs that mutate (StateNestedError); a save once the
registry is closed (StatePermissionError over CLOSED_TEXT); the permission
(StatePermissionError); a number that is not the next one (StateNonceError
over IDEMPOTENCY_TEXT); the 257th save of the run (StateLimitError); the
declared counts (StateDeclaredError over DECLARED_TEXT); the envelope's bound
(StateBoundError over TOO_LARGE_TEXT). The first two are made at the call.
Once the registry is closed (close_commits, finish), a save not signed yet is
refused as soon as it waits for its turn or its read, or once its mutate
returns; closing the registry and dropping a step wait for no save.

## A read

getState(enclave, key) is the one read of a state, each attempt made at the
block max(the newest block the RPC numbers, the newest clock's block, the
newest block this run read the registry at); an answer of a key below the
newest answer of the registry this run has seen is a replica behind and is
asked again (session-commits.json reads). The pointer tells another order's
save: where the registry answers a version at which this run holds the
answered pointer, the program gets the run's own newest state of the key;
else the registry's. The object of a state is asked for by state.want.<cid>
and taken from state.<cid>.enc, whose bytes have to give the CID
(agent-objects.json states).

## Encryption

State is encrypted with a key derived from the enclave identity under a
second domain separator (distinct from the ESR wallet's), so the state key
and the wallet key are unrelated. State has the identity's protection: on a
CAS-attested network it is CAS-provisioned and enclave-only; on an -unsafe
network the identity is reproducible, so state there is readable by anyone
who can reproduce it.

The state key and the wallet key never leave this module: only the address
and the CID are emitted.

The module's scope imports the standard library alone; the packages of the
image (eth-abi, eth-account, pycryptodome) and the securelock's answered are
imported where they are used.
"""

import base64
import hashlib
import json
import threading
import time

DOMAIN_SEP_STATE = b"ethernity-cloud/esr-encryption/v1"

# The most saves of a run (session-commits.json faults.declared: the 257th
# save of a run is the securelock's 38). The refused save is not signed;
# earlier saves stand.
MAX_COMMITS_PER_TASK = 256
# The most bytes of an envelope's plaintext the trustedzone takes in
# (handover.json objects.backMaxBytes).
BACK_MAX_BYTES = 8388608
# A read of a state's object looks for state.<cid>.enc every LOOK_SECONDS and
# raises at the first look answered absent STATE_WANT_SECONDS or more after
# its want was taken.
STATE_WANT_SECONDS = 120
LOOK_SECONDS = 1
# The texts of the refusals of a save (session-commits.json idempotency.text,
# gas-table.json declared.text, handover.json texts.tooLarge).
IDEMPOTENCY_TEXT = "ESR_IDEMPOTENCY: number {n} is not the next one; the next is {next}."
DECLARED_TEXT = ("ESR_GAS_LIMIT_EXCEEDED: the task authorized {n} state commits, {m} of them a state key's first; "
                 "its request declared {c} commits and {k} new state keys.")
TOO_LARGE_TEXT = "CONTENT_TOO_LARGE: the program handed back more than the enclave takes in."
CLOSED_TEXT = "the run ended; the state registry signs no further save"
NESTED_TEXT = ("a save asked inside the mutate of another save is refused: the mutate returns the state to save, "
               "and another save is asked once that commit has answered")
# The code and the text of a step whose record carried another callerUsed
# than the attested caller, and the code of a step above the bound.
SECURITY_VIOLATION = 35
FORGED_CALLER_TEXT = ("SECURITY_VIOLATION: the task attempted to forge the state commit caller. "
                      "The attested submitter was re-asserted.")
# The text of a run whose save envelope's record carried another callerUsed
# than the attested caller (finish answers True), under code 35.
FORGED_RUN_TEXT = ("SECURITY_VIOLATION: the task attempted to forge the state commit caller. "
                   "The attested submitter was re-asserted and the task was terminated.")
CONTENT_TOO_LARGE = 61
# The answers of a save envelope (session-commits.json envelope.rules[0]): a
# plain task has no input object, a session's -1 names none.
PLAIN_SAVE_ACK = 0
SESSION_SAVE_ACK = -1
# The signature of a record as its bound is tested, before it is signed: 0x
# and 130 hex digits.
SIGNATURE_PLACEHOLDER = "0x" + "0" * 130
# The domain of the registry's commitDigest (record.digestRule).
COMMIT_DOMAIN = "EnclaveStateRegistry.commitFor"
_ADDRESS_FORM = "0123456789abcdef"


class StatePermissionError(RuntimeError):
    """A state operation the task caller has no permission for, or a save
    once the registry is closed (CLOSED_TEXT)."""


class StateNonceError(RuntimeError):
    """A save under an idempotency number that is not the next one: its
    message is IDEMPOTENCY_TEXT."""


class StateLimitError(RuntimeError):
    """The 257th save of a run (MAX_COMMITS_PER_TASK)."""


class StateDeclaredError(RuntimeError):
    """A save past the commits or the new keys task.securelock declares: its
    message is DECLARED_TEXT."""


class StateBoundError(RuntimeError):
    """A save that would bring its envelope past BACK_MAX_BYTES: its message
    is TOO_LARGE_TEXT."""


class StateNestedError(RuntimeError):
    """A save asked inside the mutate of another save, on the thread that
    runs that mutate: its message is NESTED_TEXT."""


class ReplicaBehind(Exception):
    """An answer of the registry below the newest answer of the key the run
    has seen: no answer, asked again."""


# The lock of every run's state: its keys, counts, step, turn and the puts of
# its save envelopes; held over no wait. _changed tells the waits of a turn,
# of a step's end, of a read of a save and of the puts that the state moved.
_lock = threading.RLock()
_changed = threading.Condition(_lock)
# The thread that runs the program's mutate of a save holds active True
# while it runs.
_mutating = threading.local()


class _State:
    """A key's state as a read or a save takes it: its version, its CID ("" at
    version 0), its ACL and its data."""

    __slots__ = ("version", "cid", "acl", "data")

    def __init__(self, version, cid, acl, data):
        self.version = version
        self.cid = cid
        self.acl = acl
        self.data = data


class _Key:
    """The run's view of one key: seen, the newest answer of the registry
    (version, cid); pointers, the pointer the run holds at each version, the
    registry's answers and the run's own saves; own, the run's own newest
    state of the key while the registry has shown no other order's save of
    it."""

    __slots__ = ("seen", "pointers", "own")

    def __init__(self, seen=None, pointers=None, own=None):
        self.seen = seen
        self.pointers = {} if pointers is None else pointers
        self.own = own


class _Step:
    """The step in hand: its ack, its records and its objects (CID -> base64)
    in the order made, and the run as it stood when it began."""

    __slots__ = ("ack", "records", "objects", "before")

    def __init__(self, ack, before):
        self.ack = ack
        self.records = []
        self.objects = {}
        self.before = before


class _Run:
    """One run of the module, from configure to the next: what it was given
    and what it holds."""

    def __init__(self, identity_priv, swift, bucket, address, web3, chain_id, order_id, declared, session,
                 answer, wait, floor, seal_output, attested):
        self.identity_priv = identity_priv
        self.swift = swift
        self.bucket = bucket
        self.address = address
        self.web3 = web3
        self.chain_id = chain_id
        self.order_id = order_id
        self.declared = declared
        self.session = session
        self.answer = answer
        self.wait = wait
        self.floor = floor
        self.seal_output = seal_output
        self.attested = attested
        # By key hash, the run's view of the key (_Key).
        self.keys = {}
        # By key hash, (cid, (acl, data)) of the newest state object of the
        # key the run read or wrote: one a key.
        self.objects = {}
        # The newest block this run read the registry at.
        self.read_floor = 0
        # The saves the run made, and the first saves of a key among them.
        self.made = 0
        self.new_keys = 0
        # The turns of the saves: a save takes the next ticket at its call
        # and is made where `serving` is its ticket; `passed` holds the
        # tickets above `serving` whose saves ended.
        self.tickets = 0
        self.serving = 0
        self.passed = set()
        self.step = None
        self.closed = False
        # The puts of save envelopes not taken by the store yet.
        self.leaving = 0
        # Set where a save envelope's record carried another callerUsed than
        # the attested caller.
        self.tampered = False
        # Every key the run touched: key -> {key, version, cid, state}.
        self.ledger = {}

    def key(self, kh):
        if kh not in self.keys:
            self.keys[kh] = _Key()
        return self.keys[kh]

    def snapshot(self):
        """The run's keys, their objects, counts and ledger, which a step
        that ends under 61 or is dropped restores."""
        keys = {kh: _Key(k.seen, dict(k.pointers), k.own) for kh, k in self.keys.items()}
        return keys, dict(self.objects), self.made, self.new_keys, dict(self.ledger)

    def restore(self, snapshot):
        self.keys, self.objects, self.made, self.new_keys, self.ledger = snapshot

    def idle(self):
        """Whether no save waits for its turn or is in it."""
        return self.serving == self.tickets

    def pass_turn(self, ticket):
        """The save of `ticket` ended: the turns move past every ended
        save."""
        self.passed.add(ticket)
        while self.serving in self.passed:
            self.passed.discard(self.serving)
            self.serving += 1


# The run configure wired; None before the first.
_run = None

# The authenticated task caller: the wallet that placed the DO request, the
# caller of task.securelock, which the securelock opens under its suite-2 key
# before configure. None cannot claim ownership or touch owned state. Records
# carry it as callerUsed; the attested caller configure was given restamps
# them as their envelope is made.
_task_caller = None


def task_caller():
    """The verified wallet that submitted this task, or None (see above)."""
    return _task_caller


def configured():
    """True once configure() wired a registry."""
    return _run is not None


def _norm_addr(addr):
    return addr.lower() if isinstance(addr, str) and addr else None


def _wait_seconds(seconds):
    time.sleep(seconds)


def _until_answered(call, what):
    import answered

    return answered.until_answered(call, what)


def configure(identity_priv, swift_stream_service, bucket, contract_address, web3=None, caller=None,
              chain_id=None, order_id=None, declared=(MAX_COMMITS_PER_TASK, MAX_COMMITS_PER_TASK),
              session=False, answer=None, wait=None, floor=None, seal_output=None, attested=None):
    """Wires the registry for one run: the enclave's identity key, the store
    and its bucket, the registry's address (0x and 40 hex digits, held in
    lower case; ValueError otherwise), the provider, the task caller, the
    baked chain id, the order's id, the declared counts (commits, new keys)
    of task.securelock, whether the order is a session, `answer(call, what)`
    the one function of calls made again (answered.until_answered) and
    `wait(seconds)` its pause, `floor()` the block of the newest clock the run
    took, `seal_output(text)` that seals an envelope as the run's next
    session.output.<n> and returns the function that puts its bytes until
    the store takes them, and `attested()` the attested task caller, the
    caller given here where none is given. The run before it is closed.
    Called by the securelock at a run's start; payload code never calls
    this."""
    global _run, _task_caller
    address = str(contract_address)
    if not (len(address) == 42 and address[:2] == "0x" and all(c in _ADDRESS_FORM for c in address[2:].lower())):
        raise ValueError("the state registry's address is not 0x and 40 hex digits")
    caller = _norm_addr(caller)
    run = _Run(identity_priv, swift_stream_service, bucket, address.lower(), web3, chain_id, order_id,
               (int(declared[0]), int(declared[1])), bool(session), answer or _until_answered,
               wait or _wait_seconds, floor or (lambda: 0), seal_output, attested or (lambda: caller))
    with _lock:
        if _run is not None:
            _run.closed = True
        _run = run
        _task_caller = caller
        _changed.notify_all()


def _current():
    if _run is None:
        raise RuntimeError(
            "ESR is not enabled for this enclave. Enable it in .config.json (or ECLD_ESR_ENABLE) and rebuild, "
            "so the registry address is baked into the image.")
    return _run


"""State container + ACL.

Stored blobs are either the raw state JSON ("unowned") or an owned container:

    {"_ecld_state": 1, "acl": {...}, "data": <the state>, "committedBy": <caller>}

acl = {"owner": addr, "read": [addr...], "write": [addr...],
       "public_read": bool}. Enforcement happens here, inside the enclave,
against the trustedzone-attested caller:

  read   -- owner, read/write members, or public_read; unowned reads freely.
  write  -- owner or write members; an unowned key is writable and is CLAIMED
            (owner = caller) on the first write that carries a caller.
  None-caller: may read unowned/public state and write unowned state (never
            claiming), and never touches owned state.

A state object holds no copy of a number.
"""

_CONTAINER_MARK = "_ecld_state"


def _unwrap(stored):
    """(acl, data) of a stored blob; an unowned blob carries no acl. The
    committedBy member is no part of the data."""
    if isinstance(stored, dict) and stored.get(_CONTAINER_MARK) == 1:
        return (stored.get("acl") or None), stored.get("data")
    return None, stored


def _wrap(acl, data, committed_by=None):
    """The stored form: the bare data while unowned, else the container with
    the authoring caller (committedBy) inside the blob, so that it is part of
    the CID the record signs."""
    if acl is None:
        return data
    container = {_CONTAINER_MARK: 1, "acl": acl, "data": data}
    if committed_by:
        container["committedBy"] = committed_by
    return container


def _acl_members(acl, field):
    return {a for a in (_norm_addr(x) for x in (acl.get(field) or [])) if a}


def _can_read(acl):
    if acl is None or acl.get("public_read"):
        return True
    c = _task_caller
    if c is None:
        return False
    return (c == _norm_addr(acl.get("owner"))
            or c in _acl_members(acl, "read")
            or c in _acl_members(acl, "write"))


def _can_write(acl):
    if acl is None:
        return True          # unowned: writable; claimed when a caller exists
    c = _task_caller
    if c is None:
        return False
    return c == _norm_addr(acl.get("owner")) or c in _acl_members(acl, "write")


def _new_acl(owner):
    return {"owner": owner, "read": [], "write": [], "public_read": False}


def _copied(data):
    """A copy of a state's data, as its object stores it: what the program
    reads or changes is never the run's own copy."""
    return json.loads(json.dumps(data))


def _ledger_record(run, key, version, cid, state):
    run.ledger[key] = {"key": key, "version": int(version), "cid": cid, "state": state}


def ledger_snapshot(include_state=True, keys=None):
    """The `esr` attachment of ecld_result: the wallet and the entries.

    Entries default to every key the run touched; `keys` restricts the
    attachment to those keys and reads any of them the run did not touch."""
    reg = StateRegistry()
    run = _current()
    if keys:
        for k in keys:
            if k not in run.ledger:
                reg.get(k)
        wanted = list(keys)
    else:
        wanted = list(run.ledger.keys())
    entries = []
    for k in wanted:
        entry = run.ledger.get(k)
        if entry is None:
            continue
        entry = dict(entry)
        if not include_state:
            entry.pop("state", None)
        entries.append(entry)
    return {"wallet": reg.wallet_address, "entries": entries}


def _keccak256(data: bytes) -> bytes:
    try:
        from Crypto.Hash import keccak

        h = keccak.new(digest_bits=256)
        h.update(data)
        return h.digest()
    except ImportError:
        from eth_hash.auto import keccak as eth_keccak

        return eth_keccak(data)


def _state_key() -> bytes:
    """The AES key of state, keccak256 of DOMAIN_SEP_STATE and the identity
    key's bytes: a separator of its own, apart from the wallet's."""
    run = _current()
    if not run.identity_priv:
        raise RuntimeError("StateRegistry is not configured (no enclave identity)")
    material = run.identity_priv if isinstance(run.identity_priv, bytes) else str(run.identity_priv).encode()
    return _keccak256(DOMAIN_SEP_STATE + material)


# A state object is stored as the node's Kubo stores it with `add
# --cid-version=1 --raw-leaves` and its default chunker: in raw sha256 blocks
# of BLOCK_SIZE bytes (the last one shorter), a single block as it is, several
# under a balanced UnixFS tree of at most LINKS_PER_NODE blocks per node
# (session-commits.json objects.cid). unixfs_cid() computes the resulting CID
# from the bytes, so the enclave signs a CID it derived itself.
BLOCK_SIZE = 262144
LINKS_PER_NODE = 174


def _cid_b32(cid: bytes) -> str:
    return "b" + base64.b32encode(cid).decode("ascii").lower().rstrip("=")


def _pb_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _pb_field(number: int, wire: int, payload: bytes) -> bytes:
    """A protobuf field: varint (wire 0) or length-delimited (wire 2)."""
    tag = _pb_varint((number << 3) | wire)
    return tag + (_pb_varint(len(payload)) + payload if wire == 2 else payload)


def _pb_raw_cid(content: bytes) -> bytes:
    """CIDv1, codec raw (0x55), sha2-256 (0x12, 32 bytes)."""
    return bytes([0x01, 0x55, 0x12, 0x20]) + hashlib.sha256(content).digest()


def _pb_file_node(children):
    """A dag-pb UnixFS File node over `children`, each (cid, tsize, filesize);
    returns (cid, tsize, filesize). Links come before Data in dag-pb; a link
    carries the child's CID, an empty Name and its Tsize, the size of the
    child's subtree; Data is UnixFS Type=File(2), filesize, blocksizes."""
    links = b"".join(
        _pb_field(2, 2, _pb_field(1, 2, cid) + _pb_field(2, 2, b"") + _pb_field(3, 0, _pb_varint(tsize)))
        for cid, tsize, _ in children)
    filesize = sum(size for _, _, size in children)
    data = _pb_field(1, 0, _pb_varint(2)) + _pb_field(3, 0, _pb_varint(filesize))
    data += b"".join(_pb_field(4, 0, _pb_varint(size)) for _, _, size in children)
    block = links + _pb_field(1, 2, data)
    cid = bytes([0x01, 0x70, 0x12, 0x20]) + hashlib.sha256(block).digest()
    return cid, len(block) + sum(tsize for _, tsize, _ in children), filesize


def unixfs_cid(content: bytes, block_size: int = BLOCK_SIZE) -> str:
    """The CID the node's Kubo gives `content`: the raw block's CID up to one
    block, else the root of the balanced UnixFS tree over the blocks,
    LINKS_PER_NODE to a node, every node full but the last."""
    if len(content) <= block_size:
        return _cid_b32(_pb_raw_cid(content))
    nodes = [(_pb_raw_cid(content[i:i + block_size]), len(content[i:i + block_size]), len(content[i:i + block_size]))
             for i in range(0, len(content), block_size)]
    while len(nodes) > 1:
        nodes = [_pb_file_node(nodes[i:i + LINKS_PER_NODE]) for i in range(0, len(nodes), LINKS_PER_NODE)]
    return _cid_b32(nodes[0][0])


# The pointer kinds of a CID whose multihash is sha2-256, in which the
# EnclaveStateRegistry holds a key's CID (pox-smart-contract-litvm
# spec/session-rows.json pointerKinds; KIND_CIDV0, KIND_CIDV1_RAW and
# KIND_CIDV1_DAG_PB of abi/EnclaveStateRegistry.json): a CIDv0 (base58btc of
# 0x12 0x20 || digest, 46 characters), a CIDv1 of codec raw (0x55) and of
# codec dag-pb (0x70), each "b" and the base32 of 0x01 codec 0x12 0x20 ||
# digest (59 characters); the digest is the multihash's 32 bytes.
KIND_CIDV0 = 1
KIND_CIDV1_RAW = 2
KIND_CIDV1_DAG_PB = 3
_CIDV1_CODEC_OF_KIND = {KIND_CIDV1_RAW: 0x55, KIND_CIDV1_DAG_PB: 0x70}
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _BASE58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def _base58_decode(text: str) -> bytes:
    n = 0
    for c in text:
        i = _BASE58.find(c)
        if i < 0:
            raise ValueError("not base58")
        n = n * 58 + i
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\0" * (len(text) - len(text.lstrip("1"))) + body


def cid_pointer(cid: str):
    """(kind, digest) of `cid`, the pointer the registry holds for it.
    Raises ValueError for a CID of no pointer kind: of another length, not
    base58btc or canonical base32, or not a sha2-256 multihash of the kinds'
    codecs."""
    text = str(cid)
    if len(text) == 46 and text.startswith("Qm"):
        raw = _base58_decode(text)
        if len(raw) != 34 or raw[:2] != b"\x12\x20" or _base58_encode(raw) != text:
            raise ValueError(f"{text} is not a CIDv0 of sha2-256")
        return KIND_CIDV0, raw[2:]
    if len(text) == 59 and text.startswith("b"):
        try:
            raw = base64.b32decode(text[1:].upper() + "=" * (-len(text[1:]) % 8))
        except ValueError:
            raise ValueError(f"{text} is not base32") from None
        if len(raw) != 36 or raw[0] != 0x01 or raw[2:4] != b"\x12\x20" or _cid_b32(raw) != text:
            raise ValueError(f"{text} is not a CIDv1 of sha2-256")
        kind = {codec: kind for kind, codec in _CIDV1_CODEC_OF_KIND.items()}.get(raw[1])
        if kind is None:
            raise ValueError(f"{text} is a CIDv1 of neither raw nor dag-pb")
        return kind, raw[4:]
    raise ValueError(f"{text} is not a CID of a pointer kind")


def pointer_cid(kind: int, digest: bytes) -> str:
    """The CID text of the registry's pointer (kind, digest). Raises
    ValueError for a kind outside the table or a digest that is not 32
    bytes."""
    digest = bytes(digest)
    if len(digest) != 32:
        raise ValueError("a pointer's digest is 32 bytes")
    if kind == KIND_CIDV0:
        return _base58_encode(b"\x12\x20" + digest)
    if kind in _CIDV1_CODEC_OF_KIND:
        return _cid_b32(bytes([0x01, _CIDV1_CODEC_OF_KIND[kind], 0x12, 0x20]) + digest)
    raise ValueError(f"no pointer kind {kind}")


def cidv1_raw(content: bytes) -> str:
    """CIDv1/raw/sha2-256 for `content`: its CID as one raw block, which is
    its CID through the node's Kubo up to BLOCK_SIZE bytes."""
    return _cid_b32(_pb_raw_cid(content))


def previous_digest(previous: str) -> bytes:
    """The digest of `previous` (record.previousRule): the digest of its
    pointer, 32 zero bytes for the empty text."""
    return bytes(32) if previous == "" else cid_pointer(previous)[1]


def pointer_digest(chain_id, registry, order_id, enclave, key_hash, kind, digest, expected_version, previous):
    """keccak256(abi.encode("EnclaveStateRegistry.commitFor", uint256 chainId,
    address registry, uint256 orderId, address enclave, bytes32 keyHash,
    uint8 kind, bytes32 digest, uint64 expectedVersion, bytes32
    previousDigest)), `previous` the 32 bytes of previousDigest: the
    registry's commitDigest."""
    from eth_abi import encode

    return _keccak256(encode(
        ["string", "uint256", "address", "uint256", "address", "bytes32", "uint8", "bytes32", "uint64", "bytes32"],
        [COMMIT_DOMAIN, int(chain_id), str(registry).lower(), int(order_id), str(enclave).lower(), bytes(key_hash),
         int(kind), bytes(digest), int(expected_version), bytes(previous)]))


def commit_digest(chain_id, registry, order_id, enclave, key_hash, cid, expected_version, previous):
    """The digest a record of order `order_id` is signed over on the network
    of `chain_id` with the registry `registry` (record.digestRule): its CID's
    pointer and the digest of its previous."""
    kind, digest = cid_pointer(cid)
    return pointer_digest(chain_id, registry, order_id, enclave, key_hash, kind, digest, expected_version,
                          previous_digest(previous))


# AES-GCM nonce and tag lengths, pinned: nonce(_NONCE_LEN) || tag(_TAG_LEN) ||
# ciphertext.
_NONCE_LEN = 12
_TAG_LEN = 16


def _encrypt(plaintext: bytes) -> bytes:
    """AES-256-GCM under the state key: nonce(_NONCE_LEN) || tag(_TAG_LEN) ||
    ciphertext."""
    from Crypto.Cipher import AES
    from Crypto.Random import get_random_bytes

    nonce = get_random_bytes(_NONCE_LEN)
    cipher = AES.new(_state_key(), AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return nonce + tag + ct


def _decrypt(blob: bytes) -> bytes:
    from Crypto.Cipher import AES

    if len(blob) < _NONCE_LEN + _TAG_LEN:
        raise ValueError("state blob is too short to be valid")
    nonce = blob[:_NONCE_LEN]
    tag = blob[_NONCE_LEN:_NONCE_LEN + _TAG_LEN]
    ct = blob[_NONCE_LEN + _TAG_LEN:]
    cipher = AES.new(_state_key(), AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)


def _key_hash(key: str) -> bytes:
    """The bytes32 the contract is keyed by: keccak256(key)."""
    return _keccak256(key.encode("utf-8"))


def _wallet_address(run):
    import esr_wallet

    return esr_wallet.derive_wallet_address(run.identity_priv)


def _contract(run):
    """The registry on the run's provider, of the ABI esr.abi."""
    import os

    if run.web3 is None:
        raise RuntimeError("StateRegistry has no web3 provider")
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "esr.abi"), encoding="utf-8") as f:
        abi = f.read()
    return run.web3.eth.contract(address=run.web3.to_checksum_address(run.address), abi=abi)


def _registry_answer(run, kh):
    """(version, cid) the registry answers for the key hash `kh`, cid "" at
    version 0: getState(wallet, kh), each attempt at the block max(the newest
    block the RPC numbers, floor(), the newest block this run read the
    registry at), made again until answered (the run's answer); an answer
    below the newest answer of the key the run has seen is no answer
    (ReplicaBehind). A pointer of no CID kind raises RuntimeError."""
    contract = _contract(run)
    enclave = _wallet_address(run)

    def attempt():
        newest = int(run.web3.eth.block_number)
        block = max(newest, int(run.floor() or 0), run.read_floor)
        kind, digest, version, _committed = contract.functions.getState(enclave, kh).call(block_identifier=block)
        version = int(version)
        with _lock:
            seen = run.key(kh).seen
            if seen is not None and version < seen[0]:
                raise ReplicaBehind(f"the registry answered version {version} of 0x{kh.hex()} below {seen[0]}")
            run.read_floor = max(run.read_floor, block)
        return version, int(kind), bytes(digest)

    version, kind, digest = run.answer(attempt, f"the state of 0x{kh.hex()}")
    if version == 0:
        return 0, ""
    try:
        return version, pointer_cid(kind, digest)
    except ValueError as refused:
        raise RuntimeError(f"ESR entry 0x{kh.hex()} holds a pointer of no CID kind (kind {kind}): {refused}") from None


def _object_of(run, kh, cid):
    """(acl, data) of the state object `cid` of the key hash `kh`: the run's
    own where the newest object of the key it wrote or read is that one;
    else asked for by state.want.<cid> (its body the CID) and taken
    from state.<cid>.enc, looked for every LOOK_SECONDS, whose bytes have to
    give the CID (unixfs_cid), then the newest object of the key the run
    holds. The want's put and each look are made again until the store
    answers. A look answered absent STATE_WANT_SECONDS or more after the want
    was taken raises; bytes that do not give the CID are not taken and the
    look goes on."""
    import answered

    with _lock:
        held = run.objects.get(kh)
        if held is not None and held[0] == cid:
            return held[1]
    want = f"state.want.{cid}"
    run.answer(lambda: answered.taken(run.swift, run.bucket, want, cid.encode("ascii")), f"the put of {want}")
    since = time.monotonic()
    name = f"state.{cid}.enc"
    while True:
        data = run.answer(lambda: answered.stored(run.swift, run.bucket, name), f"the read of {name}")
        if data is not None and unixfs_cid(data) == cid:
            value = _unwrap(json.loads(_decrypt(data).decode("utf-8")))
            with _lock:
                run.objects[kh] = (cid, value)
            return value
        if data is None and time.monotonic() - since >= STATE_WANT_SECONDS:
            raise RuntimeError(f"the state object {cid} did not come within {STATE_WANT_SECONDS} s of its want")
        run.wait(LOOK_SECONDS)


def _state_of(run, kh, fallback=None, with_object=True):
    """The state of the key hash `kh` a read and a save of this run take
    (session-commits.json reads): the registry's answer; where the run holds
    the answered pointer at the answered version, the run's own newest state
    of the key; else the registry's state, the run's own state of the key
    given up. The object is read where `with_object` (_object_of);
    `fallback` is the data of a key at version 0."""
    version, cid = _registry_answer(run, kh)
    with _lock:
        k = run.key(kh)
        held = k.pointers.get(version)
        k.seen = (version, cid)
        if held is not None and held == cid:
            if k.own is not None:
                return k.own
        else:
            k.own = None
            k.pointers = {version: cid}
    if version == 0:
        return _State(0, "", None, {} if fallback is None else fallback)
    if not with_object:
        return _State(version, cid, None, None)
    acl, data = _object_of(run, kh, cid)
    return _State(version, cid, acl, data)


def _refuse_closed(run):
    if run.closed:
        raise StatePermissionError(CLOSED_TEXT)


def _until_closed(run, call):
    """call()'s value, run on a thread of its own; StatePermissionError over
    CLOSED_TEXT as soon as the registry closes before it returns."""
    box = {}

    def work():
        try:
            box["value"] = call()
        except BaseException as error:
            box["error"] = error
        with _lock:
            box["done"] = True
            _changed.notify_all()

    threading.Thread(target=work, name="ecld-state-read", daemon=True).start()
    with _lock:
        while "done" not in box and not run.closed:
            _changed.wait()
        if "done" not in box:
            raise StatePermissionError(CLOSED_TEXT)
    if "error" in box:
        raise box["error"]
    return box["value"]


def text_bytes(text):
    """The bytes a text leaves the securelock as: UTF-8, a lone surrogate as
    its backslash escape (etny_exec.text_bytes)."""
    return text.encode("utf-8", "backslashreplace")


def _wallet_of(run):
    """The ESR wallet's address in lower case, None where no identity is
    configured."""
    return _wallet_address(run).lower() if run is not None and run.identity_priv else None


def envelope_text(ack, code, data, records, objects, run=None):
    """The text of the envelope of an output (session-commits.json
    envelope.layout): its members ack, code, data and esr in this order with
    no white space, esr the members wallet (the ESR wallet's address in lower
    case, null where no identity is configured; the run configure wired where
    `run` is None), commits (the records) and objects (each state object's
    base64 under its CID); a text beyond ASCII as it stands."""
    wallet = _wallet_of(_run if run is None else run)
    return json.dumps({"ack": ack, "code": code, "data": data,
                       "esr": {"wallet": wallet, "commits": records, "objects": objects}},
                      separators=(",", ":"), ensure_ascii=False)


def envelope_bytes(ack, code, data, records, objects, run=None):
    """The bytes of the envelope envelope_text writes, as text_bytes writes
    it, counted without writing the objects' text: each member of
    esr.objects is its CID and its base64 quoted, a colon between them, a
    comma between two members."""
    size = len(text_bytes(envelope_text(ack, code, data, records, {}, run)))
    return size + sum(len(cid) + len(b64) + 5 for cid, b64 in objects.items()) + max(0, len(objects) - 1)


def _restamped(run, records):
    """The owned records of `records` restamped with the attested caller, the
    callerUsed the trustedzone requires; whether one carried another."""
    attested = _norm_addr(run.attested())
    tampered = False
    for record in records:
        if not record["owned"]:
            continue
        if _norm_addr(record["callerUsed"]) != attested:
            tampered = True
        record["callerUsed"] = attested or ""
    return tampered


def _sign(run, digest):
    """The EIP-191 personal signature of the digest's 32 bytes by the ESR
    wallet (encode_defunct), 0x and 130 lower-case hex digits."""
    import esr_wallet
    from eth_account import Account
    from eth_account.messages import encode_defunct

    signed = Account.from_key(esr_wallet._derive_wallet_private_key(run.identity_priv)).sign_message(
        encode_defunct(primitive=bytes(digest)))
    return "0x" + bytes(signed.signature).hex()


class StateRegistry:
    """Durable encrypted state for the code of a dApp's backend."""

    def __init__(self):
        _current()

    @property
    def wallet_address(self) -> str:
        """The enclave's on-chain address."""
        return _wallet_address(_current())

    @property
    def enclave_address(self) -> str:
        """Alias of wallet_address: the enclave's own on-chain address, the
        namespace all its state keys live under."""
        return self.wallet_address

    def get_version(self, key: str) -> int:
        """The version the registry answers for `key`; 0 when never
        committed."""
        return _registry_answer(_current(), _key_hash(key))[0]

    def get(self, key: str, default=None):
        """A copy of the decrypted state of `key`, or `default` ({} where
        None) where the key was never committed. A pointer of no CID kind and
        a state object that does not come raise: a state that cannot be read
        is not taken for no state."""
        run = _current()
        state = _state_of(run, _key_hash(key), default)
        if not _can_read(state.acl):
            raise StatePermissionError(
                f"caller {_task_caller or '<anonymous>'} has no read permission "
                f"on state key '{key}' (owner: {state.acl.get('owner')})")
        with _lock:
            _ledger_record(run, key, state.version, state.cid if state.version else None, state.data)
        return _copied(state.data)

    def get_nonce(self, key: str) -> int:
        """The version the run's next save of `key` is made on: the version
        its own last save gave the key, where the registry has shown no other
        order's save of it since, else the version the registry answers. A
        save under the idempotency number n is made where n - 1 is that
        version (session-commits.json idempotency). No state object is read
        for it."""
        run = _current()
        return _state_of(run, _key_hash(key), with_object=False).version

    def commit(self, key: str, mutate, nonce=None):
        """Read-modify-write `key`: `mutate` receives a copy of the current
        state (the data, never the ACL container) and returns the new state,
        which is saved and returned. The current state is the one a read
        gives: mutate is called on it, and where the save's turn finds another
        state of the key (a save of this run made before it, or another
        order's save), mutate is called again on that state, nothing raised
        for it. Write permission is checked against the attested caller; the
        first write that carries a caller claims an unowned key (owner =
        caller). With `nonce` n the save is made where n is the next number
        (StateNonceError otherwise)."""
        def transform(acl, data):
            if not _can_write(acl):
                raise StatePermissionError(
                    f"caller {_task_caller or '<anonymous>'} has no write "
                    f"permission on state key '{key}' (owner: {acl.get('owner')})")
            if acl is None and _task_caller:
                acl = _new_acl(_task_caller)   # first-writer-owns
            _mutating.active = True
            try:
                return acl, mutate(data)
            finally:
                _mutating.active = False

        _acl, new_data = self._commit_transform(key, transform, nonce)
        return new_data

    def _commit_transform(self, key: str, transform, nonce=None):
        """One save of transform(acl, data) -> (new_acl, new_data): the state
        read and transform called on it at the call; then, in the save's
        turn, the state read again, transform called again where it is
        another (its version or its pointer), and the securelock's own
        refusals, each before the save is signed, in the module's order. The
        record is signed over the version and the pointer the save was made
        on and leaves with the step in hand, or at once in a save envelope of
        its own, the call returning once the store took it. A save asked
        inside a mutate on the thread that runs it, and a save once the
        registry is closed, are refused at the call; once the registry
        closes, a save not signed yet is refused as soon as it waits for its
        turn or its read, or once its transform returns."""
        if getattr(_mutating, "active", False):
            raise StateNestedError(NESTED_TEXT)
        run = _current()
        kh = _key_hash(key)
        with _lock:
            _refuse_closed(run)
            ticket = run.tickets
            run.tickets += 1
        try:
            try:
                read = _until_closed(run, lambda: _state_of(run, kh))
                early = (read, transform(read.acl, _copied(read.data)))
            except StatePermissionError as refused:
                if run.closed:
                    raise
                early = refused
            except Exception as error:
                early = error
            with _lock:
                while run.serving != ticket and not run.closed:
                    _changed.wait()
                _refuse_closed(run)
            if isinstance(early, BaseException):
                raise early
            state = _until_closed(run, lambda: _state_of(run, kh))
            read, made = early
            if read.version != state.version or read.cid != state.cid:
                made = transform(state.acl, _copied(state.data))
            return self._sign_and_leave(run, key, kh, state, made, nonce)
        finally:
            with _lock:
                run.pass_turn(ticket)
                _changed.notify_all()

    @staticmethod
    def _sign_and_leave(run, key, kh, state, made, nonce):
        """The refusals of the number, the 257th save, the declared counts
        and the bound, then the record signed and placed in the step in hand
        or sealed in a save envelope of its own, under the lock, after the
        registry's closed state is read once more; then that envelope put
        until the store takes it. From the last wait (the read, the
        transform) to the record's place nothing waits."""
        new_acl, new_data = made
        blob = _encrypt(json.dumps(_wrap(new_acl, new_data, _task_caller if new_acl else None),
                                   separators=(",", ":")).encode("utf-8"))
        cid = unixfs_cid(blob)
        b64 = base64.b64encode(blob).decode("ascii")
        enclave = _wallet_address(run).lower()
        put = None
        with _lock:
            _refuse_closed(run)
            if nonce is not None and not (type(nonce) is int and nonce - 1 == state.version):
                raise StateNonceError(IDEMPOTENCY_TEXT.format(n=nonce, next=state.version + 1))
            if run.made >= MAX_COMMITS_PER_TASK:
                raise StateLimitError(
                    f"this task already made {run.made} state commits -- the per-run limit is "
                    f"{MAX_COMMITS_PER_TASK}. Batch your writes (one commit can update a whole object) or split "
                    f"the work across tasks.")
            first = state.version == 0
            commits, new_keys = run.declared
            if run.made + 1 > commits or (first and run.new_keys + 1 > new_keys):
                raise StateDeclaredError(DECLARED_TEXT.format(
                    n=run.made + 1, m=run.new_keys + (1 if first else 0), c=commits, k=new_keys))
            record = {
                "enclave": enclave,
                "keyHash": "0x" + kh.hex(),
                "cid": cid,
                "expectedVersion": state.version,
                "previous": "" if first else state.cid,
                "signature": SIGNATURE_PLACEHOLDER,
                "callerUsed": _task_caller or "",
                "owned": bool(new_acl),
            }
            step = run.step
            records = (step.records if step else []) + [record]
            objects = dict(step.objects) if step else {}
            objects[cid] = b64
            ack = step.ack if step else (SESSION_SAVE_ACK if run.session else PLAIN_SAVE_ACK)
            if envelope_bytes(ack, 0, "", records, objects, run) > BACK_MAX_BYTES:
                raise StateBoundError(TOO_LARGE_TEXT)
            record["signature"] = _sign(run, commit_digest(
                run.chain_id, run.address, run.order_id, enclave, kh, cid, state.version, record["previous"]))
            version = state.version + 1
            k = run.key(kh)
            k.own = _State(version, cid, new_acl, new_data)
            k.pointers[version] = cid
            run.objects[kh] = (cid, (new_acl, new_data))
            run.made += 1
            if first:
                run.new_keys += 1
            _ledger_record(run, key, version, cid, new_data)
            if step:
                step.records.append(record)
                step.objects[cid] = b64
            else:
                if _restamped(run, [record]):
                    run.tampered = True
                if run.seal_output is not None:
                    put = run.seal_output(envelope_text(ack, 0, "", [record], {cid: b64}, run))
                    run.leaving += 1
        if put is not None:
            try:
                put()
            finally:
                with _lock:
                    run.leaving -= 1
                    _changed.notify_all()
        return new_acl, new_data


def begin_step(ack):
    """The step in hand begins: the saves signed from this call to its
    step_output are the step's and leave in its envelope. `ack` is the input
    object's number."""
    run = _run
    if run is None:
        return
    with _lock:
        run.step = _Step(ack, run.snapshot())


def step_output(ack, code, data, seal):
    """The output that acks `ack`, the step in hand ended with `code` and
    `data`: its envelope, made and sealed by `seal(text)` under the lock, and
    the function seal returns, which puts it. The step's records are
    restamped with the attested caller; a record whose callerUsed was
    another gives the step code 35 over FORGED_CALLER_TEXT. A step that ends
    under 61, or whose envelope with its data would pass BACK_MAX_BYTES,
    hands over the envelope of its ack, code 61 and TOO_LARGE_TEXT with no
    record and no object, and none of its saves counts as made: the run's
    counts, keys and ledger are those before the step. Without a step in
    hand, the envelope of the answer with no record. While the registry is
    open the saves waiting for their turn or in it end first; once it is
    closed the step's records are those signed before it closed. After it
    no step is in hand."""
    run = _run
    with _lock:
        if run is None:
            return seal(envelope_text(ack, int(code), data, [], {}, None))
        while not run.closed and not run.idle():
            _changed.wait()
        step = run.step
        run.step = None
        records = step.records if step else []
        objects = step.objects if step else {}
        if _restamped(run, records):
            code, data = SECURITY_VIOLATION, FORGED_CALLER_TEXT
        if int(code) == CONTENT_TOO_LARGE or envelope_bytes(ack, int(code), data, records, objects, run) > BACK_MAX_BYTES:
            if step:
                run.restore(step.before)
            code, data, records, objects = CONTENT_TOO_LARGE, TOO_LARGE_TEXT, [], {}
        return seal(envelope_text(ack, int(code), data, records, objects, run))


def close_and_drop_step():
    """The transfer control's end of the run's saves, under one hold of the
    lock: the registry is closed for the rest of the run, no save signed
    after it and every save not signed yet refused, and the step in hand is
    dropped, its records leaving with nothing and the run's counts, keys and
    ledger those before it."""
    run = _run
    if run is None:
        return
    with _lock:
        run.closed = True
        if run.step is not None:
            run.restore(run.step.before)
            run.step = None
        _changed.notify_all()


def close_commits():
    """Closes the registry for the rest of the run: no save is signed after
    it, and every save not signed yet is refused."""
    run = _run
    if run is None:
        return
    with _lock:
        run.closed = True
        _changed.notify_all()


def finish():
    """The end of a run's saves, before its result is sealed: on an open
    registry the saves waiting for their turn or in it end first, then the
    registry is closed; then every save envelope is taken by the store. On a
    registry already closed it waits for those puts alone. Answers whether a
    save envelope's record carried another caller than the attested one."""
    run = _run
    if run is None:
        return False
    with _lock:
        while not run.closed and not run.idle():
            _changed.wait()
        run.closed = True
        _changed.notify_all()
        while run.leaving:
            _changed.wait()
        return run.tampered


def _owner_op(key, mutator):
    """Owner-only ACL mutation. An unowned key is claimed first (owner =
    caller), so management on fresh keys works without a prior data
    commit."""
    if _task_caller is None:
        raise StatePermissionError(
            "state management requires an authenticated caller "
            "(the trustedzone supplied none)")
    reg = StateRegistry()

    def transform(acl, data):
        if acl is None:
            acl = _new_acl(_task_caller)
        if _norm_addr(acl.get("owner")) != _task_caller:
            raise StatePermissionError(
                f"caller {_task_caller} is not the owner of state key '{key}' "
                f"(owner: {acl.get('owner')})")
        return mutator(dict(acl)), data

    acl, _data = reg._commit_transform(key, transform)
    return dict(acl)


def esr_grant(key, address, level="read"):
    """Owner-only: grant `address` read or write access to `key`."""
    if level not in ("read", "write"):
        raise ValueError("level must be 'read' or 'write'")
    addr = _norm_addr(address)
    if not addr:
        raise ValueError("a grantee address is required")

    def mut(acl):
        members = {a for a in (_norm_addr(x) for x in (acl.get(level) or [])) if a}
        members.add(addr)
        acl[level] = sorted(members)
        return acl
    return _owner_op(key, mut)


def esr_revoke(key, address, level="read"):
    """Owner-only: revoke `address`'s read or write access to `key`."""
    if level not in ("read", "write"):
        raise ValueError("level must be 'read' or 'write'")
    addr = _norm_addr(address)

    def mut(acl):
        acl[level] = sorted(
            a for a in (_norm_addr(x) for x in (acl.get(level) or []))
            if a and a != addr)
        return acl
    return _owner_op(key, mut)


def esr_set_public_read(key, enabled=True):
    """Owner-only: make `key` readable by any caller (or revert to private)."""
    def mut(acl):
        acl["public_read"] = bool(enabled)
        return acl
    return _owner_op(key, mut)


def esr_transfer(key, new_owner):
    """Owner-only: transfer ownership of `key`. The old owner keeps nothing
    unless separately granted."""
    addr = _norm_addr(new_owner)
    if not addr:
        raise ValueError("a new owner address is required")

    def mut(acl):
        acl["owner"] = addr
        return acl
    return _owner_op(key, mut)


def esr_nonce(key):
    """The version the run's next save of `key` is made on
    (StateRegistry.get_nonce): the idempotency number of that save is this
    and 1."""
    return StateRegistry().get_nonce(key)


def esr_owner(key):
    """The owner address of `key`, or None while unowned. Does not expose the
    state or the grant lists."""
    acl = _state_of(_current(), _key_hash(key)).acl
    return acl.get("owner") if acl else None


def esr_acl(key):
    """Owner-only: the full ACL of `key`."""
    acl = _state_of(_current(), _key_hash(key)).acl
    if acl is None:
        return None
    if _task_caller is None or _norm_addr(acl.get("owner")) != _task_caller:
        raise StatePermissionError(
            f"caller {_task_caller or '<anonymous>'} is not the owner of "
            f"state key '{key}'")
    return dict(acl)
