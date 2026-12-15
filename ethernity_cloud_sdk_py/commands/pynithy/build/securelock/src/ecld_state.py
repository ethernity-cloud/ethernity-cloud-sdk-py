"""Enclave State Registry (ESR) — in-enclave state API.

Gives payload code durable, encrypted state across tasks:

    from ecld_state import StateRegistry

    state = StateRegistry()
    data = state.get("my-key")                    # {} the first time
    state.commit("my-key", lambda s: {**s, "n": s.get("n", 0) + 1})

State is encrypted inside the enclave, stored as an IPFS object, and only a
POINTER (the CID's kind and digest) plus a version goes on-chain. The registry
contract keeps one entry per (enclave, key) with monotonic versions and
optimistic concurrency.

## Why the enclave computes the CID itself

The node is untrusted. If it told the enclave which CID to commit, a malicious
operator could pin the enclave's blob but return the CID of DIFFERENT content;
the enclave would sign that onto the chain, and clients would fetch
attacker-chosen state believing the enclave authored it.

A CID is a hash of the content, so the enclave derives it from the bytes it just
encrypted (CIDv1/raw = base32(0x01 0x55 0x12 0x20 || sha256(content))) and
commits that. The node pins and verifies but never chooses. A hostile node can
refuse to pin or pin something else, yet cannot change what was committed:
substitution is impossible rather than merely detectable.

It also means the enclave never waits on the node — it writes the blob, writes
the CID, commits, and moves on. Pinning is fire-and-forget.

## Encryption

State is encrypted with a key derived from the enclave identity under a SECOND
domain separator (distinct from the ESR wallet's), so the state key cannot
collide with the wallet key. State therefore inherits exactly the identity's
security: on mainnet it is CAS-provisioned and enclave-only; on testnet the
identity is reproducible, so state there is readable by anyone who can reproduce
it. That is the accepted testnet posture — functional testing, not secrecy.

SECURITY: the state encryption key and the wallet key never leave this module.
Only the address and the CID are ever emitted.
"""

import base64
import hashlib
import io
import json
import logging
import os
import time

DOMAIN_SEP_STATE = b"ethernity-cloud/esr-encryption/v1"

# Set by the securelock at startup: the enclave identity key (PEM/DER bytes) and
# the SwiftStream client + bucket the node shares with this enclave.
_identity_priv = None
_swift = None
_bucket = None
_contract_address = None
_web3 = None

# ESR commits do NOT pay their own gas (ESR RELAY-DESIGN.md): the enclave only
# SIGNS each commit (commitFor); the NODE relays it and pays, and does all gas
# accounting because it is the payer. The securelock does no gas math and holds
# no budget -- nothing it could compute about cost would be trusted anyway. It
# just records every signed authorization this order so the node can relay them
# and the trustedzone can independently price + adjudicate the whole set.
_esr_evidence = []              # order-wide ledger of signed authorizations

# Task-scoped ledger of every state key this execution touched, recorded by
# get()/commit(). ecld_result() snapshots it to attach the fresh state to the
# task result, so callers (and the runner's state cache) get current state in
# the same result -- no separate read task needed. Reset per task in configure().
_task_ledger = {}

# Per-task memo of the last idempotency nonce ACCEPTED per key, so a
# get_nonce() right after a commit in the SAME task returns the fresh value
# even though the node's relay (and thus the chain) has not landed yet.
_task_nonces = {}
# Per-task memo of this task's last commit per key, (acl, data, version, cid)
# as the chain shows them once the node's relay lands. A read prefers it while
# the chain still shows an older version, so get() after commit() returns the
# committed state and a second commit to the key builds on the first.
_task_writes = {}
# Per-task memo of the NEXT relay nonce per key hash (hex), so multiple
# commits to the same key within one task sign sequential relay nonces even
# while the node is still relaying the earlier ones.
_task_relay_nonces = {}
# A session step's hold: between begin_step() and stage_step_commits() every
# authorization _send_commit signs is appended here and nothing is written;
# the step's output stages them as session.commit.<n>.<key16>.<relayNonce>.json
# and discard_step_commits() drops them. None while no step is open (a plain
# task, the fence): the authorization is then staged at once.
_held = None
# (_task_ledger, _task_nonces, _task_writes, _task_relay_nonces) as they were
# at begin_step, restored by discard_step_commits().
_held_memos = None
# The resumption points of the keys the fence re-committed, by key-hash hex:
# (acl, data, version, cid) as the chain shows them since the fence landed.
_fence_points = {}


def _ledger_record(key, version, cid, state):
    _task_ledger[key] = {
        "key": key, "version": int(version), "cid": cid, "state": state}


def ledger_snapshot(include_state=True, keys=None):
    """The `esr` attachment for ecld_result: wallet + entries.

    Entries default to every key touched this task; `keys` restricts the
    attachment to those keys and force-reads any of them the task did not
    touch (so a pure fetch task can attach state it never mutated).
    """
    reg = StateRegistry()
    if keys:
        for k in keys:
            if k not in _task_ledger:
                reg.get(k)      # records into the ledger as a side effect
        wanted = list(keys)
    else:
        wanted = list(_task_ledger.keys())
    entries = []
    for k in wanted:
        entry = _task_ledger.get(k)
        if entry is None:
            continue
        entry = dict(entry)
        if not include_state:
            entry.pop("state", None)
        entries.append(entry)
    return {"wallet": reg.wallet_address, "entries": entries}


def ledger_attestation():
    """The ledger this securelock staged, for the securelock to attest inside
    the signed result envelope AFTER restamp_ledger_caller: the enclave's ESR
    wallet plus the signed authorization records (the same objects written to
    esr.authorizations.json). The trustedzone adjudicates from this copy,
    which the node's storage cannot delete, truncate or edit. Never called
    from payload code. wallet is None when the registry was never configured.
    """
    import esr_wallet

    wallet = esr_wallet.derive_wallet_address(_identity_priv) if _identity_priv else None
    return {"wallet": wallet, "commits": [dict(e) for e in _esr_evidence]}


# The authenticated task caller: the wallet that placed the DO request, read
# from the PoX contract by the TRUSTEDZONE and forwarded as the caller of
# task.securelock, which the securelock opens under its suite-2 key before
# configure (spec handover.json task). None cannot claim ownership or touch
# owned state.
_task_caller = None


def task_caller():
    """The verified wallet that submitted this task, or None (see above)."""
    return _task_caller


def configured():
    """True once configure() wired a registry address and a bucket."""
    return bool(_contract_address) and _swift is not None


def _norm_addr(addr):
    return addr.lower() if isinstance(addr, str) else None


# LOCAL TESTING ONLY. In the real enclave the NODE applies commitFor on-chain,
# so this is None and _send_commit merely SIGNS + stages the authorization. The
# local ESR emulator (esr_local.install) sets a callback that applies the commit
# to its in-memory registry, so `ecld-test` can run state-using backends with no
# chain, node, or SGX. Never set in production.
_local_commit_apply = None


def set_local_commit_apply(fn):
    """Install the local commit-apply hook (esr_local only)."""
    global _local_commit_apply
    _local_commit_apply = fn


def restamp_ledger_caller(trusted_caller):
    """Post-payload: re-assert the trusted caller across the ESR ledger.

    Called by the SECURELOCK after the payload returns, with the attested
    caller it captured BEFORE the payload ran (held on the securelock instance,
    which the payload's exec globals never receive). We overwrite `callerUsed`
    (and re-fix `enclave` to the real signer) in every ledger entry with that
    trusted value and RE-STAGE the ledger, so a payload that had forged the
    in-enclave caller cannot leave a false `callerUsed` for the trustedzone.

    Returns True if any entry's callerUsed differed from the trusted caller
    before re-stamping -- i.e. tampering was detected -- so the securelock can
    fail the task locally in addition to the trustedzone catching it.

    Bounds: this runs in the same process the payload subverted; a determined
    payload could also patch THIS function. It is defence in depth, not the
    sound layer -- the trustedzone (a separate enclave) is the authoritative
    judge, and the caller is ALSO bound into each commit's CID (signed).
    """
    if not _esr_evidence:
        return False
    tampered = _restamp(_esr_evidence, trusted_caller)
    try:
        _write_ledger()
    except Exception as e:
        logging.error(f"esr.authorizations.json not restaged: {e}")
    return tampered


def _restamp(records, trusted_caller):
    """Overwrites callerUsed of every owned record with the trusted caller
    and enclave with the signer's address; True when a callerUsed differed."""
    trusted = _norm_addr(trusted_caller)
    tampered = False
    try:
        signer_addr = StateRegistry()._signer().address.lower()
    except Exception:
        signer_addr = None
    for entry in records:
        if not entry.get("owned"):
            continue
        prior = _norm_addr(entry.get("callerUsed"))
        if prior != trusted:
            tampered = True
        entry["callerUsed"] = trusted or ""
        if signer_addr:
            entry["enclave"] = signer_addr
    return tampered


def _put(name, data):
    """Writes `data` to the order's bucket as `name`; raises on a refused put."""
    ok, message = _swift.put_file_content(_bucket, name, "", io.BytesIO(data))
    if not ok:
        raise RuntimeError(f"could not write {name} to the bucket: {message}")


def _records_json(records):
    return json.dumps(records, separators=(",", ":")).encode("utf-8")


def _write_ledger():
    """esr.authorizations.json: the compact JSON array of every staged
    authorization in staging order."""
    _put("esr.authorizations.json", _records_json(_esr_evidence))


def _commit_file_name(auth, prefix):
    return f"{prefix}.{auth['keyHash'][2:18]}.{auth['relayNonce']}.json"


def _stage_commit(auth, prefix="esr.commit"):
    """Appends `auth` to the ledger, rewrites esr.authorizations.json and
    writes the authorization as <prefix>.<key16>.<relayNonce>.json for the
    node to relay; applies it to the local registry when one is installed."""
    _esr_evidence.append(auth)
    _write_ledger()
    _put(_commit_file_name(auth, prefix), _records_json(auth))
    _apply_locally(auth)


def _apply_locally(auth):
    # LOCAL TESTING: with no node to relay commitFor, apply the commit to the
    # local registry now so get()/get_version() reflect it. No-op in the real
    # enclave (hook is None) -- there the node applies it on-chain.
    if _local_commit_apply is not None:
        _local_commit_apply(auth["enclave"], bytes.fromhex(auth["keyHash"][2:]), auth["cid"],
                            int(auth["expectedVersion"]), int(auth["nonce"]))


def begin_step():
    """Opens a session step's hold: the authorizations signed from now on
    are held until stage_step_commits() or dropped by discard_step_commits()."""
    global _held, _held_memos
    _held = []
    _held_memos = (dict(_task_ledger), dict(_task_nonces), dict(_task_writes), dict(_task_relay_nonces))


def stage_step_commits(n, trusted_caller):
    """Stages the held authorizations with session output `n`: restamped with
    the trusted caller as restamp_ledger_caller restamps the ledger, each
    written as session.commit.<n>.<key16>.<relayNonce>.json (the record's
    compact JSON) in signing order, appended to the ledger, which
    esr.authorizations.json is rewritten from, and applied to the local
    registry when one is installed; the hold then reopens for the next
    step. Returns (names, records, tampered); ([], [], False) while no step
    is open."""
    if _held is None:
        return [], [], False
    records = _held
    tampered = _restamp(records, trusted_caller)
    names = []
    for auth in records:
        name = _commit_file_name(auth, f"session.commit.{int(n)}")
        _put(name, _records_json(auth))
        names.append(name)
    _esr_evidence.extend(records)
    begin_step()
    _write_ledger()
    for auth in records:
        _apply_locally(auth)
    return names, [dict(auth) for auth in records], tampered


def flush_held_commits(trusted_caller):
    """A session closing before any output: the held authorizations are
    staged as a plain task's, each as esr.commit.<key16>.<relayNonce>.json
    with the ledger rewritten, and the hold closes. Returns tampered."""
    global _held, _held_memos
    if _held is None:
        return False
    records, _held, _held_memos = _held, None, None
    tampered = _restamp(records, trusted_caller)
    for auth in records:
        _stage_commit(auth)
    return tampered


def discard_step_commits():
    """Drops the held authorizations and restores _task_ledger, _task_nonces,
    _task_writes and _task_relay_nonces to their values at begin_step, so
    the dropped commits leave no trace; the hold stays open."""
    global _held, _task_ledger, _task_nonces, _task_writes, _task_relay_nonces
    if _held is None:
        return
    _held = []
    _task_ledger, _task_nonces, _task_writes, _task_relay_nonces = (dict(m) for m in _held_memos)


def _owner_op(key, mutator):
    """Owner-only ACL mutation. An unowned key is claimed first (owner =
    caller), so management on fresh keys works without a prior data commit.
    Relays like any state write; no contract involvement beyond commitFor."""
    if _task_caller is None:
        raise StatePermissionError(
            "state management requires an authenticated caller "
            "(the trustedzone supplied none)")
    reg = StateRegistry()

    def transform(acl, data, version):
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
    """The last accepted idempotency nonce for `key` (0 if none). See
    StateRegistry.get_nonce / commit(nonce=...)."""
    return StateRegistry().get_nonce(key)


def esr_owner(key):
    """The owner address of `key`, or None while unowned. Does not expose the
    state or the grant lists."""
    acl, _data, _version, _cid = StateRegistry()._read_container(key)
    return acl.get("owner") if acl else None


def esr_acl(key):
    """Owner-only: the full ACL of `key`."""
    reg = StateRegistry()
    acl, _data, _version, _cid = reg._read_container(key)
    if acl is None:
        return None
    if _task_caller is None or _norm_addr(acl.get("owner")) != _task_caller:
        raise StatePermissionError(
            f"caller {_task_caller or '<anonymous>'} is not the owner of "
            f"state key '{key}'")
    return dict(acl)


def configure(identity_priv, swift_stream_service, bucket, contract_address,
              web3=None, caller=None):
    """Wire the registry to the enclave's identity, storage and chain access.

    Called by securelock during startup; payload code never calls this.
    `caller` MUST only ever be the trustedzone-attested DO owner -- never a
    value from the client payload or the node's .env.
    """
    global _identity_priv, _swift, _bucket, _contract_address, _web3, _esr_evidence
    global _task_ledger, _task_nonces, _task_writes, _task_relay_nonces, _task_caller
    global _held, _held_memos, _fence_points
    _identity_priv = identity_priv
    _swift = swift_stream_service
    _bucket = bucket
    _contract_address = contract_address
    _web3 = web3
    _task_ledger = {}
    _task_nonces = {}
    _task_writes = {}
    _task_relay_nonces = {}
    _esr_evidence = []
    _held = None
    _held_memos = None
    _fence_points = {}
    _task_caller = _norm_addr(caller)


"""State container + ACL.

Stored blobs are either legacy (the raw state JSON -- "unowned") or an owned
container:

    {"_ecld_state": 1, "acl": {...}, "data": <the state>}

acl = {"owner": addr, "read": [addr...], "write": [addr...],
       "public_read": bool}. Enforcement happens HERE, inside the enclave,
against the trustedzone-attested caller:

  read   -- owner, read/write members, or public_read; unowned reads freely
            (legacy semantics).
  write  -- owner or write members; an unowned key is writable and is CLAIMED
            (owner = caller) on the first write that carries a caller.
  None-caller (older trustedzone): may read unowned/public state and write
            unowned state (never claiming) -- but can never touch owned state.
"""

_CONTAINER_MARK = "_ecld_state"


class StatePermissionError(RuntimeError):
    """Raised when the task caller lacks permission for a state operation."""


# Per-run cap on state commits: bounds the number of relayed transactions the
# node must track/pay and the size of the adjudicated ledger bound into the
# result transaction. 256 so the on-chain count fits ONE BYTE (bias-1:
# 0x00 = 1 commit ... 0xFF = 256; an all-zero root means no commits at all).
MAX_COMMITS_PER_TASK = 256

# How long a read waits for the node to stage a state object the chain names
# before the task fails, and how often it looks for it: the node writes the
# objects pinned on it within seconds of the order's start and the ones it
# has to fetch from the network as they arrive.
STATE_STAGE_WAIT_SECONDS = 120
STATE_STAGE_POLL_SECONDS = 2

# The fence (RESERVATION-DESIGN.md section 2): keysOf is paged by
# ENTRIES_PAGE keys; StateCommitted logs are read in ranges of at most
# LOG_RANGE_BLOCKS blocks, inclusive (the LitVM LiteForge RPC hosted by Zeeve
# refuses a wider eth_getLogs range: "eth_getLogs range exceeds 3000 blocks;
# split the range"); a re-commit is looked for every FENCE_POLL_SECONDS and
# re-signed on a landing that moved the key, for FENCE_LANDING_WAIT_SECONDS
# per key.
ENTRIES_PAGE = 500
LOG_RANGE_BLOCKS = 3000
FENCE_POLL_SECONDS = 2
FENCE_LANDING_WAIT_SECONDS = 120


class StateLimitError(RuntimeError):
    """Raised when a task tries to make more than MAX_COMMITS_PER_TASK state
    commits. The over-limit commit is NOT applied; earlier commits stand."""


class StateNonceError(RuntimeError):
    """Raised when a commit's idempotency nonce is out of sequence.

    The dApp supplied `nonce=` on commit() and that nonce is not exactly the
    last accepted nonce for the key + 1 -- i.e. this is a duplicate, stale, or
    skipped-ahead submission. The state was NOT changed."""


def _unwrap(stored):
    """(acl, data) from a stored blob; legacy blobs carry no acl.

    `committedBy` (the caller that authored the commit) is metadata, not part
    of get()'s returned data -- it is dropped here on read.
    """
    if isinstance(stored, dict) and stored.get(_CONTAINER_MARK) == 1:
        return (stored.get("acl") or None), stored.get("data")
    return None, stored


def _wrap(acl, data, committed_by=None, nonce=None):
    """Stored container. For owned state, bind the authoring caller
    (`committedBy`) INTO the blob, so it lands in the CID -- which is the field
    the securelock signs. That makes the caller cryptographically bound to the
    commit, not merely a re-stampable sidecar. Unowned state keeps the bare
    shape (no ACL, no binding) -- unless a nonce must be carried, which forces
    the container shape.

    `nonce` is a REPORTING COPY of the registry's stored idempotency nonce as
    of this commit. The on-chain value (getNonce) is always the primary; the
    blob copy exists so the signed CID cryptographically commits to the nonce
    the enclave intended, and reads verify the two match (_read_container)."""
    if acl is None and nonce is None:
        return data
    container = {_CONTAINER_MARK: 1, "acl": acl, "data": data}
    if committed_by:
        container["committedBy"] = committed_by
    if nonce is not None:
        container["nonce"] = int(nonce)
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
    """AES key for state, derived under its own domain separator.

    A separate separator from the wallet's means the two keys are provably
    unrelated: compromising one does not yield the other.
    """
    if not _identity_priv:
        raise RuntimeError("StateRegistry is not configured (no enclave identity)")
    material = _identity_priv if isinstance(_identity_priv, bytes) else str(_identity_priv).encode()
    return _keccak256(DOMAIN_SEP_STATE + material)


# A state object is stored as the node's Kubo stores it with `add
# --cid-version=1 --raw-leaves` and its default chunker: in raw sha256 blocks
# of BLOCK_SIZE bytes (the last one shorter), a single block as it is, several
# under a balanced UnixFS tree of at most LINKS_PER_NODE blocks per node.
# unixfs_cid() computes the resulting CID from the bytes, so the enclave
# commits a CID it derived itself rather than one a node handed it, and the
# node stores the object under that CID (mvp-pox-node utils.py unixfs_cid).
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


# AES-GCM nonce length, pinned explicitly. PyCryptodome defaults to 16 bytes
# while 12 is the more common convention -- relying on the default would make the
# blob layout depend on the library version, so encrypt and decrypt must agree
# on a fixed value here.
_NONCE_LEN = 12
_TAG_LEN = 16


def _encrypt(plaintext: bytes) -> bytes:
    """AES-256-GCM under the state key.

    Layout: nonce(_NONCE_LEN) || tag(_TAG_LEN) || ciphertext
    """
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


class StateRegistry:
    """Durable encrypted state for enclave payload code."""

    def __init__(self):
        if not _contract_address:
            raise RuntimeError(
                "ESR is not enabled for this enclave. Enable it in .config.json "
                "(or ECLD_ESR_ENABLE) and rebuild, so the registry address is "
                "baked into the image."
            )
        self._priv = None

    # -- identity -------------------------------------------------------

    @property
    def wallet_address(self) -> str:
        """The enclave's on-chain address — safe to publish and to fund."""
        import esr_wallet

        return esr_wallet.derive_wallet_address(_identity_priv)

    @property
    def enclave_address(self) -> str:
        """Alias of wallet_address — the ENCLAVE's own on-chain address (its
        identity, and the namespace all its state keys live under). Preferred
        name in new code; wallet_address remains for compatibility."""
        return self.wallet_address

    def _signer(self):
        """eth_account signer for the ESR wallet. Never leaves this class."""
        if self._priv is None:
            import esr_wallet

            self._priv = esr_wallet._derive_wallet_private_key(_identity_priv)
        from eth_account import Account

        return Account.from_key(self._priv)

    # -- reads ----------------------------------------------------------

    def get_version(self, key: str) -> int:
        """Current on-chain version for `key`; 0 when never committed."""
        contract = self._contract()
        return int(contract.functions.getVersion(self.wallet_address, _key_hash(key)).call())

    def get(self, key: str, default=None):
        """Decrypted state for `key`, or `default` ({} if unset) when absent.

        Reads the CID from the chain, fetches the object, decrypts it. A CID the
        enclave cannot fetch (nothing pinned it yet, or the node is offline)
        raises rather than silently returning empty state — treating "cannot
        read" as "no state" would let a commit overwrite good data.
        """
        if default is None:
            default = {}
        acl, data, version, cid = self._read_container(key, default)
        if not _can_read(acl):
            raise StatePermissionError(
                f"caller {_task_caller or '<anonymous>'} has no read permission "
                f"on state key '{key}' (owner: {acl.get('owner')})")
        if version:
            _ledger_record(key, version, cid, data)
        else:
            _ledger_record(key, 0, None, data)
        return data

    def _read_container(self, key: str, default=None, block_identifier=None):
        """(acl, data, version, cid) for `key`; NO permission check here.
        `block_identifier` pins the chain reads to a block; the chain head
        when None."""
        if default is None:
            default = {}
        contract = self._contract()
        kh = _key_hash(key)
        kind, digest, version, _committed_block = contract.functions.getState(
            self.wallet_address, kh).call(block_identifier=block_identifier)
        own = _task_writes.get(key)
        if own is not None and own[2] > int(version or 0):
            return own
        fenced = _fence_points.get(kh.hex())
        if fenced is not None and fenced[2] >= int(version or 0):
            return fenced
        if not version or not kind:
            return None, default, 0, None
        try:
            cid = pointer_cid(int(kind), digest)
        except ValueError as refused:
            # Fail loudly rather than returning `default`: treating a broken
            # pointer as "no state" would let the next commit overwrite state
            # that may still be recoverable.
            raise RuntimeError(f"ESR entry for '{key}' holds no pointer of a CID ({refused})") from None
        blob = self._fetch(key, cid)
        stored = json.loads(_decrypt(blob).decode("utf-8"))
        acl, data = _unwrap(stored)
        if isinstance(stored, dict) and stored.get(_CONTAINER_MARK) == 1                 and "nonce" in stored:
            # The blob carries a REPORTING COPY of the idempotency nonce; the
            # chain is primary. Both were written by the same commit (the CID
            # the chain points at IS this blob), so they must agree -- a
            # mismatch means the registry entry and the state object have been
            # tampered with or torn apart. Compare against the RAW chain value
            # (not the task memo): the blob we fetched is the chain's cid.
            chain_nonce = int(contract.functions.getNonce(
                self.wallet_address, kh).call(block_identifier=block_identifier))
            blob_nonce = int(stored.get("nonce") or 0)
            if blob_nonce != chain_nonce:
                raise RuntimeError(
                    f"ESR nonce mismatch for '{key}': the state object reports "
                    f"nonce {blob_nonce} but the registry records {chain_nonce} "
                    f"-- refusing to use this state")
        return acl, data, int(version), cid

    # -- writes ---------------------------------------------------------

    def commit(self, key: str, mutate, attempts: int = 3, nonce=None):
        """Read-modify-write `key` under optimistic concurrency.

        `mutate` receives the current state (the DATA, never the ACL
        container) and returns the new state. Write permission is enforced
        against the trustedzone-attested caller; the first write that carries
        a caller CLAIMS an unowned key (owner = caller).

        `nonce` (optional int): the per-key sequence advances by exactly 1 on
        EVERY commit (1, 2, 3, ... -- no gaps, no reuse; see get_nonce).

        - Omitted: the SDK takes the next value in sequence automatically.
          The commit always succeeds (subject to permissions/versioning) but
          carries NO exactly-once guarantee -- a resubmitted task simply
          picks a fresh number.
        - Explicit: it must be EXACTLY the last accepted nonce + 1, pinned by
          the CLIENT before submitting (read it with a free eth_call and pass
          +1). Anything else raises StateNonceError (task code 36) and the
          state is NOT changed -- so a resubmitted task cannot apply the same
          commit twice.

        Returns the new state.
        """
        def transform(acl, data, version):
            if not _can_write(acl):
                raise StatePermissionError(
                    f"caller {_task_caller or '<anonymous>'} has no write "
                    f"permission on state key '{key}' (owner: {acl.get('owner')})")
            if acl is None and _task_caller:
                acl = _new_acl(_task_caller)   # first-writer-owns
            return acl, mutate(data)

        _acl, new_data = self._commit_transform(key, transform, attempts,
                                                nonce=nonce)
        return new_data

    def get_nonce(self, key: str) -> int:
        """The last accepted idempotency nonce for `key` (0 if none was ever
        used). A dApp that wants duplicate suppression reads this and passes
        get_nonce(key) + 1 to commit() -- the contract accepts EXACTLY the
        next value in sequence, nothing else.

        The nonce is PUBLIC data: the registry records it on-chain next to the
        version, and anyone can read it with a free eth_call (getNonce) -- so
        no read-ACL applies here, and web3 clients see the same value via the
        runner's esrNonce.

        Reads the chain (authoritative, post-relay), merged with this task's
        own accepted commits so `commit(nonce=N); get_nonce()` returns N even
        before the node's relay lands."""
        contract = self._contract()
        chain = int(contract.functions.getNonce(
            self.wallet_address, _key_hash(key)).call())
        return max(chain, int(_task_nonces.get(key, 0)))

    def _commit_transform(self, key: str, transform, attempts: int = 3,
                          nonce=None):
        """Optimistic-concurrency commit of transform(acl, data, version).

        `transform` returns (new_acl, new_data); the stored blob is the
        wrapped container (or the bare data while unowned). If another commit
        lands in between, the contract rejects ours (VersionMismatch) and we
        re-read and retry, so concurrent tasks cannot silently lose updates.
        The nonce check re-runs on every retry against the freshly read state,
        so a racing commit that consumed the same nonce fails this one.
        """
        made = len(_esr_evidence) + len(_held or [])
        if made >= MAX_COMMITS_PER_TASK:
            raise StateLimitError(
                f"this task already made {made} state commits -- "
                f"the per-run limit is {MAX_COMMITS_PER_TASK}. Batch your "
                f"writes (one commit can update a whole object) or split the "
                f"work across tasks.")
        last_error = None
        for _attempt in range(attempts):
            acl, data, current_version, _cid = self._read_container(key)
            if nonce is not None:
                # Pre-check against the freshest visible nonce (chain merged
                # with this task's own accepted commits) so a duplicate fails
                # in-enclave with task code 36 instead of as a failed relay.
                # The contract re-enforces the same rule on-chain either way.
                final_nonce = int(nonce)
                if final_nonce == 0:
                    raise StateNonceError(
                        f"nonce=0 is reserved for 'not set' (the registry "
                        f"then assigns the next value itself) -- omit the "
                        f"nonce on commit('{key}', ...) instead of passing 0. "
                        f"Pinned nonces start at 1: use get_nonce() + 1.")
                stored_nonce = self.get_nonce(key)
                if final_nonce != stored_nonce + 1:
                    raise StateNonceError(
                        f"nonce {final_nonce} is out of sequence for state "
                        f"key '{key}' (last accepted: {stored_nonce}, "
                        f"expected: {stored_nonce + 1}); commit suppressed, "
                        f"state unchanged")
            else:
                # No explicit nonce: the CONTRACT assigns the next value in
                # sequence itself (wire nonce 0 = "omitted"); this predicted
                # value feeds the blob's reporting copy and the task memo.
                # The sequence advances on EVERY commit; only an EXPLICIT
                # nonce carries the exactly-once guarantee (an omitted one is
                # auto-assigned a fresh number, so it cannot deduplicate --
                # by design).
                final_nonce = self.get_nonce(key) + 1
            new_acl, new_data = transform(acl, data, current_version)
            # The blob carries a REPORTING COPY of the nonce the registry will
            # store for this key after this commit. Chain stays primary;
            # reads verify the two match.
            # Bind the authoring caller into the blob (hence the CID/signature)
            # for owned state.
            stored = _wrap(new_acl, new_data,
                           committed_by=_task_caller if new_acl else None,
                           nonce=final_nonce)

            blob = _encrypt(json.dumps(stored, separators=(",", ":")).encode("utf-8"))
            # Compute the CID from OUR bytes -- never accept one from the node.
            cid = unixfs_cid(blob)

            # Hand the blob and the CID to the node for pinning. It verifies the
            # CID matches; it does not get to choose it. Fire-and-forget: the
            # commit below does not wait for pinning to finish.
            self._publish(key, blob, cid)

            try:
                owner_addr = _norm_addr(new_acl.get("owner")) if new_acl else None
                # Wire value: the pinned nonce, or 0 = "omitted" -- the
                # contract then assigns the next value atomically on-chain.
                self._send_commit(_key_hash(key), cid, current_version,
                                  owner_addr=owner_addr,
                                  nonce=(int(nonce) if nonce is not None else 0))
                # Record the POST-commit values: this is what the chain will
                # show once the node's relay lands (version increments by one).
                # The ledger records the DATA -- the ACL never leaves in results.
                _ledger_record(key, current_version + 1, cid, new_data)
                _task_nonces[key] = final_nonce
                _task_writes[key] = (new_acl, new_data, current_version + 1, cid)
                return new_acl, new_data
            except Exception as e:
                # A version race means someone else committed first: re-read and
                # rebuild on top of their state rather than clobbering it.
                if "VersionMismatch" in str(e) or "version" in str(e).lower():
                    last_error = e
                    continue
                raise
        raise RuntimeError(f"ESR commit failed after {attempts} attempts: {last_error}")

    # -- plumbing -------------------------------------------------------

    def _contract(self):
        if _web3 is None:
            raise RuntimeError("StateRegistry has no web3 provider")
        abi_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "esr.abi")
        with open(abi_path) as f:
            abi = f.read()
        return _web3.eth.contract(
            address=_web3.to_checksum_address(_contract_address), abi=abi)

    def _publish(self, key: str, blob: bytes, cid: str):
        """Drop the blob + our CID in the bucket for the node to pin.

        The node pins every state.<name>.enc whose state.<name>.cid names its
        bytes' CID; a refused put raises.
        """
        _put(f"state.{key}.enc", blob)
        _put(f"state.{key}.cid", cid.encode("utf-8"))

    def _fetch_cid(self, cid: str) -> bytes:
        """The state object `cid`, from state.<cid>.enc as the node stages it,
        checked against the CID; looked for every STATE_STAGE_POLL_SECONDS
        for up to STATE_STAGE_WAIT_SECONDS."""
        deadline = time.monotonic() + STATE_STAGE_WAIT_SECONDS
        while True:
            ok, data = _swift.get_file_content_bytes(_bucket, f"state.{cid}.enc")
            if ok and data:
                if unixfs_cid(data) == cid:
                    return data
                raise RuntimeError(
                    f"State object state.{cid}.enc does not match its CID -- refusing to use it")
            if time.monotonic() >= deadline:
                raise RuntimeError(
                    f"Could not read state object {cid}: not staged within "
                    f"{STATE_STAGE_WAIT_SECONDS} s")
            time.sleep(STATE_STAGE_POLL_SECONDS)

    def _fetch(self, key: str, cid: str) -> bytes:
        """Read a state object back, verifying it against the on-chain CID.

        The enclave cannot reach IPFS (the Kubo API binds loopback on the host),
        so the node stages the object in the bucket. That makes the node the
        delivery path -- but not a trusted one: the content is checked against
        the CID the chain records, so a substituted or corrupted blob is
        rejected rather than decrypted and returned as state.

        The node stages it as state.<cid>.enc, within seconds of the order's
        start when the object is pinned on it and as it arrives when it has
        to fetch it from the network, so the object is looked for every
        STATE_STAGE_POLL_SECONDS for up to STATE_STAGE_WAIT_SECONDS.
        state.<key>.enc is the last blob a commit of this key published,
        which matches only while no later commit was published; one that
        does not match is passed over.
        """
        deadline = time.monotonic() + STATE_STAGE_WAIT_SECONDS
        while True:
            mismatched = []
            for name in (f"state.{cid}.enc", f"state.{key}.enc"):
                ok, data = _swift.get_file_content_bytes(_bucket, name)
                if ok and data:
                    if unixfs_cid(data) == cid:
                        return data
                    mismatched.append(name)
            if time.monotonic() >= deadline:
                break
            time.sleep(STATE_STAGE_POLL_SECONDS)
        if mismatched:
            raise RuntimeError(
                f"State object {' and '.join(mismatched)} does not match the "
                f"committed CID {cid} -- refusing to use it")
        raise RuntimeError(
            f"Could not read state object for '{key}' ({cid}): not staged "
            f"within {STATE_STAGE_WAIT_SECONDS} s")

    def _send_commit(self, key_hash: bytes, cid: str, expected_version: int,
                     owner_addr: str = None, nonce: int = 0):
        """Authorize a commit for the NODE to relay and pay (commitFor).

        The enclave never pays gas and does NO gas math: it just SIGNS the
        commit (bound to enclave, key, cid, version, relay nonce, chain,
        contract) and stages the signed authorization for the node. The NODE
        prices the gas (it is paying, and knows live fees) and enforces the
        per-order budget; the TRUSTEDZONE independently re-prices and adjudicates
        as the attested check on the node. Cost is not the securelock's concern
        and nothing it could write about cost would be trusted anyway.

        Outside a session step two artifacts are staged at once, both carrying
        only signature-bound fields:
          - esr.commit.<key16>.<relayNonce>.json -- the single authorization
            for the node to relay; per (enclave, key) the relay nonces are
            strictly sequential, and different keys relay independently;
          - esr.authorizations.json  -- the append-only ledger of EVERY commit
            this order, which the trustedzone adjudicates over so no commit can
            escape the cumulative gas accounting by never being seen.
        Inside a step (begin_step) the authorization is held for the step's
        output, which stages it as session.commit.<n>.<key16>.<relayNonce>.json.
        """
        # Relay nonce is PER (enclave, key): same-key commits are strictly
        # serialized network-wide, different keys relay in parallel. Merge the
        # chain value with this task's own staged commits so a second commit
        # to the same key in ONE task signs the next number even before (or
        # while) the node relays the first.
        kh_hex = key_hash.hex()
        chain_rn = int(self._contract().functions.relayNonce(
            self._signer().address, key_hash).call())
        relay_nonce = max(chain_rn, int(_task_relay_nonces.get(kh_hex, 0)))
        auth = self._sign_commit(key_hash, cid, expected_version, relay_nonce,
                                 int(nonce or 0), owner_addr)
        if _held is not None:
            _held.append(auth)
        else:
            _stage_commit(auth)
        _task_relay_nonces[kh_hex] = relay_nonce + 1
        return {"relayed": _held is None, "relayNonce": relay_nonce}

    def _sign_commit(self, key_hash: bytes, cid: str, expected_version: int,
                     relay_nonce: int, nonce: int, owner_addr: str = None):
        """The signed authorization record of one commitFor: the nine fields
        of session-commits.json, the addresses lower-case."""
        contract = self._contract()
        acct = self._signer()
        enclave = acct.address
        # The idempotency nonce is SIGNATURE-BOUND (part of the digest): the
        # relaying node can only broadcast, or not, exactly what was signed --
        # it cannot alter the nonce the registry will record. 0 = no guard,
        # preserve the stored value. NOTE: the recorded nonce is PUBLIC on-chain.
        # The CID enters the digest as its pointer (kind, digest), as the
        # registry holds it (spec/session-commits.json record.digestRule).
        kind, cid_digest = cid_pointer(cid)
        digest = contract.functions.commitDigest(
            enclave, key_hash, kind, cid_digest, expected_version, relay_nonce, int(nonce)).call()

        from eth_account.messages import encode_defunct
        signature = acct.sign_message(encode_defunct(digest)).signature

        return {
            "enclave": enclave.lower(),
            "keyHash": "0x" + key_hash.hex(),
            "cid": cid,
            "expectedVersion": int(expected_version),
            "relayNonce": int(relay_nonce),
            "nonce": int(nonce),
            "signature": "0x" + signature.hex(),
            # IMPERSONATION GUARD (see the trustedzone's re-adjudication):
            # `callerUsed` is the caller this commit ran under; `owned` marks a
            # commit to an owned key. The trustedzone requires callerUsed to
            # equal the DO owner it reads from the PoX contract, so a payload
            # that forged the in-enclave caller to IMPERSONATE another user is
            # rejected outside the payload's process. It does NOT (and cannot,
            # without reading the encrypted ACL) verify that this caller was a
            # permitted writer of the key -- that stays an in-enclave check on
            # honest payload code. Unowned commits carry no constraint.
            "callerUsed": _task_caller or "",
            "owned": bool(owner_addr),
        }

    # -- the fence ------------------------------------------------------

    def _logs(self, key_hash, from_block, to_block):
        """The identity's StateCommitted logs of `key_hash` (every key when
        None) in [from_block, to_block], read in ranges of LOG_RANGE_BLOCKS."""
        event = self._contract().events.StateCommitted
        filters = {"enclave": self.wallet_address}
        if key_hash is not None:
            filters["key"] = key_hash
        logs = []
        lo = from_block
        while lo <= to_block:
            hi = min(lo + LOG_RANGE_BLOCKS - 1, to_block)
            logs.extend(event.get_logs(argument_filters=filters, from_block=lo, to_block=hi))
            lo = hi + 1
        return logs

    def _keys(self):
        """The key hashes of the identity's entries, from keysOf."""
        contract = self._contract()
        keys, start = [], 0
        while True:
            page, total = contract.functions.keysOf(self.wallet_address, start, ENTRIES_PAGE).call()
            keys.extend(page)
            start += ENTRIES_PAGE
            if start >= int(total) or not page:
                return keys

    def _log_at_bound(self, key_hash, bound, head):
        """The key's last StateCommitted at or before `bound`, or None when
        its first commit landed after the bound. The version at the bound is
        the lowest version logged after it minus one (the current version
        when nothing landed after it); the walk back from the bound stops at
        that version's log."""
        after = self._logs(key_hash, bound + 1, head)
        if after:
            wanted = min(int(log.args.version) for log in after) - 1
        else:
            wanted = int(self._contract().functions.getVersion(self.wallet_address, key_hash).call())
        if wanted == 0:
            return None
        hi = bound
        while hi >= 0:
            lo = max(0, hi - LOG_RANGE_BLOCKS + 1)
            for log in self._logs(key_hash, lo, hi):
                if int(log.args.version) == wanted:
                    return log
            hi = lo - 1
        return None

    def fence(self, bound: int):
        """Re-commits, at its state as of block `bound`, every key of the
        identity the task caller may write as of the bound (its container's
        ACL names the caller as owner or write member): the data and ACL of
        the key's last StateCommitted at or before the bound, re-wrapped with
        nonce getNonce + 1 as a new CID the node pins, signed on the key's
        current version and relay nonce and staged at once as
        esr.commit.<key16>.<relayNonce>.json, whether or not a step is open
        and outside the order ledger (esr.authorizations.json holds the
        steps' records); re-signed on fresh values whenever a landing moved
        the key until a StateCommitted with the fence's CID lands. The
        re-committed keys then read from the fence's state. Returns the
        fence's ledger: the landing record of each key re-committed."""
        if _task_caller is None:
            return []
        contract = self._contract()
        head = int(_web3.eth.block_number)
        ledger = []
        for kh in self._keys():
            log = self._log_at_bound(kh, int(bound), head)
            if log is None:
                continue
            stored = json.loads(_decrypt(self._fetch_cid(
                pointer_cid(int(log.args.kind), log.args.digest))).decode("utf-8"))
            acl, data = _unwrap(stored)
            if acl is None or (_task_caller != _norm_addr(acl.get("owner"))
                               and _task_caller not in _acl_members(acl, "write")):
                continue
            ledger.append(self._fence_key(contract, kh, acl, data, head))
        return ledger

    def _fence_key(self, contract, key_hash, acl, data, since_block):
        kh_hex = key_hash.hex()
        wallet = self.wallet_address
        deadline = time.monotonic() + FENCE_LANDING_WAIT_SECONDS
        record = None
        while True:
            if record is None:
                version = int(contract.functions.getVersion(wallet, key_hash).call())
                relay_nonce = int(contract.functions.relayNonce(wallet, key_hash).call())
                nonce = int(contract.functions.getNonce(wallet, key_hash).call()) + 1
                stored = _wrap(acl, data, committed_by=_task_caller, nonce=nonce)
                blob = _encrypt(json.dumps(stored, separators=(",", ":")).encode("utf-8"))
                cid = unixfs_cid(blob)
                _put(f"state.fence.{kh_hex[:16]}.enc", blob)
                _put(f"state.fence.{kh_hex[:16]}.cid", cid.encode("utf-8"))
                record = self._sign_commit(key_hash, cid, version, relay_nonce, nonce,
                                           _norm_addr(acl.get("owner")))
                _put(_commit_file_name(record, "esr.commit"), _records_json(record))
                _task_relay_nonces[kh_hex] = relay_nonce + 1
                _apply_locally(record)
            landed = [log for log in self._logs(key_hash, since_block + 1, int(_web3.eth.block_number))
                      if int(log.args.version) > version]
            if any((int(log.args.kind), bytes(log.args.digest)) == cid_pointer(cid) for log in landed):
                _fence_points[kh_hex] = (acl, data, version + 1, cid)
                return record
            if landed:
                record = None
            elif time.monotonic() >= deadline:
                raise RuntimeError(
                    f"fence: the re-commit of key {kh_hex[:16]} did not land within "
                    f"{FENCE_LANDING_WAIT_SECONDS} s")
            else:
                time.sleep(FENCE_POLL_SECONDS)
