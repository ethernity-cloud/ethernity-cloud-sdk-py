# esr-counter — Enclave State Registry end-to-end example

A minimal dApp that exercises the whole ESR path: encrypted state written by the
enclave, landed with its order's rows, pointed to on-chain, and read back on
the next run. The road state is saved by is pox-smart-contract-litvm
`spec/session-commits.json`'s.

Use it to verify an ESR deployment, or as the smallest working reference for
using `StateRegistry` in your own backend.

## What it does

```python
from ecld_state import StateRegistry

state = StateRegistry()
state.commit("e2e-counter", lambda s: {**s, "n": s.get("n", 0) + 1})
```

Run `esr_increment` twice: the counter advances and the on-chain version
increments. That is the proof state actually persisted and was read back — not
just that a call returned.

Each save of a plain task is a record the enclave signs, sealed with its
encrypted state object in an output envelope of its own; the trustedzone puts
the object as `state.<cid>.enc` and stages the record in a save row, a row of
the request's purchase, which the PoX lands with the record. `commit` returns
once the store took the envelope, and before the result every save's envelope
is in the store. In a session a save the handler makes while its step is in
hand rides the row that answers the step; a save the program makes outside a
step takes a row of the purchase, and one that finds no row left ends the
order under task code 34. The next run reads the key's pointer with the
registry's `getState` and asks the node for the object by
`state.want.<cid>`.

## Functions

| Function | Touches chain | Purpose |
|---|---|---|
| `esr_selftest()` | no | Wallet derives, encryption round-trips, CID matches a known IPFS vector |
| `esr_address()` | no | The enclave's on-chain identity — the address commits are filed under |
| `esr_read(key)` | no | Read state without writing |
| `esr_increment(key)` | **yes** | Read-modify-write, commits on-chain |

Start with `esr_selftest`. It touches no chain, so if it fails the problem is the
enclave build; if only `esr_increment` fails, the problem is the chain or the
operator (see below).

## Running it

```bash
ecld-build      # bakes ESR_CONTRACT_ADDRESS in; fails if the network has none
ecld-publish
```

The enclave's wallet is never funded: a request declares the state commits and
the new state keys its run makes (the execution's `esr.expectedCommits` and
`esr.expectedNewKeys`, `ecld-run --expected-commits 1 --expected-new-keys 1`
for a counter's first run), their chain fee is fixed at the add and is part of
the request's escrow, and a run that commits more than it declared ends under
task code 34. `.config.json` here leaves `ESR.contract_address` empty:
`ecld-build` takes the state registry of the network's PoX 2.0 itself.

## State is enclave-private

Every function returns plain data because the client **cannot decrypt** the
state: it is encrypted with a key derived from the enclave identity. Anything
the caller should see must be returned explicitly, which is the intended
pattern — the backend's function decides what leaves the enclave. A payload
of this dApp, which keeps saved state, is one call of one of these functions,
as in `esr_increment()`.

A client can still read a key's metadata with the Python runner's
`esr_version(key, enclave_wallet)`, which answers the key's `version`, the CID
of its pointer and its `committed_block`, and wait for a commit to land with
`esr_wait_for_version(key, since_version, enclave_wallet)`.

## Networks

This release holds the state registry of one network, the bloxberg testnet's
(`BLOXBERG_TESTNET`). That registry is the state registry of the bloxberg
testnet's PoX 2.0, and it is the one `ecld-build` takes. On every other
network of this release a project with saved state on ends `ecld-build` and
`ecld-publish` over `This release holds no PoX 2.0 contract of <network>.`
This release holds no mainnet.

## The enclave identity on each network

On the bloxberg testnet the securelock runs in an enclave attested through the
chain's CAS validator set. Its identity key is the one that CAS provisions to
the attested enclave, and the state's keys are made from it. On an `-unsafe`
network an enclave derives its identity from its measurement. No `-unsafe`
network holds a state registry in this release.
