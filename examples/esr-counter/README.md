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

A client can still observe *metadata* (version, `updatedAt`) via `ESRContract`
in either runner, and wait for a commit to land with `waitForVersion`.

## Networks

ESR is deployed on Bloxberg (mainnet and testnet share one chain, so both use
the same registry) and LitVM LiteForge. On a network without a deployment,
`ecld-build` fails rather than sealing an empty address into the image.

## Caveat on testnet

The testnet enclave identity is reproducible by anyone who runs the published
image — there is no attestation. So testnet state is readable by anyone who
reproduces the identity. Treat testnet state as functional testing only, and do
not store real user data in it.
