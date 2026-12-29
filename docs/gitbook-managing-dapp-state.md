# Managing dApp State (ESR)

By default a task is stateless: it receives an input, computes, returns a result, and forgets everything. The **Enclave State Registry (ESR)** gives your dApp durable state that persists between tasks — encrypted inside the enclave, stored as an object beside the order, and pointed to on-chain.

The enclave is the only thing that can read it. That is the point: your state is not visible to the node running your task, to other dApps, or to anyone reading the blockchain.

## How state is saved

The road is pox-smart-contract-litvm `spec/session-commits.json`'s:

```
your backend            securelock (SGX)              trustedzone (SGX)          chain
------------            ----------------              -----------------          -----
state.commit(...)  -->  encrypt the state object
                        SIGN a record (key, pointer,
                        version, previous pointer)
                        put it in a sealed envelope:
                        the step's output, or one
                        of its own           -->  vet each record,
                                                      put state.<cid>.enc,
                                                      a row carries
                                                      the records          -->  the PoX lands the row
                                                                                 with its records and
                                                                                 relays each to the
                                                                                 state registry
```

A session's every input is one step: a save its handler makes while the step is in hand leaves in that step's output, and the row that answers the step carries it; a step of more than 16 records takes save rows first, 16 records each, before the row that answers it. Every other save leaves at once in an envelope of its own and lands in a save row of its own, a row of the request's purchase: each save of a plain task, and a save a session's program makes outside a step (in its first run, or by work it left running between two steps); such a save that finds no row of the purchase left ends the order under task code 34. `commit` returns once the store took the save's envelope, and before a result every save's envelope is in the store. Only a **pointer** goes on-chain — the content stays encrypted. Each key has a version that increments on every commit, and a record lands only on the pointer it was made on and for the order it was signed for. A read asks the registry's `getState`; a state object another run saved is asked for by `state.want.<cid>` and read from `state.<cid>.enc` when the node brought it, within 120 s.

## Enabling it

Run `ecld-init` and answer **yes** at the Enclave State Registry step, or add this to `.config.json`:

```json
"ESR": {
  "enabled": true,
  "contract_address": ""
}
```

Leave `contract_address` empty. `ecld-build` takes the state registry of the network's PoX 2.0 itself. The enclave's wallet is never funded.

## What a request declares

A request declares the state commits its run makes and, of them, the first commits of a state key: `esr.expectedCommits` (0 to 256) and `esr.expectedNewKeys` (0 to `esr.expectedCommits`) in the `EXECUTION` block of `.config.json` (`ecld-init` asks for them when ESR is enabled; `ECLD_EXEC_ESR_EXPECTED_COMMITS` and `ECLD_EXEC_ESR_EXPECTED_NEW_KEYS` unattended, `EXEC_ESR_EXPECTED_COMMITS` and `EXEC_ESR_EXPECTED_NEW_KEYS` in `src/.env`, `ecld-run --expected-commits N --expected-new-keys M`). They are the request's `commits` and `newKeys`: the chain fee of the commits and new keys is fixed at the add and is part of the request's escrow, and they size its `relaysPerHour` by `execution-spec.json`'s `relays.rule`, which `ecld-info execution` shows as `relays/hour`. The enclave refuses a run past 256 commits (`MAX_COMMITS_PER_TASK`).

## Using it in your backend

```python
from ecld_state import StateRegistry

def get_profile(user_id):
    return StateRegistry().get(f"profile-{user_id}")

def add_score(user_id, points):
    state = StateRegistry()
    return state.commit(
        f"profile-{user_id}",
        lambda s: {**s, "score": s.get("score", 0) + points},
    )
```

For Nodenithy (JavaScript) the API is the same:

```javascript
const { StateRegistry } = require('./ecld_state');

async function addScore(userId, points) {
  const state = new StateRegistry();
  return state.commit(`profile-${userId}`, (s) => ({
    ...s,
    score: (s.score || 0) + points,
  }));
}
```

### The API

| Call | What it does |
|---|---|
| `get(key)` | Returns the decrypted state, or `{}` if nothing was ever stored |
| `commit(key, mutate)` | Read-modify-write: `mutate` receives the current state and returns the new one |
| `get_version(key)` | The current version number; `0` means never written |
| `wallet_address` | The enclave's on-chain identity — the address commits are recorded under |

`commit` reads the state and calls `mutate` on it before it saves. Where the registry shows that another order saved the key since the run read it, the run's later saves made on its own state of the key are refused, the program gets the registry's state, and a save made on that state lands.

## What a save can end in

The securelock refuses to the program a save past the commits or the new keys the request declared, and a step or a task that does not handle the refusal ends under **`ESR_GAS_LIMIT_EXCEEDED` (34)**; the trustedzone's own count stands behind it. A save that would bring its envelope, its objects and its data, past 8,388,608 bytes ends it under **`CONTENT_TOO_LARGE` (61)**, an idempotency number that is not the next one under **`ESR_NONCE_VIOLATION` (36)** and the 257th save of a run under **`ESR_COMMIT_LIMIT_EXCEEDED` (38)**. A save asked inside the `mutate` of another save, and a save once the run ended, are refused as well and end it under `BASE_EXCEPTION` (4).

`wallet_address` is the on-chain identity your state is filed under, so a frontend reads state and metadata by that address (below).

## A new version starts with empty state

Every `ecld-build` makes a new version of the dApp, a new enclave identity with a state wallet of its own: it starts with empty saved state, and what the version before saved stays readable by that version alone. `ecld-publish` says so before the registration, with the number of keys the version before committed.

## Reading state from your frontend

Your frontend **cannot** decrypt the state — only the enclave can. To show state in your UI, return it from a function:

```python
def get_dashboard():
    state = StateRegistry().get("dashboard")
    return {"score": state.get("score", 0)}   # you choose what is exposed
```

This is deliberate. You decide exactly what leaves the enclave, rather than exposing your whole state to anyone who can read the store.

Your frontend can still observe *metadata* — useful for knowing when a task's changes have landed:

```javascript
// runner: the EthernityCloudRunner of @ethernity-cloud/runner
const { version } = await runner.esrVersion({ key: 'dashboard', enclaveAddress });

// after submitting a task, wait for the state to actually change
await runner.esrWaitForVersion({ key: 'dashboard', sinceVersion: version, enclaveAddress });
```

The Python runner's calls are `esr_version(key, enclave_wallet)` and `esr_wait_for_version(key, since_version, enclave_wallet)`.

## Designing your keys

A key is any string — `keccak256` of it identifies the slot on-chain. Use one key per independent thing so unrelated writes never conflict:

- `profile-<user_id>` — one slot per user
- `game-<match_id>` — one slot per match
- `config` — a single global slot

Everything under one key is read and written together, so avoid putting unrelated data in the same key: two tasks touching different parts of it will contend over the same version. A step that saves more than 16 records can stand in part where a session closes between its rows, so a program that needs all or nothing saves one key.

## The -unsafe networks

{% hint style="danger" %}
On an -unsafe network there is **no enclave attestation**, which means the enclave identity — and therefore its state encryption key — can be reproduced by anyone who runs your published image. Anyone reproducing the identity can read the state saved there.

Treat such state as functional testing only — do **not** store real user data in it.
{% endhint %}

## Troubleshooting

| What you see | What it means |
|---|---|
| `ESR is enabled but no ESR registry is deployed on <network>` | That network has no registry. Build for a supported network. |
| Task returns `CONFIG_ERROR` (32) | The enclave was built without a required value. Re-run `ecld-build`. |
| Task returns `ESR_GAS_LIMIT_EXCEEDED` (34) | The run saved more commits, or more first commits of a key, than the request declared. Declare them (`esr.expectedCommits`, `esr.expectedNewKeys`). |
| Task returns `CONTENT_TOO_LARGE` (61) | A step's envelope would pass 8,388,608 bytes. Save smaller state. |
| `holds a pointer that is not a CID` | A previous version of your code wrote an invalid pointer. |

## A complete example

The SDK ships a working end-to-end example at `examples/esr-counter`. Its `esr_selftest()` function touches no chain, so it is the fastest way to confirm your enclave is built correctly.
