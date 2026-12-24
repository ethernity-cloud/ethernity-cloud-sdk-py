# dApp payload naming: the `ecld` handle

A payload names the SDK's calls through one namespaced handle, **`ecld`**,
that reads like a contract object, beside the triple-underscore names
`___etny_result___`, `___etny_data_set___` and `___etny_on_input___`.

On a dApp without saved state a payload is a script, and its globals hold the
handle and the triple-underscore names:

```js
// JavaScript
ecld.result(value)          // end the task with a result
ecld.input                  // the request payload
ecld.caller                 // the data owner's wallet (msg.sender-style)
ecld.onInput = (data) => …  // interactive-session input handler
ecld.state.get(k) / .commit(k, v) / .grant(…)   // ESR state (ESR builds)
ecld.fetch('k1', 'k2')      // standard state-fetch task body
```

```python
# Python
ecld.result(value)
ecld.input
ecld.caller
ecld.on_input = handler     # a function the script defines
ecld.state                  # None: the securelock configures no state module
ecld.fetch('k1', 'k2')
```

On a dApp with saved state the Python securelock takes a payload of one call
or, on a session, one assignment (README "Test"), whose names stand in these
places alone:

```python
# Python, a dApp with saved state
hello("World")                   # a function of src/serverless/backend.py
ecld.result(hello("World"))      # a result function over one call
___etny_result___(ecld.input)    # the input as an argument
ecld.fetch('k1', 'k2')           # the fetch
esr_owner('k')                   # a read call: task_caller, esr_owner, esr_acl, esr_nonce
ecld.on_input = handler          # a session: a function of the backend as its handler
```

Of the handle such a payload uses `ecld.result` and `ecld.fetch` as callees,
`ecld.input` as an argument and, on a session, `ecld.on_input` as the left
side of its one assignment, whose right side names a function of the
backend; `___etny_result___`, `___etny_data_set___` and `___etny_on_input___`
stand in the same places. A handler is not written into such a payload, and
`ecld.caller` and `ecld.state.*` are no part of it: the backend's code reaches
the state through `StateRegistry` of `ecld_state` and the caller through
`task_caller`.

## Mapping

| Legacy name | New name (JS) | New name (Python) | Meaning |
|---|---|---|---|
| `___etny_result___(x)` | `ecld.result(x)` | `ecld.result(x)` | return the task result |
| `___etny_data_set___` | `ecld.input` | `ecld.input` | the request payload |
| `___etny_on_input___` | `ecld.onInput` | `ecld.on_input` | session input handler |
| `task_caller()` / `taskCaller()` | `ecld.caller` | `ecld.caller` | verified submitter wallet |
| `StateRegistry()` / `esr_*` | `ecld.state.*` | `ecld.state.*` | ESR state + ACL |
| `esr_fetch()` / `esrFetch()` | `ecld.fetch(…)` | `ecld.fetch(…)` | state-fetch task |

The table's rows are the names of a script. On a dApp with saved state the
rows of `ecld.caller` and `ecld.state.*` name nothing a payload writes (the
backend's code calls `task_caller` and `StateRegistry`), and the rows of
`___etny_on_input___` and `ecld.on_input` name the left side of a session's
one assignment.

`ecld.caller` is a **live** accessor: it reads the trustedzone-attested
submitter at access time, so it is correct inside a long-lived session handler
as well as in a one-shot task. It is `None` where the state module is not
configured (in the Python securelock, on a start that names no state
registry).

## Compatibility

On a dApp without saved state the handle stands *alongside*
`___etny_result___`, `___etny_data_set___` and `___etny_on_input___`, not in
place of them, and a payload runs as a script. Precedence for the session
handler: if a script sets **both** `ecld.onInput` (`ecld.on_input`) and the
legacy `___etny_on_input___`, the namespaced name wins.

On a dApp with saved state the Python securelock takes the one call or the
one assignment above: a script, a function written into the payload and a
call of `esr_grant`, `esr_revoke`, `esr_set_public_read` or `esr_transfer` end
with task code 5 over `PAYLOAD_NOT_DEFINED: the payload is not one call of a
backend function with literal arguments`. `ecld-build` prints the functions
of the backend such a payload can call.

There is no removal date for the triple-underscore names. They are documented
as aliases; the examples, the developer guide and the build lint use the
`ecld.*` form.

## Where the names are read

- **securelock exec** (`etny_exec.py` / `etny_exec.js`): on a dApp without
  saved state it builds the `ecld` handle in the payload scope and sets
  `ecld.input` per run; in `etny_exec.py`, on a dApp with saved state, it
  holds the payload to the form of `payload_form.py`, makes its one call with
  the values the payload's tree gives, and sets a session's handler slot.
- **session exec** resolves the handler from `ecld.onInput` (JS) /
  `ecld.on_input` (Python) or the legacy name.
- **trustedzone** `SESSION_HANDLER_NOT_DEFINED` (on-chain code-5 error row)
  names `ecld.onInput` first, legacy second.
- **build lint** treats `ecld.input` as a taint source for
  `eval`/`exec`/`compile`, exactly like `___etny_data_set___`.

## The execution object's names

The execution object (pox-smart-contract-litvm `spec/execution-spec.json`, shared with the
runners and the JS SDK) has one spelling per surface, in schema order:

| Key | `.config.json` (`EXECUTION` block) | `src/.env` (exported by `ecld-publish`) | `ecld-init` env | `ecld-run` flag |
|---|---|---|---|---|
| mode | `mode` | `EXEC_MODE` | `ECLD_EXEC_MODE` | `--mode` |
| duration | `durationHours` | `EXEC_DURATION_HOURS` | `ECLD_EXEC_DURATION_HOURS` | `--duration-hours` (`--duration`) |
| parallelism | `parallelism` | `EXEC_PARALLELISM` | `ECLD_EXEC_PARALLELISM` | `--parallelism` |
| node cap (GFLOPS) | `maxGflops` | `EXEC_MAX_GFLOPS` | `ECLD_EXEC_MAX_GFLOPS` | `--max-gflops` |
| price margin | `headroomPercent` | `EXEC_HEADROOM_PERCENT` | `ECLD_EXEC_HEADROOM_PERCENT` | `--headroom` |
| session inputs | `session.expectedInputs` | `EXEC_SESSION_EXPECTED_INPUTS` | `ECLD_EXEC_SESSION_EXPECTED_INPUTS` | `--expected-inputs` |
| keep open | `session.keepOpen` | `EXEC_SESSION_KEEP_OPEN` | `ECLD_EXEC_SESSION_KEEP_OPEN` | `--keep-open` / `--no-keep-open` |
| renew | `session.renew` | `EXEC_SESSION_RENEW` | `ECLD_EXEC_SESSION_RENEW` | `--renew` / `--no-renew` |
| renewals | `session.maxRenewals` | `EXEC_SESSION_MAX_RENEWALS` | `ECLD_EXEC_SESSION_MAX_RENEWALS` | `--max-renewals` |
| state commits | `esr.expectedCommits` | `EXEC_ESR_EXPECTED_COMMITS` | `ECLD_EXEC_ESR_EXPECTED_COMMITS` | `--expected-commits` |
| new state keys | `esr.expectedNewKeys` | `EXEC_ESR_EXPECTED_NEW_KEYS` | `ECLD_EXEC_ESR_EXPECTED_NEW_KEYS` | `--expected-new-keys` |

The module is `ethernity_cloud_sdk_py.commands.execution`: `DEFAULTS`,
`SCHEMA`, `ENV_KEYS` (the `EXEC_*` list above), `validate()`, `normalize()`
(a legacy flat `duration` becomes `execution.durationHours`), `parse_block()`
and `from_env()` (strings parsed into numbers and booleans before the check),
`check_env()` (a variable of the `EXEC_` prefix, or `ECLD_EXEC_` for
`ecld-init`, that is not in the list above is refused with a message naming
it and listing the variables), `to_env()` and `relays_per_hour()`
(addDORequestV2's relaysPerHour by the file's `relays.rule`: in mode task 0
without a declared commit, else `ceil(expectedCommits / durationHours)` and
at least 1; in mode session `ceil((expectedInputs + 1 + floor(expectedCommits
/ 16)) / durationHours)`). An error names the key in the `.config.json`
spelling, `execution.session.expectedInputs must be an integer between 1 and
256`, on every surface. `ecld-publish` writes exactly the `EXEC_*` list to
`src/.env` and drops any other `EXEC_*` line there.
