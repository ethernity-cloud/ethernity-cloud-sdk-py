# Tests

## The shared fixtures of pox-smart-contract-litvm

The tests read `pox-smart-contract-litvm`'s `spec/` files with
`git show <commit>:spec/<name>` at the commit `tests/litvm_checkout.py`
names (`SOURCE_COMMIT`, ca9b1b1c), from the checkout `POX_SMART_CONTRACT_LITVM`
names, else a `pox-smart-contract-litvm` beside this repository or beside a
directory above it; each file is held to its line of that commit's
`spec/MANIFEST.sha256`. Where no checkout holds the commit, the tests that
read a spec file skip, naming the commit and `POX_SMART_CONTRACT_LITVM`.
`test_spec_manifest.py` holds the spec files the SDK is held to, the nineteen
files `spec/README.md`'s table of consumers gives the SDKs, to that
manifest. `commands/pynithy/run/image_registry.abi` is
that commit's `abi/ECImageRegistryV4.json` (`test_image_registry_abi.py`).

## The fixed start's tests

`test_fixed_start.py` holds the securelock's header, its Dockerfile and its
build scripts as text on every host: the header's records of the entries
beside the image's, the three host paths of the binary-fs in their order, the
line of the last stage that makes `/run/ecld`, no `USER` in a Dockerfile of
the image. Its launcher's tests compile
`fixed-start/fixed_start.c` with the securelock's header and start a program
through it inside a root of their own with chroot, with `/etc`, `/run`,
`/run/ecld` and the session's directories in each of their states: they run
on a Linux host with a musl C library, gcc and bash, as root, and skip
elsewhere, naming what is absent. The test that compares `fixed_start.c`, `tree_digest.sh` and
`elf_needed.sh` with etny-nodenithy's reads the checkout `ETNY_NODENITHY`
names, else an `etny-nodenithy` beside this repository, and skips without
one. The case of `test_serverless_env_files.py` with symbolic links skips on
a host that makes none.

## `e2e_testnet_cas.sh` — the CAS-attested testnet, end to end

Builds a securelock with this SDK, publishes it against the ethernity-cas
validator set (session registered on-chain, certificate from a CAS session),
runs one task on the network and waits for a CAS validator's verdict on the
order. Needs an SGX host with docker, a `registry.scontain.com` login, the
SDK and `ethernity-cloud-runner-py` installed, a funded testnet wallet in
`ECLD_PRIVATE_KEY` and the Kubo RPC API the request's files go to in
`E2E_IPFS`. Spends testnet gas and tETNY.

```bash
ECLD_PRIVATE_KEY=0x... E2E_IPFS=http://127.0.0.1:5001 bash tests/e2e_testnet_cas.sh
```

## The local emulation of `ecld-test`

`test_local_emulation.py`: `commands/local` holds `local_api.py` and
`esr_local.py`, the securelock's sources neither of them, and `ecld_state`
no hook of theirs; `esr_local.install` begins a run of the state module for
each task of `ecld-test` and of the local API, whose saves land as the PoX
lands them, the local API one task at a time; `ecld-info` loads the state
module by its path; one table names the sixteen task codes, and the executor
prints nothing of the payload's globals; its tests of the local API run a
script through an executor told that a script runs
(`f_session_support.load_modules(scripts=True)`), and its test of `ecld-test`
a project of `BLOXBERG_TESTNET_UNSAFE` without saved state.
`test_payload_form_commands.py` holds the commands and the form: `ecld-test`
and the local API (`ecld-test serve`, its server a stand-in) hold a payload
to the form and set `ESR_CONTRACT_ADDRESS` to the emulation's registry where
saved state is on and the environment holds none, an empty one ending 32,
and run a script on a project of an unsafe network without saved state
alone; `ecld-build` prints, where the payload is held to the form, the
backend's names, the SDK's calls and the form, a warning for a text that
gives no name and one for an `ECLD_TEST_CODE` outside the form, and `main`
holds the payload of every project to it but one that runs scripts; the
form's module is the one file `src/payload_form.py` the
securelock's root and the commands load. `test_payload_form_road.py` holds
the securelock's road (`build_road`): every build but one that signs its own
certificate holds a payload to the form, with or without saved state, one
that signs its own certificate runs a script without saved state, neither
the environment nor the bucket's `.env` moves the road, and an executor
loaded alone and told nothing holds the form. `test_esr_local_logs.py` holds the
emulated registry's `commitFor`, `commitDigest`, views and logs against
`session-commits.json`, `refused.sequence` among them, and
`test_info_recent_commits.py` `ecld-info`'s reads of it. The registry's logs
are read through `esr_local_logs.py`, the tests' subclasses of the emulation's
registry and web3 (`land_at`, `eth_getLogs`, `events.StateCommitted`), which
no command holds.
`test_local_api_origins.py` serves the local API on a port the system gives
and holds its rule of the peer's address, `Host` and `Origin` (a peer that is
not a loopback address refused with a loopback `Host` and `Origin`, the peer
the server's stand-in), a refused request's body sent only once its answer
has come; `test_publish_key_export.py` what
`ecld-publish` writes of the key to `src/.env`.

## `unattended_acceptance.sh` — release gate

Proves the CLI is fully drivable without a terminal: every command either
succeeds or fails with an actionable error, and **never hangs on a prompt**.
That failure mode is what blocks CI/CD pipelines using the SDK (it is why the
StarChart project needed a custom `run_publish.py` wrapper), so it is worth
enforcing on every release.

What it checks:

1. `ecld-init` driven entirely by `ECLD_*` env vars, including the opt-in ESR
   step — then asserts `.config.json` (the ESR block, the complete default
   `EXECUTION` block) and the scaffolded backend.
2. The ESR build gate fails fast on an unresolved registry address.
3. `ecld-test`: `--expect` match, env-driven run, non-zero exit on mismatch,
   non-zero exit on task failure, and `CONFIG_ERROR` (32) when a required
   enclave value is empty.
4. `ecld-publish` errors actionably (naming `ECLD_PRIVATE_KEY`) instead of
   prompting when no wallet is configured.
5. The ESR identity wallet derivation and address capture.
6. The publish summary: the identity address, no funding (a request's escrow
   pays the chain fee of the state commits it declares).
7. The `EXEC_*` export `ecld-publish` writes to `src/.env`, through
   `write_env` directly: the eleven variables of `execution.ENV_KEYS` in order,
   reading back as the block they came from.

Requirements: **bash + python3 + the SDK's dependencies**. No docker daemon,
no network, no wallet, no SGX — nothing is built or published.

### Run it

From a checkout with the SDK installed (`pip install -e .`):

```bash
bash tests/unattended_acceptance.sh
```

In a container, on any runner (installs deps itself):

```bash
docker run --rm -v "$PWD":/sdk -w /sdk python:3.11-slim \
  bash -c "pip install -q -e . && bash tests/unattended_acceptance.sh"
```

On Windows, a bare `bash` often resolves to **WSL** — a separate Linux
environment that cannot run your venv's `python.exe`. Use Git Bash and pin the
interpreter:

```bat
for /f "delims=" %P in ('py -c "import sys; print(sys.executable)"') do set "ECLD_TEST_PYTHON=%P"
"%ProgramFiles%\Git\bin\bash.exe" tests/unattended_acceptance.sh
```

### Wire it into a release

The suite exits non-zero on the first failure, so gate the build on it. In the
local `build.bat` (untracked — `*.bat` is gitignored), the call sits before
`py -m build`, which keeps a regression out of `dist/` and therefore out of
`twine upload`. Any CI system can do the same with the docker one-liner above.

## The securelock's session runtime (`test_f_*.py`)

`f_session_support.py` loads the securelock sources afresh, stages a backend
for the executor (`stage_backend`: `serverless/__init__.py` and
`serverless/backend.py` under the test's directory, the backend's modules out
of `sys.modules` before the load and after the test) and stands in for
the securelock app (the trustedzone objects it reads, the clock among them,
the objects it writes, the mark among them) over esr_local's MemSwift. `test_f_securelock_probe.py` reproduces
`heartbeat.json`'s beats and ready plaintext from `securelock_probe.py` and
runs the heartbeat thread (the ready object before any beat, the busy edges,
the idle tail, a tick overrun by a put skipped). `test_f_securelock_boot.py`
reads the template's wiring from `securelock.py.tmpl` (the boot order, the
transfer exit, the tail after a reported failure, and the methods of the
hand-over of suite 2 below). `test_f_session_commits.py` holds the
envelopes a save's record leaves in against `session-commits.json`: both
envelopes of `steps` byte for byte, the state module given the fixture's
state objects and its ESR wallet as the signer, the save envelopes, a step
of code 61, a forged caller, a text beyond ASCII, the template's outputs
sealed from two threads at once, and an output's sealed bytes let go once
the store took its put, a later write under its name sealing and putting
nothing.
`test_ecld_state_saves.py` holds the state module's records, reads and
saves against `session-commits.json` and `gas-table.json` (the digests and
signatures, `objects.cid`, `reads.cases`, `idempotency.cases`, the declared
counts, the bound, the turns and the refusals in their order), one state
object a key the run touched and the store's reads of a commit, the
idempotency number an `int` alone, its store and registry esr_local's
(`f_session_support.py` `StateEnv`).
`test_f_session_transfer.py` stages the `transfer` and `close` controls
around a blocking handler, the idle tail decoded after the cut, and a save
waiting for the lock while the step is dropped refused as the registry is
closed under the same hold. `test_esr_wallet_texts.py` holds what the
securelock and `ecld-publish` say of an enclave's wallet.
`test_f_session_close.py` holds a session's end against `handover.json`
(`objects.plaintexts.control`, `texts.notAnswered`): the serving after
`close`, the close point's outputs of code 33, an input object that does not
open, the control's plaintext, the summary's six keys and every output taken
before the result. `test_f_session_step.py` holds the clock taken before
each input, the beat of a run's start (`heartbeat.json`) and an input that
is no UTF-8.
`test_f_probe_start_refused.py` compiles `start_probe` from the template:
a refused ready put leaves `self.probe` None.

## The hand-over of suite 2

`test_suite2_handover_vectors.py` and `test_suite2_key_set_vectors.py`
reproduce pox-smart-contract-litvm's `spec/handover.json` and
`spec/key-set.json` at ca9b1b1c with the securelock's own modules
(`suite2_kem.py`, `suite2_hpke.py`, `suite2_handover.py`,
`suite2_key_set.py`), task.securelock's seven members, the file's five
refusals, the config's form and the Python stack's names among them, reading
them with `git show` (`tests/litvm_checkout.py` `suite2_spec`, each file
held to its line of `spec/MANIFEST.sha256` at that commit). They hold each
refusal of a plaintext outside the seven members to its text, the bytearray
of a refused plaintext's key to zeros, and the function that reads the key's
digits to make no text and no number of them. The envelopes
whose randomness the vectors fix are sealed again over a KEM of the test
side that takes it (`tests/mlkem_reference.py`, a copy of etny-pynithy's
`v3/build/trustedzone/test/mlkem_reference.py`).
`test_suite2_object_pieces.py` holds a forward object opened as the store's
answer comes (`suite2_handover.ObjectOpener`, `swift_stream_service`
`read_object`): the file's objects open in pieces of every size as they
open whole, each refusal at the same chunk; the opener holds no more sealed
bytes than a chunk's and a piece beside the plaintext's buffer, which is
made once the first chunk opened; the length held to the size the store
states and to the bytes the read gives; a read that ends partway made again.
`test_task_digest.py` holds `src/task_digest.py`, the digests of a request's
payload and input, to `spec/proof-tags.json`: its two labels, `vectors.digests`
and a checksum in its one form. The checksums of the tests' orders are made by
`request_digest.py`, which makes the request digest key and the digests from
the file's letters over `hmac` and `hashlib` alone and is held to the same
vectors.
`test_f_securelock_boot.py` compiles the template's hand-over methods:
task.securelock opened for its order, the trustedzone's key set checked K1
to K7 (K1 to K5 without a ValidatorRegistry), the ready object sealed to the
trustedzone's key under the PSK, the payload and the input read under Kf
(code 20 where one does not open) and held to their digests under the request
digest key task.securelock carries (codes 6 and 7), the file's
task.securelock answered by the whole securelock with a payload and an input
that run, the result and its code written under Kb, no result written before the ready object, and the mark of the
program's start (`mark_start`, the waits, `execute`'s order), the file's
clock, mark, result and code and its first `beforeMark` pair through the
mark's own path.
`test_securelock_answers.py` holds `answered` (the one function, the
store's answers, a host the resolver does not know, told from a passing
failure of the resolver, which is read again), each caller over calls
that give no answer twice and then one and over a refusing answer, a put
taken at the third attempt with the same bytes, a back object sealed once,
the key set's views (a revert or no data an answer), the CAS check (its
reads, its endpoints' answers in the trustedzones' form, an endpoint that is
no UTF-8 text passed over, decoded by web3 itself over the contracts' RPC of
`tests/validators_rpc.py`, its two ends, its
three variables out of the environment once it ended), the
exit status of each end of the process, a beat the store does not take, the
chain's provider over a loopback server (one request, ended at its deadline
whether its answer drips or never comes) and the store's client (one
attempt, `Connection: close`, its idle bound).
Each figure `spec/session-rows.json` `times.figures` gives the securelocks is
read from that member (`tests/litvm_checkout.py` `times_figure`) and held by
the code that holds it: the CAS check's attempts, pause, challenge and most
bytes of an answer, the chain call's and the store's bounds in
`test_securelock_answers.py`, the wait for a state object and the pause
between two looks in `test_ecld_state_staging_wait.py`, the idle tail in
`test_f_securelock_probe.py`. The exit statuses are those `spec/handover.json`
`securelock` states, a refused start's in `test_fixed_start.py`, and the text
of the 257th save of a run is `spec/session-commits.json`
`faults.commitLimitText` (`test_ecld_state_saves.py`).
`test_securelock_program_end.py` holds `etny_exec.program_end`, the one
function of a task's end, a session's first run's and a step's: a result is
what `ecld_result` makes alone, and every other exit and error (a
`sys.exit` of any text, a `quit` of a code and a text, an exception whose
arguments look like a result) is the program's failure under its class's
code, in a task and in a step alike; `ecld.result(x)` in a handler answers
what `return x` answers; a session's first run ends as a task's (28, 32);
NaN and the infinities are null; a text with a lone surrogate leaves as its
backslash escape; the task's binding is attached to a result alone;
`esr_fetch` raises what its reads raise while `ecld.result`'s attachment
stays best effort.
`securelock_main.py` runs the template as its `__main__` block over one
order with a store that plays the trustedzone's end of the hand-over, a
staged backend where a test gives one, rendered as a build of the CAS
session's road with a ValidatorRegistry whose CAS check the stand-ins of
`cas_answers.py` answer, or as a build that signs its own certificate, where
a payload of a start without saved state runs as a script; it records the
key file's and the
seed file's opens, the state module's identity key at each watch point, the
holders of the key a build that signs its own certificate derives, and at
each call of the store whether the request digest key is held (`places_of`
gives the places of the securelock and of `src/`'s modules that hold a
value);
`test_f_log_confidentiality.py` and `test_f_securelock_mark.py` run through
it, the latter the mark end to end (no program code before the store took
it, the clock's ends, every end before the program at counter 0 and every
end of a program that started at counter 1 or above, the config's ends and
a plain task that reads no config, the objects of `vectors.sequence`'s three
runs by this stack's names, a session's mark through `etny_session_exec`).
`test_securelock_suite2_key_once.py` holds the suite-2 seed and key: the
seed's file read unbuffered into a bytearray, held to its 64 digits and
decoded byte by byte, every buffer zeroed; the seed of a build that signs its
own certificate copied from the key-generation module's buffer, which is
zeroed; the key used for one opening of task.securelock, after which (it
opens, it is refused, it raises) no name of the module or the app and no
frame holds it, `handover.json`'s vectors opened through that road; on a
start that names a state registry the identity key held by the app until
the state registry is configured and then by the state module's run, and on
one that names none held by nothing; the request digest key held by one
member of the app from the opening of task.securelock to the end of the check
of the payload and the input, zeroed and let go whatever the check answers
and on every way out before it (the key set's read, the ready object, the
probe's start, the wait, a payload's or an input's object that is absent,
does not open or whose read raises), and at the program's first line held by
nothing, nor its digits, nor the plaintext of task.securelock; the order of
the module's steps from its start to the program's first line.
`test_securelock_saved_state_answer.py` holds `etny_exec.named_state_registry`,
the one answer of a start that keeps saved state: `ESR_CONTRACT_ADDRESS`
stripped, read at the first ask and held, the state module's configuration
and the wallet's line following it, and no other source file naming the
variable. `test_payload_form.py` holds the form of `src/payload_form.py`
alone: each payload of the form's tables inside or outside it, the values
built from the tree, the two bounds held before a tree is built, a session's
assignment, and the backend's table of a file's text and a loaded module.
`test_payload_form_run.py` holds the executor where it holds the form: the
documented payloads run as their scripts run, the function called with the literal
values and nothing of a payload evaluated, every form outside the grammar
ended 5 over the refusal's text with no function called, a coroutine run to
its end, a raised error's code, a session's assignment and its handler, and
the form following the first answer; `test_f_log_confidentiality.py` holds a
refused payload's one log line, which names nothing of the payload or of the
parser's message, and a payload with an escape Python does not know, which
writes no warning. `test_securelock_identity_key.py` holds the identity key on each
start: emptied unread and held by nothing without a state registry, read
and held by the state module with one, the three following one answer, and
a key's or a seed's file that cannot be emptied, or that reads a byte when
it is opened again once emptied, ending the start before the store is read. `test_securelock_run_end.py` makes its saves through
functions of a staged backend.

At run time the securelock waits for `task.securelock`, and after its ready
object for the payload's and the input's objects, once a second with no end
of its own (the node agent stops the run of an order that ended). Every call
it makes of the store and of the chain is made again every second until it
is answered (`answered.until_answered`): of the store the one answer that is
an absence is the S3 code `NoSuchKey`, and every other outcome is no answer,
an answer of status 499 or of 500 and above whatever its body says among them,
and an answer of a put, a read or a presence check of an object that carries
no ETag (`swift_stream_service`); a heartbeat's put alone is not made again,
the next beat being the next put; the chain's provider (`chain_rpc`) ends a
request 10 s after it was made, whole or not, and the store's client one in
which 30 s pass without a byte, neither making a request again. The CAS check reads the registry and the
CAS's endpoints in three attempts 5 s apart; a refusing answer, a debug CAS
among them, ends the process before the ready object with status 0 and
nothing written, and a check no attempt answered with status 1. Every other
end the securelock makes itself is status 0: before the ready object a start
whose session placed no key or no certificate, one of a refused `.env` and a
hand-over that is refused, and every end from the ready object on. The
trustedzone's objects are the clock (`task.clock.securelock`, the newest
block's number and hash, `{"order_id":<n>,"block":<n>,"hash":"<64 hex>"}`,
written before the payload), the payload, the input and, on a session,
`session.config.securelock` (before the clock), the session inputs and the
control; the securelock's are the mark (`run.started`),
`session.ready`, `session.output.<n>`, `result.trustedzone` and
`result_code.trustedzone`. The request's input string tells a session
(`v4s:`). Once the payload and the input opened, their digests under the
request digest key `task.securelock` carries are their strings' checksums and,
on a session, `session.config` opened and holds its three members
(`{"order_id":<n>,"close_after_seconds":<s>,"max_messages":<n>}`, compact;
else code 20 over `INVALID CONFIG SIGNATURE`, no mark), the securelock
reads the clock once and writes its bytes back as the mark, its first back
object (counter 0), put again every second with the same bytes until the
store takes it; the program runs only then, a session's first run before
`session.ready`. A clock that is absent, does not open or is outside its
form ends the task under code 20 over `INVALID CLOCK SIGNATURE`, with no
mark and nothing run; every end before the program writes its result at
counter 0 and its code at 1. A securelock of its author's own that runs its
program and writes no mark gets no result of code 0 adopted
(`handover.json` `started.without`).

The securelock reads the order's request as a PoX 2.0 network's PoX holds
it: `_getOrder`, then `getDORequestStamp`'s `createdBlock` and the one
`DORequestData` log of the request in that block (no log, or two, are no
answer and are read again), the data owner the order's; it takes the
payload and input strings of suite 2 alone (`v4:<hash>:<checksum>`, and
`v4s:` for an input that opens a session; the checksum is the third field
where it is 64 hex digits of either case, `0x` before them or not, and
nothing else). `test_f_securelock_boot.py` reads the request over a
stand-in PoX that holds no `_getDORequestMetadata`;
`test_securelock_request.py` holds `models.py`'s factories to
`spec/reserved-prefixes.json`'s `suitePrefix` and `requestStrings` (its
vectors, and each of its fourteen cases ended at `checksum_end` and
`validate_client_payload` as the trustedzone ends it, under the request
digest key of `spec/proof-tags.json`'s vectors) and the stored PoX ABI to `abi/EthernityImplementationV2_2_0.json`
at `SOURCE_COMMIT`.

## The securelock's store: its credential, its answers, its names, its user

`test_store_credential.py` holds `src/store_credential.py`: its text by the
SHA-256 of its bytes, whose line ends `.gitattributes` gives as LF, its
answer and its one log line for twenty-six files and nine more (a directory, nothing, a regular file as the path's
parent and files given as bytes among them), each error of the open, the read
and the close a reason and none raised, and the call with no argument, which
reads `/run/ecld/store.json`. The reader's own pair stands in no other file of
the securelock's tree; the tests take it from the reader and no file of theirs
holds it. The template's starts (`securelock_main.py`, whose `credential` is
the file the reader finds) make their one store client after the reader's
line, of the file's keys or of the reader's pair, and no log line, no global
of the program, no variable of the environment, no object of the bucket and
no place of `src/`'s modules holds a key of the file. Over loopback servers
that refuse a request or end its connection, the securelock's own store
service signs every request under the file's keys and what is logged holds
neither.

`test_store_answers.py` holds what `src/swift_stream_service.py` takes as no
answer, over its own client and a stand-in of the store on a loopback port
(`store_server.py`, one bucket with its objects and its uploads in parts,
which gives a request a wrong answer where a test asks it): a 200 with no
ETag and an empty body, as a store that is ending gives it with nothing done,
the statuses 499, 500, 501 and 503, a body that names `NoSuchKey` under a
500, a body that ends before the length its answer names, read whole and in
pieces, a put the store took and answered 499, and a put in parts wrong at
each of its requests. Each such call raises, the next one gives the store's
answer, and a refusal (403) and an absence (404) stay S3 errors. A read, a
presence check and a put the store refuses at its bucket's location, at the
bucket's presence or at a request of its own are each made again every second
until the store answers them, with no bound (`answered.until_answered`).

`test_store_names.py` holds the names the securelock puts and the calls it
makes of the store's client: `ROW`, the names, held to
`spec/handover.json`, `spec/heartbeat.json` and `spec/agent-objects.json`;
over each flow the template runs (a start that ends before the ready object,
a plain task and its ends, saves, a state asked for, a session with its
inputs, outputs, close, close point and transfer, a failure's report, puts
the store does not take at first), on the securelock's own store service over
a client that records every call, the names put are the flow's own and of
`ROW`, in the order's bucket, a bucket is made only where the store holds
none, and nothing is removed or listed. Each flow comes to the same objects,
code, result and exit where one of its reads, its puts or its first presence
checks is answered 200 with no ETag and nothing done, each in turn, where a
put the store took is answered 499, and where the first answer of every call
is a wrong one. A session of 256 inputs
(`times.figures` `maxMessages`) whose program makes 256 saves between two of
them ends at `session.output.511`: the number has at most four digits.

`test_store_live.py` runs the securelock's store service on a MinIO as a user
the node agent made. Its tests of the user skip, and say so, unless
`ECLD_TEST_STORE_ENDPOINT` names the MinIO's `host:port`; beside it they read
`ECLD_TEST_STORE_CREDENTIAL` (the path of the user's `store.json`),
`ECLD_TEST_STORE_BUCKET` (the bucket the user is of, which holds a `.env`) and
`ECLD_TEST_STORE_ROLE` (`securelock`; the tests skip for another role):

```bash
ECLD_TEST_STORE_ENDPOINT=127.0.0.1:9000 ECLD_TEST_STORE_BUCKET=<bucket> \
ECLD_TEST_STORE_ROLE=securelock ECLD_TEST_STORE_CREDENTIAL=<store.json> \
python -m pytest tests/test_store_live.py -rs
```

They fail where the installed `minio` is of another version than the
securelock's `requirements.txt` pins. The user puts each name of `ROW`, a
result and an output of more than 5,242,880 bytes in parts, reads each back
and finds it by a presence check (of the heartbeat's name that an object is
there: the securelock of a running order beats under it), reads and finds the
bucket's `.env`, and is told an absent object by `NoSuchKey`; it is refused,
with `AccessDenied`, the put of the trustedzone's and the node agent's names,
the removal of an object, the creation of a bucket and every call on another
bucket, and no text of a refused request holds a key. The objects it puts
stay in the bucket. The store's client and one function of the fixture hold
the user's keys and no value of a test does, so that what pytest prints of a
failed test holds neither; `--showlocals` prints the client's locals, which
hold both.

## The securelock's bucket .env

`test_securelock_env.py` runs the template's main block, rendered for a
mainnet network without a ValidatorRegistry, to its exit over a store that
holds the `.env` of a case, with web3 contracts that record the first call
and stop the run there: the files the node agent's releases write for an order (a
runner's challenge of each padding, with and without `ETNY_PROBE_FIRST`, the
order ids 0 and 2^64 - 1, a release before 3f7af23) start the order, whose
chain reads carry the file's order id as an int; the integration test's and
the probe's files are read without a refusal; the certificate harvest's file
of etny-nodenithy and every file that breaks a clause of `read_env_file`
(a line between the challenge's and the order id's, the order id on two
lines or with white space round its key, an order id outside 1 to 20
decimal digits, a file above 131072 bytes or not UTF-8, a value of the
environment outside the form) end the start with the rule's line, exit code
0, nothing read from the chain or stored. A read of the `.env` the store
does not answer is made again; a store whose host name the resolver does
not know ends the start as the certificate harvest's run, which has no
store on its network, exit code 0. `load_node_env` and
`read_env_file` are also run alone, and over `src/swift_stream_service.py`
streaming the object in two chunks.

## A project's own services

`test_project_services.py`: the composes `update_docker_compose_files`
writes for a project with `src/serverless/svc/hgecr` (a compose and a
Dockerfile) equal byte for byte those of the same project without it, with
the services `las`, `etny-securelock` and `etny-trustedzone`; `_publish` and
`build.main` (over the docker stand-in) print `project_services.SVC_NOTICE`
once for the folder, and the build gives the same commands with and without
it.

## The build

`docker_stand_in.py` takes the place of `subprocess.run` for every argument
list that starts with `docker`, logs it and answers from a state of its own;
its registry container serves `/v2/` on the loopback port it is published at.
`test_build_docker.py` runs `build.main` over it on a machine holding a
container named `registry` and an image named `my-etny-tool`: the build's
commands in their order, its registry `ecld-build-<project>-registry` on
127.0.0.1 and its read container `ecld-build-<project>-read`, the three
digests recorded, the tree saved, the registry removed with its tags, and
nothing of the machine's own named; a project without `Dockerfile.serverless`
and `requirements.txt`; each of twenty steps failing in turn, the build ended
with its reason, nothing after it run and the registry removed; and, at the
securelock's `docker build`, the files of its context: the credential's
reader, its host path, its records in the fixed start's header and the line
that makes its directory. `test_build_image.py` holds the composes the publish
writes to no volume, no user and no mention of that directory.
`test_build_heap.py` holds what `ecld-build` says of the securelock's heap:
the payload and the input it holds with their texts beside its reserve, and
the line or the WARNING it prints, `fileMaxBytes` held to
`verdict-word.json`'s `memberRecords.sizeLimit`.
`test_publish_build_fixes.py` holds a member's CAS endpoint and
`ECLD_CAS_ADDR` to the form of an endpoint, an endpoint that is no UTF-8 text
passed over and the validator's others taken, the compose rendered from an
admitted host, the version `ecld-build` counts once over both build modules'
own configuration, a registry transaction sent once and its receipt waited
for within its bound, a certificate that does not parse refused, the local
compose's LAS the project's and removed by the publish, a private key held to
its form before a library sees it, and `debugAllowed` false.
`test_build_bake.py` holds what the build bakes of `src/serverless`: the
files printed, a hidden one among them; a `.env*` or key file and a link
that leads out held back unless `ECLD_BAKE` names them; a `.env` refused
whatever it names; an empty directory said; an entry the binary-fs or the
launcher refuses, in its own words. `test_build_image.py` holds the enclave's
root of a hello-world project name by name, the signing key's stage, one
vector of each enclave in the image, the session and both composes, and the
session body written with LF alone and registered as written.
`test_build_pins.py` holds the build's inputs: every image the Dockerfile
takes that the build does not make named by digest, the SCONE Python base
in `BASE_IMAGE_TAG`, the registry the agent's digest, the LAS by its tag and
digest, the Kubo by digest unless `ECLD_KUBO_IMAGE` names another (read by
an interpreter of its own), and `requirements.txt` the one list, copied into
the build directory alone: 46 packages, one hash each, web3 at this
interpreter's version, web3, websockets and types-requests by the hashes of
their wheels; the digests and the other hashed lines are held to
etny-pynithy's and the registry to mvp-pox-node's where a checkout of either
stands beside this repository, and skip without one. It walks the list
over `securelock_requires_dist.json`: each requirement a package of the
list states on the freeze stage (CPython 3.14 on x86-64 Linux), and each it
states under an extra a requirement walked asks of it (web3's
`eth-hash[pycryptodome]`), names a package of the list, by its canonical
name, at a version the requirement admits; a list without py-ecc leaves
eth-keyfile's requirement of it unmet, and a pin outside what a requirement
admits leaves that requirement unmet. The file holds the list's names at
its versions, none more and none fewer, so a pin changed, added or taken
away fails the test until the file is recorded again.

`record_requires_dist.py` records that file, run by hand from any
directory (`python tests/record_requires_dist.py`). It reads
`build/securelock/requirements.txt`, asks the package index for each
`name==version` of it (`https://pypi.org/pypi/<name>/<version>/json`) and
writes each package's `info.requires_dist` as the index states it, `null`
where it states none, keyed by `name==version` under the canonical name,
the keys and each package's lines sorted. It contacts no other host and
writes no other file; the file is committed with the list it was recorded
from.

## The build's image at the publish

`test_build_records_securelock.py` runs `build.record_securelock_image` over
the docker stand-in: `SECURELOCK_IMAGE_DIGEST` is the build registry's
RepoDigest of the pushed securelock and `MRENCLAVE_SECURELOCK_SIGNED` the
image's `/signed_mrenclave.txt`, read in the build's own container, and a
build that can read neither fails; `build.record_trustedzone_image` records
the trustedzone's tag, pushed digest and `/signed_mrenclave.txt` alike,
`build.record_build` the network, the template and the state registry baked,
and `build.validate_esr_config` takes the state registry of the network's PoX
2.0 alone. `test_publish_checks.py` holds what a publish holds a build to
before its first send: the compose naming `SCONE_HEAP=512M` for
`etny-trustedzone` in both branches; a build of another network, template
or state registry, or without a trustedzone or LAS record, ending `main`
before anything starts; the trustedzone and the LAS of the tree held to
their pushed digests, the trustedzone to the measurement it is signed with,
found among the rules of its session (on an -unsafe network in the
measurement its newest certificate records); a session name whose latest
version holds another body; a registry without key sets; the balance against
4,000,000 gas at the fee ceiling; each refusal with nothing registered. The
session body the publish renders is read by `secret-kinds.json` `form` with
no refusal, its services counted by name as `form.rule` counts them (a
block-list item under `mrenclaves:` a service of no name), and one of two
services is refused for its seed; `ecld-init` run again keeps `VERSION` and
each file of `src/` that stands. `test_publish_bounds.py` holds the sizes of
`publish_bounds.py` with the SDK's own `IPFSClient` over a stand-in of an
IPFS API that states of each add what Kubo does: a tree whose root states
2,147,483,648 bytes, a compose of 16,384 bytes of text, in the one file node a
default add writes (16,398 bytes) and as a raw block, and one whose block is
17,409 bytes, a length stood in since no add gives it, are published, and one
byte more of each, a compose of more than one block and an API that states no
size end the publish with status 1 and one sentence, no transaction sent,
nothing uploaded and no pin waited for; an upload used again is held to what
`files/stat` states of it, and made again where the API states nothing. The
members' figures, of the tree, of a compose's content (16,385 bytes, one above
the text's bound) and of its block, are those of `verdict-word.json`
`memberRecords.sizeLimit`; the compose's text and the tree are held to the
node agent's figures where a checkout of mvp-pox-node stands beside this
repository, and that test skips without one.
`test_build_las.py` runs `build.push_las_image` over the docker
stand-in: on every -unsafe network it runs no command, so the tree carries no
LAS and records none, and on every other network (the CAS networks among
them) it pulls the SCONE 6.0.7 LAS, pushes it to the build's registry as
`etny-las:latest` and records its digest. `test_local_registry.py` runs
`LocalRegistry` over a recorded `subprocess.run`: the `ecld-registry-<project>`
container over the tree, mounted read-only and published on the loopback
interface at a port free there (`local_kubo.free_port`; the daemon under
Docker Desktop does not reach a host port it assigns itself), refused without
a build tree, removed when docker refuses the run, when it does not answer,
and on `stop`, with the tags pulled from it, and `stop` raising nothing
without a docker binary; the build's `ecld-build-<project>-registry`, its
storage in its own volume and copied out by `save_tree`.
`test_publish_build_gate.py` imports `publish.py` from a directory
holding a `.config.json` (the module builds an ImageRegistry from it at
import) and checks the local compose rendered against the registry's address
while the shipped one keeps `localhost:5000`, the gate's exact messages on a
tree serving another digest and on a measurement other than the recorded
signed MRENCLAVE, the pass line, the registry removed and the Kubo released
when `main` fails, is interrupted or completes and when the Kubo does not
start or is interrupted while starting, the SIGTERM/SIGHUP handler `main`
installs (`exit_on_interrupt`), the Kubo `serving` from the image's
registration until its certificate is on chain (left serving by a publish
that ends in between, serving nothing when the registration fails), and the
message a build by an older SDK ends with. `test_local_kubo.py` covers the
publish's Kubo over a recorded `subprocess.run`: its name, the address
registered on chain, the API port of a kept node read from `docker port`,
the takeover of the node a previous publish left (no `docker run`; a stopped
one started with `docker start` first), which serves from the takeover on,
the swarm port published when free, left unpublished when in use, and the run
made again without it, with the notice, when docker refuses the port as
already allocated, a run refused for another reason or twice leaving no
container, a node started afresh whose API does not come up removed and a
taken-over one left to `release`, `stop`, also without a docker binary,
`release` stopping the container unless it serves a registered image, when it
is kept with the notice naming it, and `exit_on_interrupt` making a SIGTERM
or SIGHUP raise KeyboardInterrupt.

## The registration

`test_publish_build_gate.py` holds the chain stand-in the publish's tests
share (`_Chain`: the image registry, the key store, the SessionRegistry and
the network's IPFS node of one network, each send recorded and applied, a
send the state holds not made again) and the harvest line and the members'
record of `spec/key-set.json`'s securelock image (`securelock_image`).
`test_publish_registration.py` runs the publish on the attested road over
it: the steps in order (registration, EPC need, session, harvest, key set,
read-back, the two pins, certificate, link); the certificate on chain the
PEM block alone, and the extraction service's answer on a twin read by
`publicKey` and `suite2Key`, the key set not written without the second; no
certificate while a pin is missing and the certificate once both are; a
publish stopped right after each of its sends and run again, which makes
one registration of each and every later step; a certified image going on
to its reward address, set at every run, and its link, harvested no more.
`ipfs_client.wait_until_pinned` asks every 30 s for up to 3,600 s and names
the node and the CID, `IPFSClient.pinned` is `pin/ls` of a recursive pin
under the client's header; a member's REST port is 8081 + (the enclave
port - 18765), none outside the port range, and an endpoint without one is
passed over; the local harvest, its run replaced, is taken from a run that
prints the certificate and the suite-2 line and never ends, which is ended
and its container removed, and fails after its bound for a run that prints
nothing. `test_key_set_publish.py` holds the read-back until the value is
seen (an empty answer twice, then the value; another value; none within
600 s) and the refusal of a network that is neither CAS-attested nor
-unsafe. `test_publish_harvest_wait.py` holds the steps before and at the
harvest through the clock and the sleep they are given: the members'
record of the session's key set awaited before the harvest (at the first
read; after reads that raise or answer version 0, a read every 5 s and a
line every 60 s; none within 1,800 s, status 1 over its sentence, and the
publish run again going on and waiting again with its session registered);
a harvest refused for a session or service the members do not hold made
again after 60 s, and ending over its last line with less than 60 s left;
any other failed harvest ending with status 1 over its last line after its
last 15, no line naming SGX; the extraction service on a twin with no SGX
device alone (`always`, a question at a terminal, `ECLD_ASSUME_YES`, no
terminal or `ECLD_NON_INTERACTIVE`: status 2, a no: status 1, `never`), the
saved choice of an older publish read no more; `wait_visible` holding
nothing once the version is visible. `test_publish_rows_and_reads.py` holds
the reads made again after a mined `registerImage` (`replica_lag`, every
15 s for up to 600 s: `getRewardAddress` answering `Image not found`, the
EPC need's simulation reverting `ImageEpcRefused(hash, 1)` on a geth and a
bloxberg node, the session's simulation reverting
`NotImageNameOwner(project, 0x0, caller)`, each still a refusal after
600 s and any other reason at once); the developer's fee held to
`maximumFee()` before anything is started (15 kept and registered, 16, -1
and `x` refused, a registry that does not answer, an unset fee asked at a
terminal and 0 without one); the CAS of the published compose, the first
`/dns4` or `/ip4` endpoint in registry order, and the error naming what a
set publishes otherwise; `ECLD_ASSUME_YES` and `ECLD_NON_INTERACTIVE` on
for 1, true or yes in any case, and off for `y` and `on`, at each place that
reads them. `test_publish_registration.py` holds the reward address set
with the registration, before the certificate, at every run, a zero or
malformed one refused before a send.

## The networks of this release

`test_unsafe_network.py` holds the table of `commands/enums.py`: the PoX 2.0
testnets and their -unsafe twins and no mainnet, the bloxberg testnet's row
to the contracts of its PoX 2.0 (PoX, ECImageRegistryV4, SessionRegistry of
rules form 2, ValidatorRegistry, state registry, trustedzone and its tag),
every other row without a contract, each row's trustedzone name, each
row's network type (`testnet_cas`, `testnet` on a twin) apart from its
session tag (`testnet`, `testnet_unsafe` on a twin), and Ethereum Sepolia's
RPC; `test_fixed_start.py` renders the securelock of the bloxberg testnet
with `testnet_cas` and its twin's with `testnet`.
`test_pox_check.py` holds `commands/pox_check.py`: the three views of the PoX
to `spec/abi-selectors.json`, the refusal of a network the release holds no
row of (with the 1.x package), of a row without its contracts (no read
made), of a `VERSION()` other than `2.0`, another image registry and, with
saved state on, another state registry; `ecld-build` and `ecld-publish`
ending at a refusal with nothing else done, and `ecld-init` offering every
row and ending at a mainnet's word.

## The execution object

`test_execution.py` runs `commands/execution.py` against the
`execution-spec.json` copy: the defaults and the schema rows, the three
normalization cases, the thirteen validation cases with their exact messages,
the seven relays cases (`relays_per_hour`), the `EXEC_*` parsing
(`from_env`) and export (`to_env`), and the refusal of an `EXEC_*` or
`ECLD_EXEC_*` variable outside `ENV_KEYS` (`check_env`).
`test_init_execution.py` drives `ecld-init` as `unattended_acceptance.sh`
does and asserts the complete `EXECUTION` block it writes, the
`ECLD_EXEC_*` parsing, the relays it prints and the message on a bad value,
an unknown stored key or an unknown `ECLD_EXEC_*` variable;
`test_run_task.py` covers `ecld-run`'s resources (the flat four, the nested
`execution`, each setting flag under the runner's name), the PoX's bounds
held to `EthernityState20.sol` and `runner-terms.json`, the bid of the
runner's `quote_task` without `--bid-wei`, `--json` and `--timeout`, the
execution flags over the `EXEC_*` variables over the `.config.json` block,
the usage error of an unknown option or `EXEC_*` variable, a quote that
fails saying once that nothing was sent, a network of no row of this release
or whose row holds no PoX ending with status 1 before a key is read, a
loaded runner without a call a task's run makes ending with status 2 before
a key is read and one that does not import with status 1 (a class without
`quote_task` serving a run given `--bid-wei`; one without `set_log_level`
and a session module that does not import leaving a run as it is), a
payload of the project's own securelock outside the form ending with status
2 before a key is read or the runner loaded (one inside it sent; a script
sent on an unsafe network's project without saved state, its row given the
addresses of the row beside it, and with another dApp's securelock, which
`--securelock` names in a directory without a `.config.json`), a runner whose
own table names another PoX for the network, or none, ending every road with
status 2 before a key is read (the table's stand-in `rows_table`, the
runner's names at `RUNNER_COMMIT` in `test_runner_names.py`), and the signal handlers
installed; its stand-ins, the runner, the runner's session module and the
handle (`_Session`), are those `test_run_session.py` drives a session over:
the calls of a session of two inputs in their order and each line printed,
the usage errors and the refusals made before a key is read (the dataset's
flags, no `--send`, inputs above the rows the request buys less the close
row's place, held to `session-rows.json`'s `closeVector` and the session
cases of `execution-spec.json`'s `relays`, inputs above the schema's most, a
session's payload outside its form where the payload is held to it, a
loaded runner without a call a session makes or a session module without
its class), the quote, a `run_session` that raises and what it names, every
way out after the handle going through the end, an end that raises, an
interrupt before and after the handle, the wait for an answer and
`--timeout`, each output printed once in its row's order, `--json`, the
runner's lines through the command's handler and the handler taken off, the
exit status and the count's line; `test_run_attach.py` holds the rule of a
run's end line by line (`--terminate`, `--close` over a `keepOpen` of the
flag, the block and the environment, no end under a `keepOpen`, the close
row of a run that opened the session or whose `--attach` sent an input, the
close row after an error whose reason says the session takes no input), two
of `--close`, `--terminate` and `--keep-open` refused before a file is
opened, a run of mode session with `--keep-open` and no `--send`, `--attach`
(its calls in their order with none of the flags, `attach_session` asked to
approve the order on a run given `--send` and to approve nothing on every
other, `--close` and `--terminate` on an order that waits for its approval
ending over the runner's error with nothing sent, its usage errors, an
`attach_session` that raises, one that takes no `approve` and one that
answers a handle of another order, of which no call is made, an interrupt
inside it, the runner's lines of it, an error on a run that makes no end,
`--json`'s inputs), `--sessions`, and the fixed texts letter for letter;
`test_runner_names.py` holds each call, attribute and key of the runner
`ecld-run` reads, and the stand-ins, to the runner's source at
`RUNNER_COMMIT` of `tests/runner_checkout.py` (`git show` in the checkout
`ETHERNITY_CLOUD_RUNNER_PY` names, or one beside the repository; the tests
skip without one);
`test_run_ipfs.py` the IPFS API a request needs; `test_template_task.py` the
template's task, which sends the same way.
`test_command_help_and_signals.py` holds `--help` and `-h` of `ecld-init`,
`ecld-build` and `ecld-publish` (the use printed, status 0, the command's
module not imported, no file written, `VERSION` as it stood), `ecld-run` on a
pipe ended by a signal after its first lines (the pipe holds them), and, on a
platform that sends SIGINT to one process, a publish started with SIGINT
ignored ending on it through its `finally`. `test_info_registration_v4.py`
holds `ecld-info`'s registrations on ECImageRegistryV4 over a stand-in
registry: the lookups by name, `--name` before the configured hash, the
published, certified and key set lines and the session's, a twin's
`<project>-unsafe`, the trustedzone under `TRUSTED_ZONE_IMAGE`, a name with
no certified image, and the JSON's members.
`test_publish_execution.py` covers the publish's gate on the stored block
and `write_env` leaving exactly the `ENV_KEYS` variables in `src/.env`;
`test_publish_saved_state.py` the publish's notice, with saved state on, that
a new version starts with empty saved state.

## The fee per gas and its ceiling

`test_fee_ceiling.py` covers `commands/fees.py` through its three users,
with web3 replaced. The default ceiling and the priority fee of every
EIP-1559 network of the table are held by value. At the image registry's
transaction options (`ImageRegistry._transaction_options`, the module
imported from a directory holding a `.config.json`) and at the
SessionRegistry's fee fields (`session_registry.fee_fields`), each case on
both: Polygon Amoy's default ceiling of 64 gwei (a base fee of 29 gwei
gives `maxFeePerGas` 63.9 gwei, 30 is refused after one read of the block,
with one text for both sends; a fee equal to the ceiling is sent and a fee
one wei above it is refused);
`ECLD_MAX_FEE_PER_GAS` as the ceiling, above and below Polygon Amoy's
default and on every EIP-1559 network of the table; an empty value leaving
the default; a value that is not a positive whole number in up to 30 digits
alone (a number with spaces around it, one of 31 digits and one of 5000,
more than `int()` converts by default, included) refused with the variable
and the value named, before the block is read, and one of 30 digits taken as
the ceiling; a network of legacy transactions (bloxberg) taking its gas
price whatever the variable holds.
`ImageRegistry._send` raises above the ceiling, with nothing built or
signed. `ecld-publish`'s main
(`commands/publish.py`) runs in-process from the key to the publish script,
its network check answering the member, its image registry the real one
over the stand-in chain, the ownership check
and the publish script (which posts the session, pins the image and sends
the registration) replaced by recorders and every request of `requests`
recorded: above the ceiling (on Polygon Amoy, and on every EIP-1559
network at a base fee equal to its default ceiling), and on a variable it
cannot read, it stops at the step after the gas balance with the refusal
printed and exit code 1, having reached neither recorder, made no request
and signed nothing; at a base fee the ceiling admits it goes on to the
publish script; on bloxberg the step does not run.
`test_session_registry_fees.py` holds the SessionRegistry's fees at the
networks' default ceilings.

## The gas limit of the image registry's transactions

`test_registry_gas.py` runs the image registry's sends over the stand-ins of
`test_fee_ceiling.py`, whose contract function gives a gas estimate of
1,074,333 (the gas of the addImage of 2026-12-08 on the bloxberg testnet PoX
1.0 copy). On every network of the table a send (`ImageRegistry._send`) is
estimated from the publishing wallet and built with the estimate plus 30%
(1,396,632); `registerImage`, `setImageCert` and `changeImageRewardAddress`
take it too.
An estimate the node does not give (a revert, a node error) raises
`RegistryRefusal` with the transaction and the node's reason, with no nonce
or fee read and nothing built, signed or sent; a simulation that reverts
raises it before the estimate is asked. The only integer of
five digits or more in `image_registry.py` is the 21000 of a plain transfer.
