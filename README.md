
<p align="center">
  <a href="https://ethernity.cloud" title="Ethernity Cloud">
    <img src="https://ethernity.cloud/images/dark_gradient_logo.svg" alt="Ethernity Cloud logo" width="244" />
  </a>
</p>

<h3 align="center">The Python implementation of the Ethernity CLOUD SDK protocol</h3>

# Ethernity Cloud SDK PY

This project provides a set of tools and scripts to work with the Ethernity Cloud SDK in a python environment.

## Table of Contents

- [Pre-requisites](#pre-requisites)
- [Installation](#installation)
- [Usage](#usage)
  - [Scripts](#scripts)
- [Project Structure](#project-structure)
- [Contributing](#contributing)
- [License](#license)

## Pre-requisites
Linux:
- build-essentials
- Python 3.10+
- docker 
- docker-compose

Windows:
- Python 3.13
- Docker Desktop

## Installation

To install the package and its dependencies, run:

```sh
python -m venv venv

source venv/bin/activate # for MacOS and Linux
venv\Scripts\activate # for Windows

pip install ethernity-cloud-sdk-py
```

## Usage

After installation, you can use the provided scripts to build, publish, and initialize your project.

## Operating System compatibility
The sdk has been tested on the following operating systems:
- Windows 10
- linux (Ubuntu 20.04)

## Blockchain compatibility
This release builds and publishes for the PoX 2.0 networks alone. A project
of a network whose PoX is not 2.0, a mainnet's among them, is built and
published with the 1.x package: `pip install "ethernity-cloud-sdk-py<2"`.
`ecld-init` offers every network of the table below; before anything else
`ecld-build` and `ecld-publish` refuse a network whose PoX 2.0 contracts this
release does not hold (`This release holds no PoX 2.0 contract of
<network>.`) and, by one read of its PoX, one whose `VERSION()` is not `2.0`
or whose image registry, or with saved state its state registry, is not the
release's.
- Bloxberg:
    - Testnet - PoX 2.0 `0x692De5b4...`, image registry ECImageRegistryV4
      `0xB7542D79...`, SessionRegistry `0xD072e752...` (rules per service),
      ValidatorRegistry `0xb45C7274...`, state registry `0x375C4812...`; the
      trustedzone `etny-pynithy-testnet-pox20`. CAS-attested: the securelock
      is provisioned by the ethernity-cas validator set.
      `ecld-publish` registers the image in the image registry before
      anything discloses its name, which makes the name the publishing
      wallet's; then registers the securelock session on-chain in the
      SessionRegistry, which takes it only from that wallet, resolves a CAS
      from the ValidatorRegistry (or `ECLD_CAS_ADDR=host:port`) for the
      compose and the certificate harvest, and links the session to the
      published image. `ecld-build` signs the securelock `--production`.
      The certificate is harvested on an SGX host or, without one,
      extracted by publickey.ethernity.cloud. `tests/e2e_testnet_cas.sh`
      runs the whole path -- init, build, publish, one task, and the CAS
      validators' verdict on it.
    - Testnet unsafe (no CAS) - the unsafe network beside the testnet (see
      "The testnets and their unsafe networks"); its contracts are not in
      this release yet.
- Polygon Amoy, LitVM LiteForge, Ethereum Sepolia (each with its unsafe
  network) and the IoTeX testnet: their PoX 2.0 contracts are not in this
  release yet.

### Scripts

- **Initialize**: To initialize the project, run:
  ```sh
  ecld-init
  ```
  at this step, all the initial configurations will be set up and the project will be ready to be built, published and run.

- **Build**: To build the project, run:
  ```sh
  ecld-build
  ```
    the project will be built and the docker repository output will be stored in the `registry/` directory. This is the stage where the backend functions are added to the secure images.
  Everything in `src/serverless` is published with the enclave image and
  readable by anyone, so the build stops, before it copies or builds
  anything, when the directory holds a file named `.env` or `.env.<anything>`
  at any depth, and names each such file; a secret belongs in the task's
  payload or input, which are encrypted for the enclave.

- **Publish**: To publish the project, run:
  ```sh
  ecld-publish
  ```
  Required after build, to build and integrate the secure certificates that will be used during executions and to register the project to the Ethernity Cloud Image Register.
  The publish first reads whether the network's image registry is seeding
  the owners of its securelock names (ECImageRegistryV4's `seedingOpen()`):
  such a registry refuses every securelock registration with `SeedingOpen()`
  until its owner closes seeding, so the publish stops there, naming
  `SeedingOpen()`, before anything is started; it stops too when the
  registry's answer cannot be read. A registry without seeding (V1 to V3)
  takes the publish as before.
  `ECLD_EPC_MIB` (the environment) is the EPC your securelock's work needs,
  in MiB, a whole number of 1 to 4,194,240; the publish stops at its start on
  any other value. Rounded up to units of 64 MiB, a need above one unit is
  recorded with the image on ECImageRegistryV4 (`setImageEpcUnits`), once,
  after the image's registration and before its certificate, and every
  runner's request for the image states at least that need. A need of one
  unit (64 MiB, or the setting left out) records none. The record is written
  once: a publish of an image whose recorded need equals the setting leaves
  it, and one whose recorded need differs stops, naming both. A registry
  without the record (V1 to V3) records no need, and the publish says so when
  the setting states one above a unit.
  The securelock's suite-2 key: the securelock prints `SUITE2_KEY:0051:` and
  its 1,665-byte public key in lower-case hex beside its certificate at the
  harvest, from the seed its session injects (the secret `SUITE2_KEY`), or,
  on a network that signs its own certificate, from the key-generation
  module's derivation. On a network whose validator set is the ethernity-cas
  set (one with a SessionRegistry) the publish refuses, before anything
  starts, a session name that gets no key-set record (1 to 247 bytes and no
  `/`), waits up to 180 s for the members' record of the session's key set
  (`<session>/keyset/2` in the key store of the network's ValidatorRegistry),
  and writes the key set at the record's version (`setImageKeySet`) only
  where its SHA-256 is the record's; on an `-unsafe` network it writes it at
  keyVersion 1. The key set is written after the image's registration and
  before its certificate, read back every 15 s for up to 600 s until the
  registry answers its value, and held to the readers' checks; then the
  publish waits until the network's IPFS node holds the image's tree and its
  compose pinned (`pin/ls`, every 30 s for up to 3,600 s, with a line naming
  the node and the CID): the bootnode `ipfs.ethernity.cloud` where the
  publish runs its own IPFS node, else your own API. Only then is the
  certificate written, the PEM block alone. Without the harvest's key, with
  a key that is not the members', with another key set held for the image,
  on a registry without key sets and where a pin is not there within the
  wait, the publish stops and writes no certificate; run again, it goes on
  where it stood. A network that is neither CAS-attested nor `-unsafe` is
  refused before anything starts: a self-signing image of it would get no
  key set and no certificate. An image certified by an earlier publish is
  not harvested again: the publish goes on to its reward address
  (`REWARD_ADDRESS`, set at every run) and its link.
  The local harvest reads the securelock's output as it comes and ends the
  run, removing its container, once it holds the certificate and the
  `SUITE2_KEY:0051:` line, or 900 s after it began. The certificate
  extraction service's answer is read by its two members: `publicKey`, the
  certificate, and `suite2Key`, the harvest's line.

  The fixed start: `build/securelock/fixed-start/fixed_start.c` is linked into
  the extension the signer measures (`/lib/libbinary-fs.so`) with the
  securelock's header `securelock.h`: the enclave's interpreter is called with
  the ENTRYPOINT's vector (`/usr/local/bin/python -I
  /etny-securelock/securelock.py`), in the working directory
  `/etny-securelock`, and with `HOME=/tmp`,
  `OPENSSL_CONF=/etny-securelock/fixed-start/openssl.cnf`, `OPENSSL_MODULES`
  and `OPENSSL_ENGINES` at `/etny-securelock/fixed-start` (an empty file of
  the image and the directory that holds it alone) and the first entry of
  each of `ETNY_ORDER_ID`, `ECAS_ATTEST_SESSION`, `ECAS_ENCLAVE_NONCE`,
  `ECAS_CAS_QUOTE` and `ESR_CONTRACT_ADDRESS` its start's environment holds,
  and nothing else; the arguments, the environment and the working directory
  of the compose or of a CAS session reach neither the interpreter nor the
  securelock. A start that did not come through the launcher ends with status
  78. The image holds no certificate store of OpenSSL's own: the securelock
  dials an https URL, the chain's RPC, with certifi's roots alone
  (`bounded_http.tls_context`), and the freeze stage installs certifi.

  The file tree check covers the whole file system the enclave sees.
  `scripts/enclave-root.sh` assembles the enclave's files in a new directory,
  `/enclave-root`: the SCONE interpreter and its standard library without the
  static archive `libpython3.14.a`, without `ensurepip` (which holds a wheel
  of pip) and without the base image's
  site-packages (pip, setuptools, wheel, packaging); the freeze stage's
  site-packages, as pip installed the securelock's packages and the dApp's
  `requirements.txt`, without pip; `/etny-securelock` with the dApp's
  `serverless` package; the empty OpenSSL configuration; and the shared
  libraries the root's ELF files need and the root does not hold, which
  `fixed-start/elf_needed.sh` copies from the freeze stage's `/lib`,
  `/usr/local/lib` and `/usr/lib` and lists, with every ELF file's needed
  libraries and run paths, in the build's log. The build runs no PyInstaller.
  `binary-fs-build.sh` makes the binary-fs of that directory whole, and
  `fixed-start/tree_digest.sh` writes its digest, which the link line compiles
  into the measured extension with the session's name. Before it calls the
  interpreter's main the launcher reads the file system from `/` down and
  ends with status 78 (`the file tree is not the image's at <path>`) unless
  every entry is one the digest covers (a record per directory, per regular
  file with its size and SHA-256 and per symbolic link with its target, in a
  fixed order; `fixed_start.c` and `tree_digest.sh` state the records) or one
  the header excepts: `/dev` and `/proc`, which are not read; `/etc` with
  `hosts` and `resolv.conf` and no other name; `/app/<session>` with `ca.pem`
  and `cert.pem` and `/private/<session>` with `key.pem` and `SUITE2_KEY`,
  the files the CAS session places, and no other name. An added, removed or changed file, link
  or directory anywhere else is refused, as is an entry more than 64 names
  below `/`. The binary-fs holds no empty directory, so an empty directory of
  `src/serverless` is not in the image; a file that is neither a regular file
  nor a symbolic link, and a tree deeper than 64 names, fail the build. The
  session's name is letters, digits, dots, dashes and underscores alone
  (`build.render_securelock_dockerfile` raises `ValueError` otherwise). The
  freeze stage compiles site-packages with `unchecked-hash` bytecode headers,
  so that two builds of the same sources bake the same binary-fs.

  The securelock reads no `.env` file of its file system: it takes the order
  id from its environment and from the `.env` object of its store bucket
  (`load_node_env`, `read_env_file` over the bytes `answered.stored` reads), and no
  securelock source imports dotenv, so the image installs no python-dotenv (a
  backend that imports it lists it in `src/serverless/requirements.txt`). No
  `.env` file is built into the image: the build directory's `src/`,
  `scripts/` and `fixed-start/` hold none and the Dockerfiles and the build
  scripts name none. `tests/test_securelock_env_files.py` fails on a source
  of the securelock or of the scaffold's `src/serverless` that loads a `.env`
  file (`load_dotenv`, `find_dotenv`, `dotenv_values` or `DotEnv` on a path, a
  file opened by a `.env` name), on an import of dotenv, on python-dotenv in a
  pip line and on a `.env` file in those trees and lines.

  What the publish measures: `ecld-build` records the securelock it pushed in
  `.config.json` (`SECURELOCK_IMAGE_DIGEST`, the digest of the pushed
  manifest, and `MRENCLAVE_SECURELOCK_SIGNED`, the MRENCLAVE it was signed
  with). The publish serves the build's own image tree (`build/registry`)
  from a registry container of the project's own, `ecld-registry-<project>`,
  on the loopback interface at a port free there, pulls and measures the
  enclave from there, and refuses to publish when that tree serves another
  digest or the measurement is not the recorded signed MRENCLAVE: a build of
  another project on the same machine in between does not reach the session.
  The shipped compose keeps `localhost:5000`, where a node's registry
  answers. The registry container is removed when the publish ends, on
  success and on failure alike; the publish's IPFS node is removed too,
  unless the publish ends between the image's registration and its
  certificate, when it stays running as the registered image's source (see
  "How the image reaches the network"). A project built by an SDK older than
  these records is refused with a message to run `ecld-build` with the
  current SDK.
  The build records the network and the template it was made for, the
  state registry it bakes, and the trustedzone it bundles (the SDK
  registry's tag, the digest pushed into the tree and the measurement the
  image is signed with); the publish refuses a project set to another
  network or template, or with saved state to another state registry. Before
  its first send it also measures the bundled trustedzone as it measures the
  securelock, under the composes' heap of 512M, and finds the measurement
  among the rules of the trustedzone's session in the SessionRegistry (on an
  `-unsafe` network, in the measurement the trustedzone's newest certificate
  records); reads the latest version of the securelock's session name, and
  stops where it holds another body ("this session name is in use, run
  ecld-build again"); refuses an image registry that holds no key sets; and
  holds the wallet's balance to the publish's 4,000,000 gas at the fee
  ceiling. `ecld-init` run again keeps `VERSION` and every file of `src/`
  that stands, and says so.
  `DEVELOPER_FEE` in `.config.json` is your fee as the image's publisher, in
  percent of each task's base price (the node's price): the network adds it to
  what the dApp user pays and pays it to the image's reward address when the
  task is validated. Default 0; the registry accepts up to 15, and the fee is
  fixed once the image is registered. The reward address is the publishing
  wallet unless `REWARD_ADDRESS` names another one; the image's owner can
  change it later with the registry's `changeImageRewardAddress`.

  How the image reaches the network: unless `.config.json` names an IPFS API
  of your own (`IPFS_ENDPOINT`, or `ECLD_IPFS_ENDPOINT` in the environment),
  the publish runs its own IPFS node in docker (`ipfs/kubo`), adds the image
  and its compose there and peers it with the network's bootnode, and writes
  the certificate only once the bootnode holds both pinned. An endpoint naming `ipfs.ethernity.cloud` counts as
  no endpoint (configs written by earlier versions of `ecld-init`): the
  publish runs its own node. For an API of your own that requires one,
  `IPFS_TOKEN` (or `ECLD_IPFS_TOKEN`) is sent verbatim as the `Authorization`
  header, on the image upload and on the session body's add alike; your own
  node needs none. The image registry records images before their
  certificate: the publish registers the image from your wallet first (`registerImage`, with your node's address),
  has the certificate extracted (on your SGX host, or by
  publickey.ethernity.cloud, which fetches the image from your node or the
  bootnode and reports its progress) and writes it from the same wallet
  (`setImageCert`). Keep the publish running until it prints the registration:
  your node is the image's first source, named on chain by its peer id. A
  publish that ends in between (an extraction that failed, an interrupt)
  leaves its node running, the docker container `ecld-kubo-<project>`, so
  the registered image stays fetchable from the peer id on chain; the next
  publish of the project takes that node over ("IPFS node of the previous
  publish kept", starting it again when a restart of docker stopped it),
  finds the image already registered and continues to the certificate, and
  keeps the node in turn should it end before the certificate.
  `docker rm -f -v ecld-kubo-<project>` stops it and removes its IPFS repo;
  a node started afresh has
  another peer id, which matches nothing on chain, and the image must then be
  rebuilt. `ECLD_KUBO_SWARM_PORT` (default 4001) is the port
  your node publishes when it is free; when another container holds it, the
  node runs without a published swarm port and is reached over the connection
  it opens to the bootnode, as a node behind NAT is. `ECLD_IPFS_PEERS`
  (comma-separated multiaddrs, default the bootnode) are the peers it keeps
  connected to, and `ECLD_KUBO_IMAGE` (default `ipfs/kubo:release`) the
  docker image it runs. The publish waits up to three minutes for the
  extraction service to queue the image from the chain event before posting
  the hash itself.

  The fee per gas: on a network that sends EIP-1559 transactions (Polygon
  Amoy, Ethereum Sepolia, LitVM LiteForge, the IoTeX testnet)
  every transaction of the publish offers the latest block's base fee plus a
  tenth, plus the network's priority fee (32 gwei on Amoy), as its
  `maxFeePerGas`, and none is sent above a ceiling. The default ceiling is
  the network's: 64 gwei on Amoy, which admits a base fee up to 29.09 gwei,
  15 on Sepolia, 2 on LitVM LiteForge and 1500 on the IoTeX testnet. `ECLD_MAX_FEE_PER_GAS` in the environment, a positive whole
  number of gwei, is the ceiling instead, on whichever of those networks the
  publish runs:
  ```sh
  ECLD_MAX_FEE_PER_GAS=600 ecld-publish
  ```
  On Windows, in PowerShell and in cmd.exe, where it stays set for the rest
  of the session:
  ```powershell
  $env:ECLD_MAX_FEE_PER_GAS = "600"; ecld-publish
  ```
  ```bat
  set "ECLD_MAX_FEE_PER_GAS=600" && ecld-publish
  ```
  The quotes of the cmd.exe form keep the space before `&&` out of the
  value: `set ECLD_MAX_FEE_PER_GAS=600 && ecld-publish` stores `600` with a
  space after it, which is refused.
  `ecld-publish` checks the fee right after the gas balance, before it posts
  a session, pins the image or sends a transaction, and again at each send,
  from the base fee of the block that is the latest then. Above the ceiling
  it stops with exit code 1 and a message that states the base fee, the fee,
  the ceiling and what set it (`Polygon Amoy: a base fee of 30 gwei puts
  the fee per gas at 65 gwei, above the network's default ceiling of 64
  gwei (ECLD_MAX_FEE_PER_GAS sets another, in whole gwei)`). A value of the
  variable that is not a positive whole number in up to 30 digits alone
  (`500 gwei`, `1.5`, `0`, a number with spaces around it) stops it the same
  way, with the variable and the value named; an empty one leaves the
  network's default. A network that sends legacy transactions (bloxberg)
  pays its fixed gas price and does not read the variable.

  The gas limit: each image registry transaction of the publish carries the
  node's gas estimate for it plus 30%, on every network. A transaction the
  node gives no estimate for would revert, and the publish stops with the
  node's reason before it signs or sends it.
  `ecld-run` and the dApp's `src/ethernity_task.py` send through the runner
  (ethernity-cloud-runner-py), which bounds the fee of its own transactions,
  and the same variable sets another ceiling. Runner 0.5.38 is the first that does both; this package requires
  the runner of the PoX 2.0 line, 2.0.0b2 up to below 3.0.0.

- **Test (local, no chain)**: To run your backend locally with the enclave's own
  executor — no SGX, no gas, instant — run:
  ```sh
  ecld-test 'hello("World")'
  ecld-test --file payload.py
  ecld-test --input data.json 'process(___etny_data_set___)'
  ```
  This validates the *call* (function names, arguments, result wiring) before a
  single on-chain request is paid for. If your dApp uses ESR (Enclave State
  Registry), state is emulated locally and **on by default**: `StateRegistry`
  get/commit, ownership/ACL, and `task_caller()` all work in-process against an
  in-memory registry, and persist between runs in `.ecld-esr-local.*.json`. The
  task caller defaults to your developer address; override it with `--caller`.
  `ecld-test serve` starts a local API so the runner's LOCAL mode drives your
  real integration end to end. Exit code 0 on `SUCCESS`, 1 otherwise.

- **Run (on the network)**: To submit a payload to the network and print the
  decrypted result, run:
  ```sh
  ecld-run 'hello("World")'
  ecld-run --file payload.py
  ecld-run --input data.json 'process(___etny_data_set___)'
  ecld-run --json 'esr_increment()'
  ```
  This is the network-side sibling of `ecld-test`: instead of executing locally
  it drives the runner end to end — encrypt → on-chain request → payload intake
  → wait for a node → download and decrypt the result. The task's artefacts go
  through the bootnode's payload intake; `--ipfs <url>` uploads and reads them
  through a Kubo RPC API of your own instead (e.g. `http://127.0.0.1:5001`;
  `/api/v0` is appended when the URL does not end in it), with `--ipfs-token`
  (or `ECLD_IPFS_TOKEN`) sent verbatim as its `Authorization` header when that
  API requires one. It **costs gas and needs a funded
  key**. Network and enclaves come from `.config.json` (`BLOCKCHAIN_NETWORK`,
  `PROJECT_NAME`, `TRUSTED_ZONE_IMAGE`), overridable with
  `--network`/`--securelock`/`--trustedzone`; the signing key is
  `ECLD_PRIVATE_KEY` (plaintext) or the encrypted `ENC_PRIVATE_KEY` unlocked with
  `ECLD_KEY_PASSWORD` (or an interactive prompt). Resources are tunable with
  `--task-price`/`--cpu`/`--memory`/`--storage`/`--bandwidth`/`--validators`;
  `--task-price` takes a fractional price in tokens (`2.5`), passed as given;
  no runner-py up to 0.5.38 can encode a fractional price into its request
  (`uint8 _maxPrice`): on a network with an ERC-20 token it sends the
  `approve` transaction first and fails at the request, so use whole tokens
  until a runner that takes a fractional price is released.
  The execution object (below) comes from `.config.json`, the `EXEC_*`
  variables over it, and the flags `--mode`, `--duration-hours` (`--duration`),
  `--parallelism`, `--max-gflops`, `--headroom`, `--expected-inputs`,
  `--keep-open` / `--no-keep-open`, `--renew` / `--no-renew`,
  `--max-renewals`, `--expected-commits` over both;
  `--relays-per-hour` replaces its computed default. An unknown option is a
  usage error. The claims flags, the same in ethernity-cloud-sdk-js's
  `ecld-run`, go to the runner: `--bid-wei <wei>` (the bid per CU-hour, in
  wei of the network token) adds the request with V2 terms, whose GFLOPS
  ceiling is `--max-gflops` and whose relays per hour are
  `--relays-per-hour` (or its default), with `--bid-ceiling-wei` (the most a
  raise of the bid goes to), `--escrow-wei` (the most the add pulls),
  `--required-gflops`, `--gas-level` (1e18 when not given) and `--epc-mib`
  (the EPC the task needs, in MiB; the runner states it in units of 64 MiB,
  at least one, and at least the dApp's recorded need); each of them needs
  `--bid-wei`, and a value outside the runners' bounds is a usage error
  (exit 2). `--min-node-score <0-5.00>` and `--allow-marked-image` are the
  claims path's own options. On a network that serves requests by claims
  the runner refuses a run without `--bid-wei` before anything is sent, and
  `ecld-run` prints that refusal and exits 1.
  `--input <file>` / `--input-text <string>` send the task's input dataset, read
  as `___etny_data_set___` (`ecld.input`); it travels encrypted, and the
  trustedzone checks it against the sha256 the request carries.
  Exit code 0 on a `SUCCESS` task result, 1 otherwise; a task that raised in the
  enclave prints its task code (e.g. `4 (BASE_EXCEPTION)`) and the traceback as
  its result. (`python src/ethernity_task.py`
  remains available as a scriptable template if you prefer driving the runner yourself.)
  `--unsafe` runs the network's `-unsafe` variant (see below).

- **Execution (how an order runs)**: `ecld-init` writes an `EXECUTION` block to
  `.config.json` with every key of the execution object
  (pox-smart-contract-litvm `spec/execution-spec.json`, shared with the runners and the JS SDK):
  ```json
  "EXECUTION": {
    "mode": "task",
    "durationHours": 1,
    "parallelism": 1,
    "maxGflops": 0,
    "headroomPercent": 25,
    "session": { "expectedInputs": 1, "keepOpen": false, "renew": false, "maxRenewals": 0 },
    "esr": { "expectedCommits": 0 }
  }
  ```
  `mode` is `task` (one payload run per order) or `session` (the order stays
  open for inputs); `durationHours` the order duration, 1-65535;
  `parallelism` the orders opened at once, each its own enclave; `maxGflops`
  the largest node paid for, in GFLOPS (one CU is 100 GFLOPS), 0 = any node;
  `headroomPercent` the margin over the quoted price, 0-100;
  `session.expectedInputs` the inputs the dApp expects to send, 1-256;
  `session.keepOpen` keeps the session open until the dApp closes it;
  `session.renew` opens a new order on another node when the session expires
  with inputs pending, `session.maxRenewals` (>= 1 when renewing) bounding
  the renewals; `esr.expectedCommits` the state commits the dApp expects to
  relay per order, 0-100. Unattended, each key is `ECLD_EXEC_<KEY>` (`ECLD_EXEC_MODE`,
  `ECLD_EXEC_DURATION_HOURS`, `ECLD_EXEC_SESSION_EXPECTED_INPUTS`, ... the
  `EXEC_*` names below with the `ECLD_` prefix); interactively the step asks
  for the mode and the duration, the session keys in mode `session` and
  `esr.expectedCommits` with ESR enabled. A missing key takes its default;
  strings are parsed into numbers and booleans before the check; an unknown
  key, or a value outside its bounds, is refused with the schema's message
  (`execution.durationHours must be an integer between 1 and 65535`), and so
  is an `EXEC_*` (unattended `ECLD_EXEC_*`) variable that is not one of the
  execution variables below. The session block is accepted in both modes and
  applied in mode `session`.
  `ecld-publish` exports the block to `src/.env` as `EXEC_MODE`,
  `EXEC_DURATION_HOURS`, `EXEC_PARALLELISM`, `EXEC_MAX_GFLOPS`,
  `EXEC_HEADROOM_PERCENT`, `EXEC_SESSION_EXPECTED_INPUTS`,
  `EXEC_SESSION_KEEP_OPEN`, `EXEC_SESSION_RENEW`, `EXEC_SESSION_MAX_RENEWALS`
  and `EXEC_ESR_EXPECTED_COMMITS`, and drops any other `EXEC_*` line of that
  file; `src/ethernity_task.py` reads them back
  (`execution.from_env(os.environ)`) and passes the object nested as
  `resources["execution"]`, with `durationHours` also as the flat `duration`
  a runner without the PoX 2.0 execution object reads. The relays an order
  needs per hour of its duration default to `1 + expectedInputs` rows, plus
  10 commits with ESR enabled (`execution.relays_per_hour`);
  `ecld-info execution` prints the block and that number, and
  `ecld-run --relays-per-hour N` replaces it. The
  runner takes the nested object and the relay rate once it carries the
  PoX 2.0 execution object; until then they are inert for `runner.run`.

- **The testnets and their unsafe networks**: `Bloxberg Testnet` (`BLOXBERG_TESTNET`)
  runs your securelock in an enclave
  attested through that chain's Ethernity CAS validator set, on nodes whose
  platform the CAS can attest (DCAP), and so do `LitVM LiteForge`, `Ethereum
  Sepolia` and `Polygon Amoy` once their PoX 2.0 is in this release. Each has
  an unsafe network beside it, `Bloxberg Testnet unsafe (no CAS)`
  (`BLOXBERG_TESTNET_UNSAFE`), `LitVM LiteForge unsafe (no CAS)`
  (`LITVM_LITEFORGE_UNSAFE`), `Ethereum Sepolia unsafe (no CAS)`
  (`ETHEREUM_SEPOLIA_UNSAFE`) and `Polygon Amoy unsafe (no CAS)`
  (`POLYGON_AMOY_UNSAFE`): the same chain, with contracts of its own, for
  hardware SGX platforms the CAS cannot attest (EPID-only,
  SGX1). No CAS: enclaves are debug-signed and self-signed from their
  measurement, so a result proves which image ran but not that an enclave ran
  it. No LAS either: neither the composes nor the image tree `ecld-build`
  bundles carry one. You choose an unsafe network by name, and the runner runs an `-unsafe`
  trustedzone on nothing else, so a dApp that runs without a CAS always says
  so in the network it names. A dApp publishes one securelock per network from
  two project directories with the same project name: the unsafe one is
  registered as `<project>-unsafe` and runs on the network's -unsafe
  trustedzone (`etny-pynithy-testnet-pox20-unsafe` on bloxberg).

- **Inspect (read-only)**: To read enclave and on-chain diagnostics — network,
  trustedzone/securelock registration, and ESR state — without spending gas, run:
  ```sh
  ecld-info
  ecld-info esr state --enclave <ESR wallet> --key <key>
  ecld-info esr list --enclave <ESR wallet>
  ```

## Usage

To use the SDK:
- after installation, run `ecld-init` to initialize the project
- in you workspace, you will find the `scr/serverless` directory, this contains a `backend.py` file. This file will be imported in the dApp images to provide the backend functions for calling from the frontend of your application, eg.:
```py
def hello(msg='World'):
    return "Hello "+msg
```
- a folder `src/serverless/svc` of services of the project's own is neither
  built nor published: `ecld-build` builds and pushes no image of it, and the
  compose `ecld-publish` publishes holds the services `las`,
  `etny-securelock` and `etny-trustedzone` (an unsafe network's no `las`) and
  no other, the same file as for the project without the folder. A node runs
  the services of an order and no other. Each command prints a notice once
  for the folder and goes on; its files are copied into the securelock image
  with the rest of `src/serverless`.

From your py application, using the ethernity cloud runner library, you will be calling the function as seen in the below example, where we pass `hello("World")` to be executed on the backend which will run in the Blockchain:
```py
import os
from getpass import getpass
from dotenv import load_dotenv

load_dotenv()

from ethernity_cloud_runner_py.runner import EthernityCloudRunner  # type: ignore
from ethernity_cloud_sdk_py.commands import execution
from ethernity_cloud_sdk_py.commands.private_key import PrivateKeyManager


def execute_task() -> None:
    code = 'hello("Hello, Python World!")'

    # The funded 0x key that pays for the order. ecld-publish exports it to
    # src/.env as ENC_PRIVATE_KEY, encrypted with your key password (as a
    # plaintext PRIVATE_KEY only when told not to encrypt it).
    private_key = PrivateKeyManager(getpass("Private key password: ")).decrypt_private_key(
        os.getenv("ENC_PRIVATE_KEY")
    )

    runner = EthernityCloudRunner(os.getenv("NETWORK_NAME"), os.getenv("NETWORK_TYPE"))
    runner.set_private_key(private_key)
    # The task's artefacts go through the bootnode's payload intake; a Kubo RPC
    # API of your own goes in runner.set_storage_ipfs(url, token) instead.
    runner.set_public_intake()
    runner.connect()

    # The execution object from the EXEC_* variables ecld-publish exported
    # (ethernity_cloud_sdk_py.commands.execution; see "Execution" above):
    # nested, and its durationHours as the flat duration a runner without
    # the PoX 2.0 execution object reads. Such a runner takes whole tokens
    # only as taskPrice: no runner-py up to 0.5.38 encodes a fractional
    # price (2.5).
    execution_config = execution.validate(execution.from_env(os.environ))
    resources = {
        "taskPrice": 8,
        "cpu": 1,
        "memory": 1,
        "storage": 1,
        "bandwidth": 1,
        "duration": execution_config["durationHours"],
        "validators": 1,
        "execution": execution_config,
    }
    # run(resources, securelock, protocol version, code, node, trustedzone):
    # the version is the protocol's, "v3", under which the image registry keys
    # the securelock; an empty node lets any node take the order.
    runner.run(
        resources,
        os.getenv("PROJECT_NAME"),
        "v3",
        code,
        "",
        os.getenv("TRUSTED_ZONE_IMAGE", ""),
    )


if __name__ == "__main__":
    execute_task()

```
- you are able to define the functions needed to be used in the backend, while making sure that the function that is script is compilable and that it exports the function that will be called from the frontend, in the above example, the `hello` function.

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.

## License

This project is licensed under the AGPL-3.0 License. See the LICENSE file for details.
