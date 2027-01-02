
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
      published image. A member's endpoint, and `ECLD_CAS_ADDR`, is a host of
      letters, digits, dots and dashes (1 to 253 of them) and a port from 1
      to 65535 in decimal digits: an endpoint of another form is passed over,
      and an `ECLD_CAS_ADDR` of another form ends the publish before anything
      is sent. `ecld-build` signs the securelock `--production`.
      The certificate is harvested on an SGX host: the certificate
      extraction service holds no key of this network's sessions and is
      not offered for it. `tests/e2e_testnet_cas.sh`
      runs the whole path -- init, build, publish, one task, and the CAS
      validators' verdict on it.
    - Testnet unsafe (no CAS) - the unsafe network beside the testnet (see
      "The testnets and their unsafe networks"); its contracts are not in
      this release yet.
- Polygon Amoy, LitVM LiteForge, Ethereum Sepolia (each with its unsafe
  network) and the IoTeX testnet: their PoX 2.0 contracts are not in this
  release yet.

The payload a dApp takes, one rule for every command and every securelock:
a payload is one call of a function of the dApp's backend, or of the SDK's
result and read calls, with literal values, and a session's payload is the
one assignment of its input handler (see "Test"); a dApp of an unsafe
network (see "The testnets and their unsafe networks") that keeps no saved
state runs its payload as a script.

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
    the project will be built and the image tree stored in the `build/registry/` directory. This is the stage where the backend functions are added to the secure images.
  The securelock's heap is `.config.json` `MEMORY_TO_ALLOCATE` (`<n>G` or
  `<n>M`), which `ECLD_MEMORY_TO_ALLOCATE`, else the build's question, gives
  at a project's first build (1G where neither names one). `ecld-build`
  says what that heap holds of an order's files: the largest payload and
  input, of one size, it holds with both files' bytes and both their texts
  beside 256 MiB for the interpreter and the modules it loads, as text of
  one-byte characters and as text of four-byte characters, in bytes and in
  MiB (1G: 201,326,592 and 80,530,636 bytes; 512M: 67,108,864 and
  26,843,545; 256M: none). It prints nothing where the second is
  104,857,600 bytes or more, the most a file of an order may hold, one line
  where the first is and the second is not, and a WARNING where the first is
  below it: an order with larger files ends with no result. It refuses
  nothing.
  Everything in `src/serverless` is published with the enclave image and
  readable by anyone, so the build stops, before it copies or builds
  anything, when the directory holds a file named `.env` or `.env.<anything>`
  at any depth, and names each such file; a secret belongs in the task's
  payload or input, which are encrypted for the enclave. It then prints every
  file and link of `src/serverless` it bakes, hidden ones among them, and
  stops at a file named `.env*`, a key file (`*.pem`, `*.key`, `*.p12`,
  `id_*`) or a file of a package index's or a host's credentials
  (`.npmrc`, `.netrc`, `pip.conf`, `.pypirc`) and at a link whose target leads out of `src/serverless` (an
  absolute one, or one that leaves the directory), unless `ECLD_BAKE` names
  it: paths under `src/serverless`, commas between them
  (`ECLD_BAKE=certs/ca.pem,data/link`). `ECLD_BAKE` admits no `.env` or
  `.env.<anything>`. A link is baked as a link; an empty directory is said
  and not baked, the image holds none; an entry that is neither a file, a
  directory nor a link, one more than 64 names below the enclave's root and
  one whose path in the enclave takes 4,096 bytes or more stop the build,
  each in its own words, before docker runs.
  The build's docker objects are its own: a registry `ecld-build-<project>-registry`
  on 127.0.0.1 at a port free there, whose storage is copied out as
  `build/registry` and which is removed with its storage and the tags of its
  address when the build ends, on success and on failure alike; the
  container `ecld-build-<project>-read` it reads its images with; and the
  images `etny-securelock-base`, `etny-securelock-serverless` and
  `etny-securelock`. It touches no other container or image of the machine
  (a registry of your own, a node agent's containers). Every docker command
  runs from an argument list, and one that fails ends the build with its
  reason. A project without `Dockerfile.serverless` or `requirements.txt`
  builds. In the image's freeze stage `src/serverless/requirements.txt`,
  where it stands, is installed after the securelock's own packages and its
  failure ends the build, the backend is imported (`import
  serverless.backend`), so a package it needs that no requirement installs
  ends the build there, and the build prints the packages the enclave's
  site-packages holds as pip resolved them. The signing key is made in a
  stage of its own, from which the published image copies nothing: the
  signed interpreter alone leaves the stage that holds the key. The build
  records the digest of each of the three images it pushes into the tree,
  the securelock, the trustedzone and, but on an `-unsafe` network, the LAS.
  What the build pins: the SCONE cross compiler, `python:3.14-alpine` and
  the SCONE Python base by digest; the build's registry as `registry:2` by
  the digest a node agent runs; the LAS by its tag and digest
  (`build.LAS_IMAGE`), and the publish's Kubo by digest
  (`local_kubo.KUBO_IMAGE`); the securelock's 46 packages from wheels, each
  by the SHA-256 of its file (`build/securelock/requirements.txt`, installed
  with `--require-hashes`), and your `requirements.txt` after them. The
  trustedzone is pulled by its network's tag, which the network's pipeline
  moves at each registration; the build records the digest the pulled image
  has in the tree (`TRUSTEDZONE_IMAGE_DIGEST`), and the publish holds the
  tree to it, as to the LAS's. The packages `apk`
  installs in the images are not pinned by version: Alpine's repositories
  keep one version of a package for a release, so a line naming a version
  fails every build after that package's next update, and `apk` verifies
  each package against the release's keys, which the base images, named by
  digest, hold. The build's log lists the shared libraries the enclave's
  root takes from the freeze stage, with what every ELF file of the root
  needs.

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
  `/`). Before the harvest it waits until the members hold the session: it
  reads their record of the session's key set (`identityKey` of
  `<session>/keyset/2` in the key store of the network's ValidatorRegistry)
  every 5 s until it holds a version, for up to 1,800 s, with a line every
  60 s, and at the bound it stops (`the members recorded no key set of the
  session <session> within 1800 s: ...`); run again, it goes on from there.
  After the harvest it reads that record again, every 5 s for up to 180 s,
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
  not harvested again: the publish goes on to its link. `REWARD_ADDRESS`,
  where it is set, is held to an address that is not the zero address
  before the registration is sent, and is set with the registration, before
  the certificate, at every run, sent only where the registry holds
  another: the PoX keeps the reward address the registry answers at the
  first request that names the image, and a request by name needs the
  certificate. Directly after the registration the RPC can answer from the
  state before it: the reward address's read answering `Image not found`,
  the EPC need's simulation reverting `ImageEpcRefused(<hash>, 1)` and the
  session's simulation reverting `NotImageNameOwner(<project>, 0x0,
  <wallet>)` are made again every 15 s for up to 600 s before they are taken
  as refusals.
  The local harvest reads the securelock's output as it comes and ends the
  run, removing its container, once it holds the certificate and the
  `SUITE2_KEY:0051:` line, or 900 s after it began. On a CAS-attested
  network a harvest whose output holds a member's answer that it does not
  hold the session or the service (`session or service (was )?not found`, in
  any case) is made again 60 s later, while that fits inside the same
  1,800 s. Any other failed harvest prints the last 15 lines of the
  enclave's output and stops the publish with status 1 (`the harvest gave no
  certificate: <its last line>`). The certificate extraction service is
  offered only on an `-unsafe` network, where the machine has no
  `/dev/sgx_enclave`: `ECLD_REMOTE_CERT_EXTRACTION=always` uses it without a
  question and `never` stops the publish with status 1; else the question is
  asked at a terminal, `ECLD_ASSUME_YES` of 1, true or yes answering yes, and
  no stops the publish with status 1, the image registered without its
  certificate. Without a terminal (or with `ECLD_NON_INTERACTIVE` of 1, true
  or yes) the question cannot be asked: the publish stops with status 2 and
  says to set `ECLD_REMOTE_CERT_EXTRACTION=always`. The service's answer is
  read by its two members: `publicKey`, the certificate, and `suite2Key`, the
  harvest's line. `ECLD_ASSUME_YES` and `ECLD_NON_INTERACTIVE` are on for
  `1`, `true` or `yes`, in any case, in every command that reads them; any
  other text is off.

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
  `requirements.txt`, without pip; `/etny-securelock`, which holds the
  securelock's modules and data and the dApp's `serverless` package and
  nothing else (the template `securelock.py.tmpl` and the build scripts stand
  in `/etny-securelock-build` of the build's stages, outside the root, and
  `ecld-test`'s local API and state emulation in the SDK's `commands/local`,
  outside the image); the empty OpenSSL configuration; and the shared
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
  `hosts` and `resolv.conf` and no other name; `/run` with the directory
  `ecld` and no other name, and that directory with the store's credential
  file `store.json` or with nothing; `/app/<session>` with `ca.pem`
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

  The node's object store: the securelock makes its one store client of the
  credential in `/run/ecld/store.json`, a file the node agent mounts
  read-only into the securelock's container: one JSON object of `accessKey`
  and `secretKey`, read once (`src/store_credential.py`). Where the file is
  absent, unreadable, too large or of another form the client is made of the
  reader's own pair. One log line says which, `store credential: file
  (/run/ecld/store.json)` or `store credential: literal
  (/run/ecld/store.json: <reason>)`, and no line holds a key. The securelock
  puts in the order's bucket `securelock.ready`, `securelock.heartbeat`,
  `run.started`, `session.ready`, `session.output.<n>`, `result.trustedzone`,
  `result_code.trustedzone` and, for a saved state it asks for,
  `state.want.<cid>`; it puts nothing else and removes nothing, and its
  certificate is printed in its log alone. A call the store does not answer
  is made again every second, except a heartbeat's put, which the next beat
  follows, and the read of `.env` over a host name the resolver does not know,
  which ends the start with status 0. No answer is, beside a connection that
  fails, an answer of status 499 or of 500 and above, whatever its body says,
  an answer of a put, a read or a presence check of an object that carries no
  ETag, as a store that is ending gives it with nothing done, and an object's
  bytes that end before the length their answer names. A call the store
  refuses (status 403) is made again as one that got no answer is: the
  securelock has no end of its own there and ends with its order.
  `/run/ecld` is a host path of the binary-fs, which SCONE requires to be
  there when the enclave starts: the image holds the directory, empty, and a
  container nothing is mounted into, the publish's harvest among them, starts
  on it. The securelock's process runs as root, and the scaffold's
  `Dockerfile.serverless` names no `USER`. On a node the securelock's
  container holds no Linux capability and gains none (`cap_drop: ALL`,
  `no-new-privileges`): a program of a dApp that needs one, to listen on a
  port below 1024 or to change a file's owner, does not get it. The services
  `etny-trustedzone` and `las` of an order are taken on a node from the compose
  registered with the certified trustedzone image the project bundles: no
  value a project writes for those two services in its own compose is used
  there.

  What the publish measures: `ecld-build` records the securelock it pushed in
  `.config.json` (`SECURELOCK_IMAGE_DIGEST`, the digest of the pushed
  manifest, and `MRENCLAVE_SECURELOCK_SIGNED`, the MRENCLAVE it was signed
  with), and the digests of the trustedzone and the LAS it pushed
  (`TRUSTEDZONE_IMAGE_DIGEST`, `LAS_IMAGE_DIGEST`). The publish serves the
  build's own image tree (`build/registry`) from a registry container of the
  project's own, `ecld-registry-<project>`, on the loopback interface at a
  port free there, pulls and measures the enclave from there, and refuses to
  publish when that tree serves another digest of any of the three or the
  measurement is not the recorded signed MRENCLAVE: a build of another
  project on the same machine in between does not reach the session.
  The image's ENTRYPOINT, the securelock session's `command:` with its
  `pwd:` and the composes' command of `etny-securelock` state one vector,
  `/usr/local/bin/python -I /etny-securelock/securelock.py` in
  `/etny-securelock`, and the composes' command of `etny-trustedzone` is
  `/usr/local/bin/python -I /etny-trustedzone/trustedzone.py`, as its image
  and its session state it. The session's body is written with LF line ends
  on every machine: its bytes are what the members hash and the
  registration sends.
  With saved state on, the publish says before the registration that the
  version starts with empty saved state (a new version is a new enclave
  identity with a state wallet of its own) and how many keys the state
  wallet of the version before committed (the state registry's
  `keyCount`); where it committed any, a terminal is asked whether to go on,
  and without a terminal the publish goes on.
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
  Before its first send the publish also holds the image to the sizes the
  network's nodes and validators take, as the IPFS API it adds the image to
  states them: the root of the image tree states at most 2,147,483,648 bytes,
  its block's length and the sizes its links state, and the shipped compose
  is one block of at most 17,409 bytes, whose content, the compose's text, a
  validator takes up to 16,385 bytes and a node up to 16,384. Outside one of
  them it stops with status 1 and one sentence that names what it measured and
  the bound, with nothing sent and nothing uploaded; else it says what the
  tree's root states. `ecld-build` adds nothing to IPFS and says no such size.
  `DEVELOPER_FEE` in `.config.json` is your fee as the image's publisher, in
  percent of each task's base price (the node's price): the network adds it to
  what the dApp user pays and pays it to the image's reward address when the
  task is validated. Its bound is the registry's own, `maximumFee()` (15 on
  ECImageRegistryV4), read before anything is started: a `DEVELOPER_FEE`
  that is no whole number from 0 to it ends the publish with nothing
  started. Unset or empty, it is asked at a terminal (an empty answer is 0,
  any other outside the bound is asked again) and is 0 without one, said in
  one line; the publish keeps it in `.config.json`. The fee is fixed once
  the image is registered. The reward address is the publishing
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
  has the certificate extracted (on your SGX host, or, on an `-unsafe`
  network from a machine with no SGX device, by publickey.ethernity.cloud,
  which fetches the image from your node or the bootnode and reports its
  progress) and writes it from the same wallet
  (`setImageCert`). Keep the publish running until it prints the registration:
  your node is the image's first source, named on chain by its peer id. An
  interrupt, end or hang-up signal ends the publish as Ctrl+C does, a
  publish started in the background with the interrupt ignored included: the
  build's registry and the harvest's container are removed and the node is
  released. A publish that ends in between (an extraction that failed, an
  interrupt) leaves its node running, the docker container `ecld-kubo-<project>`, so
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
  connected to, and `ECLD_KUBO_IMAGE` (default `ipfs/kubo` by the digest
  `local_kubo.KUBO_IMAGE` names) the docker image it runs. The publish
  waits up to three minutes for the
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
  single on-chain request is paid for.
  A dApp takes a payload of one form: one call of a function that src/serverless/backend.py declares, or of the SDK's result and read calls, with literal values: hello("World"), ___etny_result___(hello("World")), esr_fetch('profile'). The securelock reads the payload, calls the function itself with those values and evaluates nothing of the payload. A script, a --file that holds more than that one call, a function written into the payload and a call of esr_grant, esr_revoke, esr_set_public_read or esr_transfer end with task code 5 over "PAYLOAD_NOT_DEFINED: the payload is not one call of a backend function with literal arguments"; the order is paid as run. A session's payload names its input handler, a function of the backend: ecld.on_input = handler. ecld-test runs a plain task and no session. The one other road is that of "Blockchain compatibility".
  `ecld-test` and `ecld-test serve` hold a payload to that form, as the
  securelock does, by the project's network and saved state
  (`.config.json` `BLOCKCHAIN_NETWORK`, `ESR.enabled`; a directory without
  a `.config.json` holds it to the form). Where the project's saved state
  is on and the environment holds no `ESR_CONTRACT_ADDRESS`, they set it,
  for their own process alone, to the state registry of the
  local emulation; a value the shell sets stands, and an empty one ends
  with task code 32 as it does in the enclave. A session's payload is the
  assignment alone, so no code of the
  customer's runs in the session's first run and the first run makes no
  save; each input is given to the backend's handler as a string. If your dApp uses ESR (Enclave State
  Registry), state is emulated locally and **on by default**: `StateRegistry`
  get/commit, ownership/ACL, and `task_caller()` all work in-process against an
  in-memory registry that emulates the release's EnclaveStateRegistry (each
  task a run of the state module of its own, its saves landed as the PoX lands
  them), and persist between runs in `.ecld-esr-local.*.json`. The
  task caller defaults to your developer address; override it with `--caller`.
  `ecld-test serve` starts a local API so the runner's LOCAL mode drives your
  real integration end to end. It answers this machine alone, on whatever
  address `--host` binds it to: a request from a peer whose address is not a
  loopback address, one whose `Host` is not loopback (`localhost`,
  `127.0.0.1` or `[::1]`, any port), and one whose `Origin` is not http or
  https on a loopback host (a web page's, `null` among them), is answered
  403 before its body is read; a request without an `Origin`, a program's,
  passes from a loopback peer with a loopback `Host`, and an `Origin` that
  passes is echoed in `Access-Control-Allow-Origin`. Exit code 0 on
  `SUCCESS`, 1 otherwise; a code the network would record is named by the
  sixteen task codes the trustedzones take of a securelock, and an order
  whose program fails is paid as run.

- **Run (on the network)**: To submit a payload to the network and print the
  decrypted result, run:
  ```sh
  ecld-run --ipfs http://127.0.0.1:5001 'hello("World")'
  ecld-run --ipfs http://127.0.0.1:5001 --file payload.py
  ecld-run --ipfs http://127.0.0.1:5001 --input data.json 'process(___etny_data_set___)'
  ecld-run --ipfs http://127.0.0.1:5001 --bid-wei 5000000000000000000 'hello("World")'
  ecld-run --ipfs http://127.0.0.1:5001 --json 'hello("World")'
  ecld-run --ipfs http://127.0.0.1:5001 --mode session --send first --send second 'ecld.on_input = handler'
  ecld-run --ipfs http://127.0.0.1:5001 --attach 1234
  ```
  A node whose offer is above a request's ceiling (`--max-gflops`) does not
  take the request, and with no ceiling the escrow is counted for the
  pricing's default; the part of it the order does not use comes back at the
  settlement.
  This is the network-side sibling of `ecld-test`: instead of executing locally
  it drives the runner (ethernity-cloud-runner-py) end to end — encrypt →
  add the request on chain → wait for a node → download and decrypt the
  result. A request's files go to an IPFS API you name: `--ipfs <url>`, a
  Kubo RPC API (`/api/v0` is appended when the URL does not end in it), with
  `--ipfs-token` (or `ECLD_IPFS_TOKEN`) sent verbatim as its `Authorization`
  header where it takes writes with a token; without `--ipfs` a run ends
  before anything is sent, and `--sessions` needs none. It **costs gas and
  needs a funded key**.
  Network and enclaves come from `.config.json` (`BLOCKCHAIN_NETWORK`,
  `PROJECT_NAME`, `TRUSTED_ZONE_IMAGE`), overridable with
  `--network`/`--securelock`/`--trustedzone`; the signing key is
  `ECLD_PRIVATE_KEY` (plaintext) or the encrypted `ENC_PRIVATE_KEY` unlocked with
  `ECLD_KEY_PASSWORD` (or an interactive prompt).
  `ecld-run` holds the payload it sends to the project's own securelock (no
  `--securelock`, or the name it takes without one) to the form of "Test",
  by the rule of "Blockchain compatibility" for the run's network and the
  project's saved state, with the names the text of
  `src/serverless/backend.py` gives (the file is read, not loaded), before a
  key is asked for: a payload outside it ends `ecld-run` with status 2 and
  nothing is sent. With `--securelock` of another dApp it checks nothing.
  The request: the flat `--cpu`, `--memory`, `--storage` (default 10) and
  `--bandwidth`, each 1 to 255; the execution object (below) nested, from
  `.config.json`, the `EXEC_*` variables over it, and the flags `--mode`,
  `--duration-hours` (`--duration`), `--parallelism`, `--max-gflops`,
  `--headroom`, `--expected-inputs`, `--keep-open` / `--no-keep-open`,
  `--renew` / `--no-renew`, `--max-renewals`, `--expected-commits` and
  `--expected-new-keys` over both; and the runner's settings each of these
  flags gives, under the runner's names: `--bid-wei` (the bid per CU-hour, in
  wei of the network token, 1 to 2^88 - 1), `--escrow-wei` (the most the
  add takes, 1 to 2^96 - 1), `--required-gflops` (0 to 65,535), `--gas-level`
  (10^18 to 2^128 - 1), `--epc-mib` (1 to 4,194,240; the runner states it in
  units of 64 MiB, at least the dApp's recorded need), `--relays-per-hour`
  (0 to 65,535, in the place of the execution's), `--allow-marked-image`
  and `--allow-large-files`. A value outside its bounds is a usage error
  (exit 2), and so is an unknown option. Without `--bid-wei` `ecld-run` asks
  the runner's `quote_task` and prints the price per CU-hour, the bid (the
  price and `headroomPercent` of it, rounded down) and the escrow before it
  sends that bid. The escrow the PoX takes at the add is the work, bid x
  GFLOPS x hours / 100 with GFLOPS the `--max-gflops` ceiling or, where it is
  0, the network's `gflopsMaxDefault`, then the network's, the validators'
  and the two images' fees of it and the chain fee of the request's rows,
  commits and new keys. A request of mode `task` is sent through the runner's
  `run()`. A name of no network of this release, and a network whose row
  holds no PoX, end `ecld-run` with status 1 before a key is asked for, over
  the sentence `ecld-build` and `ecld-publish` print of it. A loaded runner
  that lacks a call a task's run makes (`quote_task` only without
  `--bid-wei`) ends the run with status 2 before a key is asked for, over a
  line that names the call. On every road (a task, a session, `--attach`,
  `--sessions`) the PoX the loaded runner's own table names for the run's
  network is held to the PoX of this release's row: a runner that names
  another, or none, ends the run with status 2 before a key is asked for,
  over a line that names the network and both contracts, and so does a
  network the environment names (`NETWORK_NAME`, `NETWORK_TYPE`) that is no
  row's.

  A session: the mode `session` (`--mode session`, `EXEC_MODE`, or the
  `mode` of the `EXECUTION` block) sends the request through the runner's
  `run_session()`, after the quote of a session's request (its escrow is
  what the session's add takes). Each `--send <text>` is one input, sent in
  the order given, each after the answer to the one before, and each output
  is printed as its row gives it: its row, the input row it answers, its
  status, an error row's code and name, its `why` where its object did not
  open, and its text on a line of its own. A text that begins with a dash is
  given as `--send=<text>`. Before a key is asked for `ecld-run` refuses a
  session's run, with nothing read from the chain or sent: with `--input` or
  `--input-text`, which give a task's input dataset; with inputs the request
  does not take, `relays/h` x the hours rows in each direction with one of
  them kept for the close row (raise `--relays-per-hour`, or
  `--expected-inputs` where it is not given); with more inputs than a
  session takes, the most the schema gives `session.expectedInputs`; with a
  payload held to the form that is not a session's one assignment of a
  backend function (`ecld.on_input = handler`); with a
  loaded runner that holds no call a session's run makes; and with two of
  `--close`, `--terminate` and `--keep-open`. The runner's lines are printed
  as the run goes, and what an end bills is the runner's to say, in those
  lines. Once the session is open the order's line and its note name the
  order and what takes it up; a run that is killed prints nothing after
  them.

  The end, one rule for every run of a session: `--close` ends it by its
  close row: the session takes no further input, the inputs sent before it
  are served, and its result is the session's summary, which names the input
  rows no output answered; no close row is sent to a session whose inputs are
  closed, and where the rows bought leave no place for the close row the
  runner terminates the order in its place and says so. `--terminate` ends it
  by a termination: the session stops at once and an input not answered yet
  gets no answer. `--keep-open`, or a `session.keepOpen` of the execution
  where neither is given, leaves it as it stands, and `--no-keep-open` turns
  such a `keepOpen` off for the run. With none of them a run that opened the
  session ends it by its close row, and a run of `--attach` ends it by its
  close row after an input it sent and leaves it where it sent none. Two of
  the three flags together are a usage error. A run of mode session with no
  `--send` opens the session and leaves it open where a `keepOpen` and
  neither `--close` nor `--terminate` is given, and is a usage error
  otherwise. A run that leaves the session as it stands says so in its last
  line, with the order and the ways on; where an error of it says the
  session takes no input (its `reason` `terminated`, `closed` or
  `program-ended`) the run makes the close in its place, which sends no close
  row to a session whose inputs are closed and prints the summary.

  `--attach <order id>` takes a session order of this wallet up in the place
  of opening one, and asks for no payload and no securelock. It prints the
  order, the session's outputs and its state, then sends the inputs `--send`
  gives and ends by the rule above. `ecld-run --attach <order id>` reads the
  session and sends it no input and no close row; without `--send` it
  approves no order, and of an order that still waits for its approval
  `--close` and `--terminate` send nothing. With `--send` it approves the
  order where it still waits for its approval, which then runs and is paid
  by its hours, or rejects it where its end lies too near to run, and the
  runner says what became of its request. The runner's
  `cancel_request(<request id>)` returns the escrow of an order that waits
  for its approval without approving it. A handle of another order than the
  one named ends the run with status 1: the run sends that order nothing and
  makes no end of it. The runner terminates an order whose program ended
  before its session opened at the read that gives its notice, on a run that
  makes no end as well.

  The state's line of a run of `--attach` shows `get_status()`'s
  `session_status`, the number the PoX's `sessionOf` gives: 0 a session with
  no start, 1 running, 2 running with its inputs closed, 3 closed. With no
  `--send`, by what the order is: of a session that runs, `--close` sends the
  close row (or the runner terminates the order where the rows bought leave
  no place for it) and `--terminate` the termination, and each prints the
  summary once the order has ended; of a session whose inputs are closed, or
  that has ended, `--close` sends no close row and prints the summary once
  the order has ended, and `--terminate` terminates an order that runs and is
  not terminated, sends nothing for one terminated already and prints the
  summary, while the runner refuses the termination of an order that ended
  without one; of a session with no start, `--close` waits for one until the
  order's start deadline or its termination (a session that starts meanwhile
  is closed) and then ends over the runner's sentence, nothing sent, and
  `--terminate` terminates the order and prints its summary once it has
  ended; of an order that still waits for its approval, each ends over the
  runner's error. A refusal or an error of the end's call prints the
  runner's message and the line of a session left as it stands, and the run
  ends with status 1 and no summary.

  `--sessions` lists, through the runner's `list_sessions()`, the session
  requests of this wallet whose order is processing among the requests the
  RPC answers for the hours it reads, each with its order, its request, its
  escrow and whether the runner's key store holds its keys; it needs no
  `--ipfs`, no payload and no securelock, and sends nothing. The keys of a
  session's request are the runner's, kept where its key store keeps them
  (`~/.ethernity-cloud/keys`, or the directory `ETHERNITY_CLOUD_KEY_DIR`
  names): `--attach` reads a session where they are, and the runner's
  `terminate_order(<order id>)` ends a running order of this wallet without
  them.

  The waits: a task's run ends itself (the runner waits for a node's order
  and then for the result, each to its own bound); `--timeout <seconds>`
  ends `ecld-run`'s own wait sooner, by the machine's clock. In a session
  each answer is waited for to the order's end at the most, counted in the
  chain's time, and `--timeout` seconds of it sooner; the wait goes on while
  the RPC answers no read, and `--timeout` bounds neither the wait for a
  node, nor the wait for the session's start, nor the end's wait for the
  summary. Every wait of a session's run counts the chain's time and none
  the machine's clock, so an unattended caller bounds a run itself, and the
  interrupt's line names the order or the request the run left. An
  interrupt, end or hang-up signal ends a run as Ctrl+C does, with status
  130: a session's run leaves the session as it stands and names its order,
  one before the session is open names the request or the order it left,
  and a transaction handed over before the interrupt can still be mined. An
  output whose object is not served at the run's end is not printed: the
  count's line after the end shows the session's output rows and the outputs
  printed (a save row and a row that fails its test give no output), and a
  later `--attach` reads it.

  With `--json` the standard output holds the result's JSON alone, as the
  runner gives it; of a session's run one document of its `order_id`,
  `do_request_id`, `inputs` (under `--attach` the handles of the session's
  inputs so far, then those sent), `outputs` (each output printed),
  `summary` (null where the run made no end) and `status` (the last answer
  of `get_status()` read, null where none was); of `--sessions` the
  runner's entries; and every other line goes to the error output. Each
  line is written as it is printed, so a run whose output is a pipe or a
  file keeps the lines printed before it ends.
  `--input <file>` / `--input-text <string>` send the task's input dataset, read
  as `___etny_data_set___` (`ecld.input`); it travels encrypted, and the
  trustedzone checks it against the input's digest the request carries, made
  under the request digest key of the request's client challenge.
  Exit code 0 on a `SUCCESS` task result, and on a session's run whose inputs
  were each answered by an output of status `ok` with its object opened and,
  where the run made an end, whose summary was read (`success` true after a
  close row, any summary after a termination); 1 otherwise, and where the
  runner's package does not import, no key is found or the network is
  refused; 2 for a usage error and for the refusals of a payload, of inputs
  and of a loaded runner made before a key is asked for; 130 at an
  interrupt. A task that raised in the
  enclave prints its task code (e.g. `4 (BASE_EXCEPTION)`) and the traceback as
  its result. (`python src/ethernity_task.py`, which takes its IPFS API from
  `IPFS_API` and `IPFS_TOKEN` in `src/.env` and sends the same request,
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
    "esr": { "expectedCommits": 0, "expectedNewKeys": 0 }
  }
  ```
  `mode` is `task` (one payload run per order) or `session` (the order stays
  open for inputs); `durationHours` the order duration, 1-65535, and an add
  above the network's `maxOrderHours` is refused by the PoX;
  `parallelism` the orders opened at once, each its own enclave; `maxGflops`
  the largest node paid for, in GFLOPS (one CU is 100 GFLOPS), 0 = any node,
  the escrow then counted for the network's `gflopsMaxDefault`;
  `headroomPercent` where no bid is given, the per cent over the quoted price
  the bid takes, 0-100;
  `session.expectedInputs` the inputs the dApp expects to send, 1-256;
  `session.keepOpen`, where it is true, has a run of a session through
  `ecld-run` leave the session as it stands unless `--close` or `--terminate`
  is given;
  `session.renew` opens a new order on another node when the session expires
  with inputs pending, `session.maxRenewals` (>= 1 when renewing) bounding
  the renewals; `esr.expectedCommits` the state commits the dApp makes per
  order, 0-256, and `esr.expectedNewKeys` of them the first commits of a
  state key, 0 to `esr.expectedCommits`: the request's `commits` and
  `newKeys`, whose chain fee is fixed at the add and held in the escrow, and
  a run that saves past either ends under task code 34. Unattended, each key is `ECLD_EXEC_<KEY>` (`ECLD_EXEC_MODE`,
  `ECLD_EXEC_DURATION_HOURS`, `ECLD_EXEC_SESSION_EXPECTED_INPUTS`, ... the
  `EXEC_*` names below with the `ECLD_` prefix); interactively the step asks
  for the mode and the duration, the session keys in mode `session` and the
  two `esr` keys with ESR enabled. A missing key takes its default;
  strings are parsed into numbers and booleans before the check; an unknown
  key, or a value outside its bounds, is refused with the schema's message
  (`execution.durationHours must be an integer between 1 and 65535`), and so
  is an `EXEC_*` (unattended `ECLD_EXEC_*`) variable that is not one of the
  execution variables below. The session block is accepted in both modes and
  applied in mode `session`.
  `ecld-publish` exports the block to `src/.env` as `EXEC_MODE`,
  `EXEC_DURATION_HOURS`, `EXEC_PARALLELISM`, `EXEC_MAX_GFLOPS`,
  `EXEC_HEADROOM_PERCENT`, `EXEC_SESSION_EXPECTED_INPUTS`,
  `EXEC_SESSION_KEEP_OPEN`, `EXEC_SESSION_RENEW`, `EXEC_SESSION_MAX_RENEWALS`,
  `EXEC_ESR_EXPECTED_COMMITS` and `EXEC_ESR_EXPECTED_NEW_KEYS`, and drops any
  other `EXEC_*` line of that file; `src/ethernity_task.py` reads them back
  (`execution.from_env(os.environ)`) and passes the object nested as
  `resources["execution"]`. The request's `relaysPerHour`, the rows its
  purchase admits each hour, is `execution-spec.json`'s `relays.rule`
  (`execution.relays_per_hour`): in mode `task` 0 where no commit is
  declared, else `ceil(expectedCommits / durationHours)` and at least 1; in
  mode `session` `ceil((expectedInputs + 1 + floor(expectedCommits / 16)) /
  durationHours)`, the one more the close row and a save row for each 16
  records of a step. A save a session's program makes outside a step (by work
  a handler left running between two steps) takes a row of
  the purchase that the figure does not count, and one that finds no row left
  ends the order under task code 34.
  `ecld-info execution` prints the block and that number, and
  `ecld-run --relays-per-hour N` replaces it.

- **How state is saved**: with ESR enabled the backend saves state through
  `ecld_state.StateRegistry` (`commit(key, mutate)`), by the road of
  pox-smart-contract-litvm `spec/session-commits.json`. Each save is a record
  of eight members the securelock's ESR wallet signs for its order, over the
  pointer of the encrypted state object it saves, the key's version and the
  pointer the save was made on, its digest computed in the enclave. A record
  leaves the securelock in a sealed output envelope alone, with its state
  object: a save a session's step makes leaves in that step's output; every
  other save, each save of a plain task among them, leaves at once in an
  envelope of its own, and `commit` returns once the store took it. The
  trustedzone vets the records and puts each object as `state.<cid>.enc`: a
  step's records ride the output row that answers it, the other saves' rows
  of their own, save rows of at most 16 records, each a row of the purchase;
  the PoX lands a row with its records or neither, relays each to the state
  registry under its own order id, and counts them. The saves of a run are
  made one after the other, each on the version and the pointer the one
  before it gave the key; a read asks the registry's `getState` and takes a
  state object another run saved from `state.<cid>.enc`, which it asks the
  node for by `state.want.<cid>` and waits 120 s for. The request declares
  the commits and the new keys (`esr.expectedCommits`,
  `esr.expectedNewKeys`); the securelock refuses a save past either to the
  program, and a step or a task that does not handle the refusal ends under
  task code 34, as it ends under 61 for a save that would bring its envelope
  past 8,388,608 bytes, under 36 for an idempotency number that is not the
  next and under 38 for the 257th save of a run. Before a result every save
  envelope is in the store and the registry signs no further save. A new
  version of a dApp is a new enclave identity with a state wallet of its own,
  so it starts with empty saved state; what the version before saved stays
  readable by that version alone.

- **The securelock at run time**: a payload is one call of a function of the
  backend, or of the SDK's result and read calls, with literal values (see
  "Test", and "Blockchain compatibility" for the one other road); any other
  payload ends with task code 5 over `PAYLOAD_NOT_DEFINED: the payload is
  not one call of a backend function with literal arguments`.
  On a start that names a state registry the securelock holds the dApp's identity key while a function of the backend runs: the state module seals and signs with keys made from it. On a start that names none the securelock does not read the identity key: it empties the key's file at its start, and a start whose file cannot be emptied ends there.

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
  Each image's lines are `published: yes|no   certified: yes|no   key set:
  yes|no` and `session: <name or none>` (`--json`: `published`,
  `certified`, `key_set`, `session`): an image is published where it is
  certified with its suite-2 key set and, on a network that is not unsafe,
  its session. The securelock is the image `--ipfs`, else the newest
  certified image of `--name`, else `.config.json`'s `IPFS_HASH`, else the
  newest certified image of the name the publish registers it by
  (`<project>-unsafe` on an unsafe network); the trustedzone is the newest
  certified image of `TRUSTED_ZONE_IMAGE`; a name with none is answered `no
  certified image of '<name>' on this network`.

## Usage

To use the SDK:
- `ecld-init`, `ecld-build` and `ecld-publish` print their use for `--help`
  or `-h` and end with status 0 before anything is read from a chain or
  `.config.json` is loaded or written
- after installation, run `ecld-init` to initialize the project
- in you workspace, you will find the `scr/serverless` directory, this contains a `backend.py` file. This file will be imported in the dApp images to provide the backend functions for calling from the frontend of your application, eg.:
```py
def hello(msg='World'):
    return "Hello "+msg
```
  A payload calls a function of backend.py where the file defines it at its top with "def name(...)" or "async def name(...)" and its name does not begin with "_". A lambda, a class and an imported name are not called. ecld-build prints the list. A function receives the values a customer writes; what it does with them is the developer's.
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
    # src/.env as ENC_PRIVATE_KEY, encrypted with your key password, where
    # the configuration holds it encrypted; it writes no plain key.
    private_key = PrivateKeyManager(getpass("Private key password: ")).decrypt_private_key(
        os.getenv("ENC_PRIVATE_KEY")
    )

    runner = EthernityCloudRunner(os.getenv("NETWORK_NAME"), os.getenv("NETWORK_TYPE"))
    runner.set_private_key(private_key)
    # A request's files go to an IPFS API you name: a Kubo RPC API URL
    # ending in /api/v0, and the token it takes writes with, if any.
    runner.set_storage_ipfs(os.getenv("IPFS_API") + "/api/v0", os.getenv("IPFS_TOKEN", ""))
    runner.connect()

    # The execution object from the EXEC_* variables ecld-publish exported
    # (ethernity_cloud_sdk_py.commands.execution; see "Execution" above),
    # nested beside the flat resources, and the bid: the quote's price and
    # headroomPercent of it, which quote_task answers with the escrow.
    execution_config = execution.validate(execution.from_env(os.environ))
    resources = {
        "cpu": 1,
        "memory": 1,
        "storage": 10,
        "bandwidth": 1,
        "execution": execution_config,
    }
    quote = runner.quote_task(resources, os.getenv("PROJECT_NAME"), os.getenv("TRUSTED_ZONE_IMAGE"))
    resources["max_price_per_cu_hour_wei"] = quote["bid_wei"]
    # run(resources, securelock, protocol version, code, node, trustedzone):
    # the version is the protocol's, "v3", under which the image registry keys
    # the securelock; an empty node lets any node take the order.
    runner.run(
        resources,
        os.getenv("PROJECT_NAME"),
        "v3",
        code,
        "",
        os.getenv("TRUSTED_ZONE_IMAGE"),
    )


if __name__ == "__main__":
    execute_task()

```
- you are able to define the functions needed to be used in the backend, while making sure that the function that is script is compilable and that it exports the function that will be called from the frontend, in the above example, the `hello` function.

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.

## License

This project is licensed under the AGPL-3.0 License. See the LICENSE file for details.
