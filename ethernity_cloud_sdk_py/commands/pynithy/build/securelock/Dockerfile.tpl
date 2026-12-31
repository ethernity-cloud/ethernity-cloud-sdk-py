# syntax=docker/dockerfile:1
#
# Securelock enclave build. The whole build is SGX-free: the Python packages
# are installed on a STOCK python:3.14-alpine with no SCONE and no SGX; only
# the binary-fs packaging and signing use the SCONE build tools, which run in
# simulation/build mode without an SGX device.
#
# The binary-fs is made of /enclave-root, a directory that holds the enclave's
# files and nothing else (scripts/enclave-root.sh); the launcher refuses a
# start whose file system holds another entry (fixed-start/fixed_start.c).
# The build's own files, the template securelock.py is rendered from and the
# build scripts, stand in /etny-securelock-build, outside it.
#
# The SCONE cross compiler and python:3.14-alpine are named by digest, as
# the Python trustedzone's Dockerfile names them: the freeze
# stage's file system gives the shared libraries the enclave's root takes
# (fixed-start/elf_needed.sh), and the binfs stage makes the measured
# extension. The SCONE Python base, etny-securelock-base's, is named by
# digest in commands/enums.py BASE_IMAGE_TAG.

########################################################################
# Stage 1 - SGX report helper (crosscompiler build tool)
########################################################################
FROM registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/crosscompilers:alpine-scone6.0.7@sha256:49e8663ce951fe76e4b3d5e1264fd15a85bc80c23e3a9624b03a1525c0ac06b0 AS build-sgx-module
# The SDK ships the SGX key-gen module ONLY as a PREBUILT .so
# (get_sgx_report.so) -- never the .c source. The .so is a build artifact
# of the trustedzone's pipelines (scone-gcc, hardened + stripped), copied
# in with scripts/get_keygen_so.sh and committed here. No source is compiled
# during the developer's build, so a developer inspecting the wheel or build
# tree never sees the derivation algorithm.
#
# NOTE (see esr_wallet.py): the .so still contains the executable logic and the
# enclave image is public, so this hides the SOURCE, not the algorithm; on an
# -unsafe network the key is reproducible because there is no attestation.
COPY src/get_sgx_report.so /etny-securelock/get_sgx_report.so

########################################################################
# Stage 2 - the enclave's root, on a NORMAL python 3.14 (no SCONE / no SGX)
# Installs the securelock's packages and the user's requirements.txt, renders
# securelock.py and assembles the enclave's files in /enclave-root. Same
# python version + musl as the SCONE runtime python, so the installed
# packages are compatible.
########################################################################
FROM python:3.14-alpine@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67 AS pyfreeze
# The build tools a package of the dApp's requirements may be built with;
# the securelock's own packages are installed from wheels.
RUN apk add --no-cache bash gcc g++ musl-dev libffi-dev openssl-dev rust cargo make libsodium-dev zlib-dev binutils
ENV SODIUM_INSTALL=system
WORKDIR /etny-securelock

# The securelock's packages, each at the version requirements.txt names, from
# wheels alone and from the file whose SHA-256 it names (--require-hashes),
# as the Python trustedzone installs its own. Among them cryptography 50.0.2, whose ML-KEM-1024
# suite 2 takes (suite2_kem.py), and certifi, whose roots bounded_http.py
# dials an https URL with.
COPY ./requirements.txt /freeze/
RUN pip install --no-cache-dir --require-hashes --only-binary :all: -r /freeze/requirements.txt

# The enclave's files, the dApp's serverless package among them, and the
# build's own beside them.
COPY ./src /etny-securelock/
COPY ./scripts/pyfreeze.sh ./scripts/enclave-root.sh /etny-securelock-build/
COPY ./template/securelock.py.tmpl /etny-securelock-build/securelock.py.tmpl
COPY --from=build-sgx-module /etny-securelock/get_sgx_report.so /etny-securelock/get_sgx_report.so

# The dApp's requirements (src/serverless/requirements.txt, where it holds
# one) after the securelock's packages; the packages pip resolved, which
# ecld-build prints; and the dApp's backend imported, so that a package it
# needs and no requirement installs ends the build here. -B: the import
# writes no bytecode into the enclave's files.
RUN if [ -f /etny-securelock/serverless/requirements.txt ]; then pip install --no-cache-dir -r /etny-securelock/serverless/requirements.txt; fi
RUN pip freeze > /securelock_packages.txt
RUN cd /etny-securelock && python -B -c "import serverless.backend"

# Render securelock.py from the template and compile site-packages' bytecode.
ENV SECURELOCK_SESSION=__SECURELOCK_SESSION__
ENV BUCKET_NAME=__BUCKET_NAME__
ENV SMART_CONTRACT_ADDRESS=__SMART_CONTRACT_ADDRESS__
ENV IMAGE_REGISTRY_ADDRESS=__IMAGE_REGISTRY_ADDRESS__
ENV RPC_URL=__RPC_URL__
ENV CHAIN_ID=__CHAIN_ID__
ENV TRUSTED_ZONE_IMAGE=__TRUSTED_ZONE_IMAGE__
ENV NETWORK_TYPE=__NETWORK_TYPE__
ENV VALIDATOR_REGISTRY_ADDRESS=__VALIDATOR_REGISTRY_ADDRESS__
RUN chmod +x /etny-securelock-build/pyfreeze.sh && /etny-securelock-build/pyfreeze.sh

# SCONE-built python + its stdlib, from the runtime base image, beside this
# stage's own interpreter.
COPY --from=etny-securelock-serverless /usr/local/bin/python3 /scone-python/bin/python3
COPY --from=etny-securelock-serverless /usr/local/lib/python3.14 /scone-python/lib/python3.14
# The enclave's root, /enclave-root: the SCONE python and its stdlib, this
# stage's site-packages and /etny-securelock (the rendered securelock.py, its
# sibling modules, the abi/ dir, get_sgx_report.so and the dApp's serverless
# package), and the shared libraries their ELF files need, which
# fixed-start/elf_needed.sh takes from this stage and lists in
# /fixed_start_elf.txt (scripts/enclave-root.sh).
COPY ./fixed-start/ /fixed-start/
RUN bash /etny-securelock-build/enclave-root.sh

########################################################################
# Stage 3 - binary-fs packaging with the SCONE build tools (no SGX).
# Makes the measured binary-fs of the enclave's root, whole, writes the root's
# digest, then cross-compiles the binary-fs to libbinary-fs.so.
########################################################################
FROM registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/crosscompilers:alpine-scone6.0.7@sha256:49e8663ce951fe76e4b3d5e1264fd15a85bc80c23e3a9624b03a1525c0ac06b0 AS binfs
COPY --from=pyfreeze /enclave-root /enclave-root
COPY --from=pyfreeze /fixed_start_elf.txt /binary-fs-dir/fixed_start_elf.txt
COPY ./scripts/binary-fs-build.sh /etny-securelock-build/binary-fs-build.sh
RUN bash /etny-securelock-build/binary-fs-build.sh
# The fixed start (fixed-start/fixed_start.c, with the securelock's argument
# vector, environment, working directory and excepted entries in
# fixed-start/securelock.h and the name of its CAS session in
# FIXED_START_SESSION) is linked into the extension, which the signer
# measures: the enclave runs the ENTRYPOINT's vector with the header's
# variables and the listed keys of its environment, whatever arguments and
# environment its start gives it, and only when its file system holds the
# entries of /enclave-root and, beside them, the excepted entries alone. The
# digest of the root is written here, from the directory the binary-fs above
# is made of (fixed-start/tree_digest.sh, the last step that reads the root),
# with the listing of the entries it covers, and compiled into the launcher.
COPY ./fixed-start/ /fixed-start/
RUN bash /fixed-start/tree_digest.sh /enclave-root /binary-fs-dir/fixed_start_tree.h /binary-fs-dir/fixed_start_tree.txt
RUN cd /binary-fs-dir && scone gcc ./binary_fs_blob.s -O2 -fPIC -DFIXED_START_SESSION='"__SECURELOCK_SESSION__"' -include /fixed-start/securelock.h -include /binary-fs-dir/fixed_start_tree.h /fixed-start/fixed_start.c ./libbinary_fs_template.a -shared -o /libbinary-fs.so

########################################################################
# The enclave's signing key, made in a stage of its own.
########################################################################
FROM etny-securelock-base AS signing-key
RUN openssl genrsa -3 -out /enclave-key.pem 3072

########################################################################
# Stage 4 - the signing stage: the runtime base, the scone tool, the
# extension and the key, with the runtime's environment, and the signer.
# The image holds no layer of this stage: the final stage below takes from
# it the interpreter it signed alone, never the key.
########################################################################
FROM etny-securelock-serverless AS signing

COPY --from=binfs /usr/local/bin/scone /usr/local/bin/scone
COPY --from=binfs /libbinary-fs.so /lib/libbinary-fs.so
COPY --from=signing-key /enclave-key.pem /enclave-key.pem

# SCONE enclaves run with no HOME; libraries calling os.path.expanduser('~')
# abort with "$HOME is not defined" and kill the enclave before it emits its
# public key. Set a writable HOME so startup (and cert emission) succeeds.
ENV HOME=/tmp
ENV SCONE_HEAP=__MEMORY_TO_ALLOCATE__
ENV SCONE_LOG=FATAL
ENV SCONE_DEBUG=0
ENV SCONE_STACK=4M
__SCONE_ALLOW_DLOPEN__
ENV SCONE_EXTENSIONS_PATH=/lib/libbinary-fs.so
ENV SCONE_PWD=/etny-securelock
__ESR_ENV__
WORKDIR /etny-securelock

# Rendered by build.py: signs the EXECUTED binary (/usr/local/bin/python)
# with explicit enclave-creation params, --production on a network whose
# securelock the CAS provisions (render_securelock_dockerfile's production),
# without it on an -unsafe network, where the enclave signs itself.
__SCONE_SIGN__

########################################################################
# Stage 5 - final SCONE runtime image (lean scone python base): the scone
# tool and the extension the signer ran with, the signed interpreter, the
# packages the enclave's site-packages holds, and the runtime's environment.
########################################################################
FROM etny-securelock-serverless

COPY --from=binfs /usr/local/bin/scone /usr/local/bin/scone
COPY --from=binfs /libbinary-fs.so /lib/libbinary-fs.so
COPY --from=signing /usr/local/bin/python /usr/local/bin/python
COPY --from=pyfreeze /securelock_packages.txt /securelock_packages.txt

ENV HOME=/tmp
ENV SCONE_HEAP=__MEMORY_TO_ALLOCATE__
ENV SCONE_LOG=FATAL
ENV SCONE_DEBUG=0
ENV SCONE_STACK=4M
__SCONE_ALLOW_DLOPEN__
ENV SCONE_EXTENSIONS_PATH=/lib/libbinary-fs.so
# securelock.py does relative imports of its sibling modules (suite2_handover,
# models, ...) and reads abi/ by relative path; run from its own directory so
# those resolve (the base image's build WORKDIR /b/Python-3.14.6 otherwise leaks
# in as the enclave PWD).
ENV SCONE_PWD=/etny-securelock
__ESR_ENV__
WORKDIR /etny-securelock

# Record the SIGNED MRENCLAVE so publish.py can assert the runtime enclave
# measurement matches what was signed BEFORE registering the CAS session /
# publishing (mismatch => SCONE recomputed at load => debug => CAS rejects).
# scone-signer info prints two tab-indented "MRENCLAVE:" lines (non-EDMM first;
# runtime has EDMM disabled, so the first is what SCONE_HASH produces). Capture
# to a file first: piping into `head` kills scone-signer with SIGPIPE (exit 141)
# under buildkit's `ash -eo pipefail`.
RUN scone-signer info /usr/local/bin/python > /tmp/siginfo.txt 2>&1; \
    grep -iE "MRENCLAVE:" /tmp/siginfo.txt | sed -n '1p' \
      | sed -E 's/.*MRENCLAVE:[[:space:]]*//I' | tr -d '[:space:]' > /signed_mrenclave.txt && \
    echo "SIGNED_MRENCLAVE=$(cat /signed_mrenclave.txt)"

# The host path /run/ecld of the binary-fs (scripts/binary-fs-build.sh), which
# SCONE requires of the container at the enclave's start: the directory stands
# in the image, empty, so that a container nothing is mounted into starts, and
# the node agent mounts the directory of the store's credential file over it.
RUN mkdir -p -m 0700 /run/ecld
ENTRYPOINT ["/usr/local/bin/python", "-I", "/etny-securelock/securelock.py"]
