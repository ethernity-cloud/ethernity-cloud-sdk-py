import os
import sys
import time
import threading
import subprocess
import re
import json
import shutil
import requests
import yaml
from os.path import join, dirname
from dotenv import load_dotenv
import os
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from requests.packages.urllib3.exceptions import InsecureRequestWarning
from requests.packages.urllib3 import disable_warnings


from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from ethernity_cloud_sdk_py.commands.pynithy import cas_resolver, key_set_publish, project_services, session_registry
import ethernity_cloud_sdk_py.commands.pynithy.run.public_key_service as public_key_service
from ethernity_cloud_sdk_py.commands.pynithy.run.image_registry import (EPC_SETTING, ImageRegistry,
                                                                       epc_units_of_setting, seeding_refusal)
from ethernity_cloud_sdk_py.commands.pynithy.ipfs_client import IPFSClient
from ethernity_cloud_sdk_py.commands.pynithy.local_kubo import LocalKubo, exit_on_interrupt, own_endpoint, PUBLIC_IPFS_API
from ethernity_cloud_sdk_py.commands.pynithy.local_registry import LocalRegistry
from ethernity_cloud_sdk_py.commands.spinner import Spinner

from pathlib import Path
from ethernity_cloud_sdk_py.commands.config import Config, config

config = Config(Path(".config.json").resolve())
config.load()

image_registry = ImageRegistry()
# What the enclave printed at the local harvest (extract_public_key_local),
# which holds the harvest's SUITE2_KEY:0051: line.
harvest_output = ""


def _local_build_fingerprint(registry_path, compose_file):
    """SHA-256 fingerprint of the on-disk build output (the local docker
    registry tree + the final compose file). Used to cache the IPFS upload:
    the ~1.2GB image is only re-uploaded when this fingerprint differs from
    the one recorded at the last successful upload, so publish retries of an
    unchanged build reuse the pinned CID (saving the full re-upload) while a
    hash left over from a DIFFERENT build can never suppress the upload.
    Hashes file contents (not mtimes), so it is stable across copies."""
    import hashlib

    h = hashlib.sha256()
    try:
        for root, dirs, files in os.walk(registry_path):
            dirs.sort()
            for fn in sorted(files):
                p = os.path.join(root, fn)
                rel = os.path.relpath(p, registry_path).replace("\\", "/")
                h.update(rel.encode("utf-8"))
                with open(p, "rb") as f:
                    for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
                        h.update(chunk)
        if os.path.exists(compose_file):
            with open(compose_file, "rb") as f:
                h.update(f.read())
    except OSError:
        # Unreadable build tree -> no fingerprint -> caller uploads fresh.
        return ""
    return h.hexdigest()


def non_interactive():
    """
    True when the SDK should not block on interactive input(). Enabled by
    setting ECLD_NON_INTERACTIVE / ECLD_ASSUME_YES to a truthy value, or when
    stdin is not a TTY (e.g. CI/CD pipelines). In that mode prompts return their
    default instead of waiting for a human.
    """
    if os.environ.get("ECLD_NON_INTERACTIVE", "").strip().lower() in ("1", "true", "yes"):
        return True
    if os.environ.get("ECLD_ASSUME_YES", "").strip().lower() in ("1", "true", "yes"):
        return True
    try:
        return not sys.stdin.isatty()
    except Exception:
        return False


def prompt(question, default_value=None):
    """
    Prompt user for input with an optional default value.
    """
    if default_value:
        question = f"{question} (default value: {default_value}) "
    else:
        question = f"{question} "
    if non_interactive():
        print(f"{question}[non-interactive -> {default_value!r}]")
        return default_value if default_value is not None else ""
    user_input = input(question).strip()
    if not user_input and default_value is not None:
        return default_value
    return user_input


def prompt_options(message, options, default_option):
    if non_interactive():
        print(f"{message} [non-interactive -> {default_option}]")
        return default_option
    while True:
        # Print the prompt and wait for user input
        user_input = input(f"{message} ").strip().lower()
        
        # If user presses Enter without input, display the default inline
        if not user_input:
            # Move the cursor up one line: \033[A
            # Then rewrite the line, this time showing the chosen default
            print(f"\033[A{message} {default_option}")
            return default_option
        elif user_input in options:
            return user_input
        else:
            print(
                f'\n\t\t\tInvalid option "{user_input}".\n\t\t\tPlease enter one of: {", ".join(options)}. Default value is: {default_option}\n'
            )

def recorded_securelock_build():
    """The securelock ecld-build recorded in .config.json: the digest of the
    manifest it pushed (SECURELOCK_IMAGE_DIGEST) and the MRENCLAVE it signed
    (MRENCLAVE_SECURELOCK_SIGNED). A build by an SDK older than these records
    ends the publish here, before anything is started."""
    digest = str(config.read("SECURELOCK_IMAGE_DIGEST") or "").strip()
    signed = str(config.read("MRENCLAVE_SECURELOCK_SIGNED") or "").strip()
    if not digest or not signed:
        print("Error: this build records no SECURELOCK_IMAGE_DIGEST and MRENCLAVE_SECURELOCK_SIGNED.")
        print("       The securelock was built by an SDK older than these records; run ecld-build with the current SDK, then publish again.")
        exit(1)
    return digest, signed


def pull_build_images():
    """Pull the local compose's images from the registry serving this build's
    tree, so that the measurement and the harvest run the tree's images and
    not a tag of the same name left in the docker image store."""
    command = "docker-compose -f docker-compose.yml pull"
    try:
        subprocess.check_output(command, shell=True, cwd=build_dir, stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as e:
        raise Exception(f"Error while executing {command}: {e.output.decode().strip()}")
    return True


def served_securelock_digest(image):
    """The digest of the manifest `image` was pulled by (`sha256:...`), from
    the RepoDigests docker records for it; "" when docker records none."""
    try:
        output = subprocess.check_output(
            ["docker", "inspect", image, "--format", "{{range .RepoDigests}}{{println .}}{{end}}"],
            stderr=subprocess.STDOUT).decode()
    except subprocess.CalledProcessError:
        return ""
    prefix = f"{image}@"
    return next((line.strip()[len(prefix):] for line in output.splitlines() if line.strip().startswith(prefix)), "")


def extract_scone_hash(service):
    command = f"docker-compose -f docker-compose.yml run --rm -e SCONE_LOG=INFO -e SCONE_HASH=1 {service}"
    try:
        output = (
            subprocess.check_output(
                command, shell=True, cwd=build_dir, stderr=subprocess.STDOUT
            )
            .decode()
            .strip()
        )
        # Extract SHA256 hash from the output
        sha256_pattern = r'\b[a-fA-F0-9]{64}\b'
        sha256_match = re.search(sha256_pattern, output)

        if sha256_match:
            sha256_hash = sha256_match.group(0)
            #print(f"Found SHA256 hash: {sha256_hash}")
            return sha256_hash
        else:
            raise Exception(f"No SHA256 hash found in the output.")

    except subprocess.CalledProcessError as e:
        raise Exception(f"Error while executing {command}: {e.output.decode().strip()}")

def extract_signed_mrenclave(service):
    """Read the MRENCLAVE that was signed at build time (baked into the image as
    /signed_mrenclave.txt by the securelock Dockerfile). Used by the mainnet
    match-gate: if the runtime SCONE_HASH measurement differs from this value,
    SCONE recomputed the enclave at load (params drift) and dynamically re-signed
    it as DEBUG -- CAS would reject it, so publishing must be refused."""
    command = f"docker-compose -f docker-compose.yml run --rm --no-deps --entrypoint cat {service} /signed_mrenclave.txt"
    try:
        output = (
            subprocess.check_output(
                command, shell=True, cwd=build_dir, stderr=subprocess.STDOUT
            )
            .decode()
            .strip()
        )
        sha256_match = re.search(r'\b[a-fA-F0-9]{64}\b', output)
        return sha256_match.group(0) if sha256_match else ""
    except subprocess.CalledProcessError:
        return ""


def process_yaml_template(template_file, output_file):

    config.write("IPFS_HASH", "")
    config.write("IPFS_DOCKER_COMPOSE_HASH","")
    config.write("IPFS_HASH_PUBLISH", "")

    return render_session_file(template_file, output_file)


def render_session_file(template_file, output_file):
    """Write the securelock's CAS session from its template, for the
    MRENCLAVE_SECURELOCK and SECURELOCK_SESSION in the config."""
    MRENCLAVE_SECURELOCK = config.read("MRENCLAVE_SECURELOCK")
    SECURELOCK_SESSION = config.read("SECURELOCK_SESSION")
    
    PREDECESSOR_HASH_SECURELOCK = ""

    PREDECESSOR_HASH_SECURELOCK = config.read("PREDECESSOR_HASH_SECURELOCK")

    # Which Intel advisories the session accepts a platform to be behind on.
    # MAINNET lists them explicitly: each entry is a decision that a known
    # advisory does not disqualify a production platform, and a future one
    # must be reviewed rather than inherited. A TESTNET takes the wildcard --
    # an operator's box refused for its TCB level teaches nothing about the
    # dApp under test, and the microcode/BIOS level of volunteer testnet
    # hardware is not something a developer can drive.
    network_type = BlockchainNetworks.get_details_by_enum_name(
        config.read("BLOCKCHAIN_NETWORK")).network_type
    ignore_advisories = '["INTEL-SA-00615"]' if network_type == "mainnet" else '["*"]'

    # A CAS-provisioned enclave takes its environment from the session, not
    # from the image's ENV, so the ESR registry address goes in here as well.
    esr = config.read_esr()
    esr_address = str(esr.get("contract_address") or "").strip()
    if esr.get("enabled") and re.fullmatch(r"0x[0-9a-fA-F]{40}", esr_address):
        esr_environment = f'ESR_CONTRACT_ADDRESS: "{esr_address}"'
    else:
        esr_environment = "# ESR not enabled"

    replacements = {
        "__PREDECESSOR__": (
            f""
            if PREDECESSOR_HASH_SECURELOCK == ""
            else f"predecessor: {PREDECESSOR_HASH_SECURELOCK}"
        ),
        "__MRENCLAVE__": MRENCLAVE_SECURELOCK,
        "__ENCLAVE_NAME__": SECURELOCK_SESSION,
        "__IGNORE_ADVISORIES__": ignore_advisories,
        "__ESR_ENVIRONMENT__": esr_environment,
    }

    if not os.path.exists(template_file):
        print(f"Error: Template file {template_file} not found!")
        exit(1)
    with open(template_file, "r") as f:
        content = f.read()
    for key, value in replacements.items():
        content = content.replace(f"{key}", value)
    with open(output_file, "w") as f:
        f.write(content)

    return True

def get_docker_server_info():
    try:
        # Ask the daemon directly for its server version: non-empty + exit 0 only
        # when Docker is reachable. shell=True is required because this is a
        # single command string (without it, the whole string is treated as one
        # executable name and fails with FileNotFoundError on Linux).
        result = subprocess.check_output(
            "docker info --format {{.ServerVersion}}",
            shell=True,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return bool(result.strip())
    except subprocess.CalledProcessError:
        return False
    except FileNotFoundError:
        return False
def update_docker_compose_files(dest_dir: Path, local_registry_host: str) -> bool:
    """
    Writes docker-compose.yml and docker-compose-final.yml into `dest_dir`
    (a copy of the run directory), each holding the services las,
    etny-securelock and etny-trustedzone (an -unsafe network's no las) and
    no other: a project's src/serverless/svc adds none (project_services).

    docker-compose.yml, which the publish measures and harvests with, names
    its images at `local_registry_host` (`127.0.0.1:<port>`, the registry
    serving this build's tree); docker-compose-final.yml, the shipped one,
    names them at localhost:5000, where a node's registry answers.
    """

    BLOCKCHAIN_NETWORK = config.read("BLOCKCHAIN_NETWORK")

    BLOCKCHAIN_CONFIG = BlockchainNetworks.get_details_by_enum_name(BLOCKCHAIN_NETWORK)

    try:
        # --- prepare workspace ---
        run_src = Path(__file__).resolve().parent / "run"
        if dest_dir.exists():
            shutil.rmtree(dest_dir)
        shutil.copytree(run_src, dest_dir)


        # --- load placeholder values ---
        securelock = config.read("SECURELOCK_SESSION")
        # The trustedzone's CAS session names its SCONE_CONFIG_ID, so only a
        # CAS-provisioned network has one to look up; a self-signing
        # trustedzone is registered without a session.
        trustedzone = None
        if BLOCKCHAIN_CONFIG.cas_provisioned:
            trustedzone_hash = image_registry.get_trusted_zone_hash(
                config.read("TRUSTED_ZONE_IMAGE"), "v3"
            )
            if trustedzone_hash:
                trustedzone = image_registry.get_trustezone_image_session(trustedzone_hash)
            if not trustedzone:
                raise RuntimeError(
                    f"the image registry records no trustedzone session for {config.read('TRUSTED_ZONE_IMAGE')}")
        memory = config.read("MEMORY_TO_ALLOCATE")

        # The CAS each compose names. Mainnet: the Scontain CAS. A CAS-attested
        # testnet: the local compose, which harvests the certificate, names a
        # validator that answered (or ECLD_CAS_ADDR), and the shipped compose
        # the first validator in registry order, so that a rerun of this
        # publish renders the same compose. The node and the extraction
        # service resolve a CAS again before they run it.
        harvest_cas_addr = published_cas_addr = None
        if BLOCKCHAIN_CONFIG.cas_provisioned:
            if BLOCKCHAIN_CONFIG.network_type == 'mainnet':
                harvest_cas_addr = published_cas_addr = 'scone-cas.cf'
            else:
                validator_registry = BlockchainNetworks.get_validator_registry_address(BLOCKCHAIN_NETWORK)
                harvest_cas_addr = cas_resolver.cas_address_for(BLOCKCHAIN_CONFIG.rpc_url, validator_registry)
                published_cas_addr = cas_resolver.published_cas_address(BLOCKCHAIN_CONFIG.rpc_url, validator_registry)
                print(f"\t✔  CAS for this network: {harvest_cas_addr} (the published compose names {published_cas_addr})")

        # Assuming variables like memory, securelock, trustedzone, BLOCKCHAIN_CONFIG, dest_dir are defined elsewhere
        # memory = config.read("MEMORY_TO_ALLOCATE")
        # securelock = ... (e.g., config.read("SECURELOCK_SESSION"))
        # trustedzone = ... (e.g., config.read("TRUSTEDZONE_SESSION"))
        # BLOCKCHAIN_CONFIG.network_type = 'testnet' or 'mainnet'
        # dest_dir = Path(...)

        def generate_compose_data(is_final: bool):
            registry_host = 'localhost:5000' if is_final else local_registry_host
            data = {
                'version': '3.2',
                'services': {
                    'las': {
                        'container_name': 'las',
                        'privileged': True,
                        'image': f'{registry_host}/etny-las',
                        'restart': 'unless-stopped',
                        'ports': [
                            {
                                'target': 18766,
                                'published': 18766,
                                'protocol': 'tcp',
                                'mode': 'host'
                            }
                        ],
                        'healthcheck': {
                            'test': ["CMD", "bash", "-c", "echo > /dev/tcp/127.0.0.1/18766"],
                            'interval': '5s',
                            'timeout': '3s',
                            'retries': 5
                        },
                    },
                    'etny-securelock': {
                        'container_name': 'etny-securelock',
                        'privileged': True,
                        'image': f'{registry_host}/etny-securelock',
                        'entrypoint': "",
                        'command': ["/usr/local/bin/python", "/etny-securelock/securelock.py"],
                        'restart': 'on-failure',
                        'depends_on': ['las'],
                    },
                    'etny-trustedzone': {
                        'container_name': 'etny-trustedzone',
                        'privileged': True,
                        'image': f'{registry_host}/etny-trustedzone',
                        'entrypoint': "",
                        'command': ["/usr/local/bin/python", "/etny-trustedzone/trustedzone.py"],
                        'restart': 'on-failure',
                        'depends_on': ['las'],
                    }
                }
            }


            # las command and entrypoint differences
            # -a 0.0.0.0: without it the LAS binds dual-stack (:::18766) and
            # cannot allocate the socket on a host booted with ipv6.disable=1,
            # so it crash-loops and every task on that node times out with no
            # attestation. The enclaves reach it over IPv4 either way.
            las_command = "bash -c '/las_entrypoint.sh && /usr/local/bin/las -a 0.0.0.0 | tee /var/log/las.log'"
            data['services']['las']['entrypoint'] = "/las_entrypoint.sh"
            data['services']['las']['command'] = las_command

            # Add networks for final compose
            if is_final:
                data['networks'] = {'ethernity': {'external': True}}
                for service in data['services'].values():
                    service['networks'] = ['ethernity']

            # Determine environments based on network_type
            network_type = BLOCKCHAIN_CONFIG.network_type
            if BLOCKCHAIN_CONFIG.cas_provisioned:
                # The CAS both enclaves are provisioned from.
                cas_addr = published_cas_addr if is_final else harvest_cas_addr
                securelock_env = {
                    'SCONE_CAS_ADDR': cas_addr,
                    'SCONE_LAS_ADDR': 'las',
                    'SCONE_CONFIG_ID': f"{securelock}/application",
                    'SCONE_HEAP': memory,
                    # Enclave threads: twice the node's CPUs, at most the 64 TCS the
                    # image is signed with; the node agent exports ETNY_SCONE_QUEUES.
                    'SCONE_QUEUES': '${ETNY_SCONE_QUEUES:-4}',
                    'SCONE_LOG': 'FATAL',
                    'SCONE_STACK': '4M',
                    'SCONE_ALLOW_DLOPEN': '1',
                    'SCONE_EXTENSIONS_PATH': '/lib/libbinary-fs.so'
                }
                trustedzone_env = {
                    'SCONE_CAS_ADDR': cas_addr,
                    'SCONE_LAS_ADDR': 'las',
                    'SCONE_CONFIG_ID': f"{trustedzone}/application",
                    'SCONE_HEAP': '256M',
                    'SCONE_QUEUES': '${ETNY_SCONE_QUEUES:-4}',
                    'SCONE_LOG': 'FATAL',
                    'SCONE_ALLOW_DLOPEN': '1',
                    'SCONE_EXTENSIONS_PATH': '/lib/libbinary-fs.so'
                }
            elif network_type == 'testnet':
                securelock_env = {
                    'SCONE_HEAP': memory,
                    'SCONE_QUEUES': '${ETNY_SCONE_QUEUES:-4}',
                    'SCONE_ALLOW_DLOPEN': '1',
                    'SCONE_EXTENSIONS_PATH': '/lib/libbinary-fs.so',
                    'SCONE_ALPINE': '1',
                    'SCONE_DEBUG': '0',
                    'SCONE_LOG': 'FATAL',
                }
                trustedzone_env = {
                    # SCONE_HEAP is baked into the enclave measurement (MRENCLAVE),
                    # so it MUST match the heap the trustedzone cert was harvested
                    # and registered with by the etny-* build pipeline -- which uses
                    # 256M (v3/run/docker-compose{,-final}.yml). Using a different
                    # heap here (e.g. 128M) produces a DIFFERENT trustedzone enclave
                    # with a different self-signed testnet key, so it cannot decrypt
                    # the client challenge (encrypted for the REGISTERED key) and
                    # dies with "MAC check failed" on every task. Keep this at 256M
                    # to match the on-chain-registered trustedzone identity.
                    'SCONE_HEAP': '256M',
                    'SCONE_QUEUES': '${ETNY_SCONE_QUEUES:-4}',
                    'SCONE_ALLOW_DLOPEN': '1',
                    'SCONE_EXTENSIONS_PATH': '/lib/libbinary-fs.so',
                    'SCONE_ALPINE': '1',
                    'SCONE_DEBUG': '0',
                    'SCONE_LOG': 'FATAL',
                }
            else:
                raise ValueError(f"Unknown network_type: {network_type}")

            # Set environments as list of "KEY=VALUE"
            data['services']['etny-securelock']['environment'] = [f"{k}={v}" for k, v in securelock_env.items()]
            data['services']['etny-trustedzone']['environment'] = [f"{k}={v}" for k, v in trustedzone_env.items()]

            # An -unsafe variant runs on platforms the CAS cannot attest, where
            # the LAS cannot load a quoting enclave; its enclaves self-sign and
            # never ask for a quote, so its compose carries no LAS.
            if BLOCKCHAIN_CONFIG.is_unsafe:
                del data['services']['las']
                for service in ('etny-securelock', 'etny-trustedzone'):
                    data['services'][service].pop('depends_on', None)

            return data

        # Generate and write both files


        for fname, is_final in [("docker-compose.yml", False), ("docker-compose-final.yml", True)]:
            fpath = dest_dir / fname
            data = generate_compose_data(is_final)
            with open(fpath, 'w', encoding="utf-8") as f:
                yaml.safe_dump(data, f, default_flow_style=False, sort_keys=False, allow_unicode=True)

        return True

    except Exception as e:
        print(f"[update_docker_compose_files] Error: {e}")
        return False


def extract_public_key_local():
        global harvest_output
        try:
            output = (
                subprocess.check_output(
                    "docker-compose run --rm etny-securelock",
                    shell=True,
                    cwd=build_dir,
                    stderr=subprocess.STDOUT,
                )
                .decode()
                .strip()
            )
            harvest_output = output
            # The enclave prints its certificate as a MULTI-LINE PEM block,
            # possibly announced by a "PUBLIC_KEY:"/"PUBLIC_CERT:" marker on the
            # same line as "-----BEGIN CERTIFICATE-----". Extract the whole block
            # between the BEGIN/END markers -- never a single line. A previous
            # version grabbed only the line containing "PUBLIC_KEY:" and tried to
            # strip the prefix with str.replace(regex) (a no-op, since str.replace
            # is literal), which stored surrounding log noise (e.g. an IPFS
            # "Saving file(s) to Qm..." line) on-chain instead of the cert. The
            # node then can't decrypt the client challenge -> "MAC check failed".
            result = _extract_certificate_pem(output)
            if result and "-----BEGIN CERTIFICATE-----" not in result:
                result = ""
            if not result:
                # The enclave ran but printed no certificate. Show what it
                # printed instead: the caller's message assumes SGX is
                # missing, and that is only one of the ways this fails.
                _print_extraction_output(output)
            # ESR (RFC §5.2): the enclave prints its wallet address on the same
            # channel as the cert. Capture it here — on mainnet this is the only
            # place it can come from, since the identity key never leaves.
            _capture_esr_wallet_address(output)
        except subprocess.CalledProcessError as e:
            # docker-compose exited non-zero. Its output names the actual
            # cause -- a LAS that never bound, a CAS that refused the quote,
            # a missing image -- none of which is "SGX is not configured".
            _print_extraction_output((e.output or b"").decode(errors="replace"))
            return False

        return result


def _print_extraction_output(output, lines=15):
        """Print the tail of the enclave's output when no certificate came out."""
        tail = [l for l in (output or "").strip().splitlines() if l.strip()][-lines:]
        if not tail:
            print("\t   (the enclave produced no output)")
            return
        print(f"\t   last {len(tail)} line(s) from the enclave:")
        for l in tail:
            print(f"\t   | {l}")


def _capture_esr_wallet_address(output):
        """Persist an ESR_WALLET_ADDRESS emitted by the enclave, if present.

        Only the ADDRESS is ever emitted (never the key), so storing it in
        .config.json is safe and is what makes the wallet fundable/readable.
        """
        import re

        esr = config.read_esr()
        if not esr.get("enabled"):
            return None
        m = re.search(r"ESR_WALLET_ADDRESS:\s*(0x[0-9a-fA-F]{40})", output or "")
        if not m:
            err = re.search(r"ESR_WALLET_ERROR:\s*(.+)", output or "")
            if err:
                print(f"\t✘  Enclave could not derive its ESR wallet: {err.group(1).strip()}")
            return None
        address = m.group(1)
        if esr.get("wallet_address") and esr["wallet_address"] != address:
            # The address is a deterministic function of the enclave identity;
            # a change means the identity changed (new MRENCLAVE on testnet, or
            # a different CAS secret). Say so — funds sit at the OLD address.
            print(f"\t⚠  ESR wallet address changed: {esr['wallet_address']} -> {address}")
            print("\t   Any balance at the previous address belongs to the previous enclave identity.")
        esr["wallet_address"] = address
        config.write_esr(esr)
        print(f"\t✔  ESR identity address: {address}")
        if "[TESTNET-INSECURE]" in (output or ""):
            print("\t⚠  This network's enclave identity is NOT secret: it is reproducible")
            print("\t   by anyone who runs the published image. Testnet state is not private.")
        return address


def _esr_summary():
        """End-of-publish ESR banner: the enclave's on-chain identity.

        State commits are relayed and PAID by the node (commitFor), so there is
        nothing to fund. This prints the address LAST, where it cannot scroll
        away under docker output, as the identity a frontend reads state by.
        """
        esr = config.read_esr()
        if not esr.get("enabled"):
            return

        print("\n" + "=" * 62)
        print("  ENCLAVE STATE REGISTRY (ESR)")
        print("=" * 62)

        address = (esr.get("wallet_address") or "").strip()
        if not address:
            print("  ✘  ESR is enabled but NO wallet address was captured.")
            print("     The enclave must emit ESR_WALLET_ADDRESS during publish; if it")
            print("     did not, the image was likely built by an SDK older than the")
            print("     ESR support or without ESR_CONTRACT_ADDRESS baked in.")
            print("     Fix: pip install -U ethernity-cloud-sdk-py && ecld-build && ecld-publish")
            print("=" * 62)
            return

        print(f"  ESR identity address : {address}")
        print("                         (saved in .config.json; the address your")
        print("                          state is filed under -- read it by this)")
        print("  The node relays and pays for your state commits; nothing to fund.")
        print("=" * 62)


def _extract_certificate_pem(output):
        """Return the first full PEM certificate block found in `output`, or ''.

        Tolerates a marker prefix on the BEGIN line (e.g. "PUBLIC_CERT: -----BEGIN
        CERTIFICATE-----") and any interleaved log lines before/after the block.
        """
        import re
        m = re.search(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            output,
            re.DOTALL,
        )
        return m.group(0).strip() if m else ""


def _is_valid_certificate(value):
        """True only if `value` is a parseable PEM X.509 certificate.

        Rejects empty strings, log noise, and anything that merely contains the
        BEGIN marker but isn't actually a decodable certificate.
        """
        if not value or not isinstance(value, str):
            return False
        pem = _extract_certificate_pem(value)
        if not pem:
            return False
        try:
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend
            x509.load_pem_x509_certificate(pem.encode("utf-8"), default_backend())
            return True
        except Exception:
            # Fall back to a structural check if cryptography is unavailable:
            # require both markers and a non-trivial base64 body between them.
            body = pem
            for mark in ("-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"):
                body = body.replace(mark, "")
            return len("".join(body.split())) > 64


def check_public_key_certificate():
        if os.path.exists("PUBLIC_KEY.txt"):
            with open("PUBLIC_KEY.txt", "r") as f:
                PUBLIC_KEY_SECURELOCK_RES = f.read().strip()

        if (
            not PUBLIC_KEY_SECURELOCK_RES
            or "-----BEGIN CERTIFICATE-----" not in PUBLIC_KEY_SECURELOCK_RES
        ):
            print("Error: Could not fetch PUBLIC_KEY_SECURELOCK")
            exit(1)

 
        #with open("certificate.securelock.crt", "w") as f:
        #    f.write(PUBLIC_KEY_SECURELOCK_RES)

        #print("# Finished certificate generation")

        #if os.path.exists("certificate.trustedzone.crt"):
        #    os.remove("certificate.trustedzone.crt")

        #try:
        #    PUBLIC_KEY_TRUSTEDZONE = image_registry.get_trusted_zone_public_key()
        #except Exception as e:
        #    print(e)

        #with open("certificate.trustedzone.crt", "w") as f:
        #    f.write(PUBLIC_KEY_TRUSTEDZONE)

        # copy both certificates to the registry folder
        # shutil.copy("certificate.securelock.crt", registry_path)
        # shutil.copy("certificate.trustedzone.crt", registry_path)

def generate_certificates():
    # Generate a key pair
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=4096,
    )

    # Get the public key
    public_key = private_key.public_key()

    # Get SECURELOCK_SESSION from environment variable or default value
    organization_name = config.read(
        "SECURELOCK_SESSION"
    )

    # Build subject and issuer names (self-signed certificate)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "AU"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Some-State"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization_name),
        ]
    )

    # Set validity period (not before one year ago, not after two years from now)
    valid_from = datetime.utcnow() - timedelta(days=365)
    valid_to = valid_from + timedelta(days=3 * 365)  # Valid for 3 years total

    # Serial number (use 1 for consistency)
    serial_number = 1

    # Build the certificate
    builder = x509.CertificateBuilder()
    builder = builder.subject_name(subject)
    builder = builder.issuer_name(issuer)
    builder = builder.public_key(public_key)
    builder = builder.serial_number(serial_number)
    builder = builder.not_valid_before(valid_from)
    builder = builder.not_valid_after(valid_to)

    # Add extensions
    # 1. Subject Key Identifier
    builder = builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
    )

    # 2. Authority Key Identifier
    builder = builder.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key),
        critical=False,
    )

    # 3. Basic Constraints (mark as CA)
    builder = builder.add_extension(
        x509.BasicConstraints(ca=True, path_length=None), critical=True
    )

    # Self-sign the certificate
    certificate = builder.sign(
        private_key=private_key,
        algorithm=hashes.SHA256(),
    )

    # Serialize private key to PEM format (PKCS8)
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    # Serialize certificate to PEM format
    certificate_pem = certificate.public_bytes(
        encoding=serialization.Encoding.PEM,
    )

    # Write private key and certificate to files
    with open(certs_dir / "key.pem", "wb") as f:
        f.write(private_key_pem)

    with open(certs_dir / "cert.pem", "wb") as f:
        f.write(certificate_pem)

    return True

def update_cas_session():
    # Read certificates and data
    with open("etny-securelock-test.yaml", "rb") as f:
        yaml_data = f.read()

    # Set up the request headers
    headers = {"Content-Type": "application/octet-stream"}

    # Perform the HTTPS POST request
    try:


        # Disable only the InsecureRequestWarning
        disable_warnings(InsecureRequestWarning)

        # Create a session to manage certificates and SSL settings
        session = requests.Session()
        session.verify = False  # Equivalent to rejectUnauthorized: false
        session.cert = (certs_dir / "cert.pem", certs_dir / "key.pem")  # Provide the client cert and key

        # Perform the POST request
        response = session.post(
            "https://scone-cas.cf:8081/session", data=yaml_data, headers=headers
        )

        with open("predecessor.json", "w", encoding="utf-8") as f:
            json.dump(response.json(), f, indent=2)

        response_data = response.json()
        predecessor_hash_securelock = response_data.get("hash", None)

        if predecessor_hash_securelock != None:
            config.write("PREDECESSOR_HASH_SECURELOCK", predecessor_hash_securelock)
        else:
            config.write("PREDECESSOR_HASH_SECURELOCK", "")

        if predecessor_hash_securelock == None:
            print("\t\u2718  Error: Could not update session file for securelock")
            print(
                "\n\tSession predecessor is lost and cannot be recovered. Please run ecld-build to increment the version number"
            )
            exit(1)

        return True

    except requests.RequestException as error:

        print("\t\u2714  Could not update session")
        print("\n\tError:", error)
        exit(1)
def main(private_key):
    # A SIGTERM or SIGHUP ends the publish as Ctrl+C does, through the
    # finally below.
    exit_on_interrupt()
    spinner = Spinner()
    recorded_build = recorded_securelock_build()
    image_registry.set_private_key(private_key)
    # A registry seeding its securelock name owners (ECImageRegistryV4 while
    # seedingOpen() answers true) refuses the securelock's registration with
    # SeedingOpen(): the publish stops here, before anything is started, as
    # it does when the registry's answer cannot be read.
    try:
        seeding = image_registry.seeding_open()
    except Exception as e:
        print(f"\t✖  Could not read whether the image registry is seeding: {e}")
        exit(1)
    if seeding:
        print(f"\t✖  {seeding_refusal(image_registry.image_registry_address)}")
        exit(1)
    # ECLD_EPC_MIB, the EPC the securelock needs in MiB (image_registry
    # epc_units_of_setting): a setting that is not a whole number of 1 to
    # 4,194,240 ends the publish here, before anything is started.
    try:
        epc_units_of_setting(os.environ.get(EPC_SETTING))
    except ValueError as e:
        print(f"\t✖  {e}")
        exit(1)
    project_name = config.read("PROJECT_NAME") or "publish"
    # Where the image goes. An IPFS API of the application's own
    # (ECLD_IPFS_ENDPOINT / ECLD_IPFS_TOKEN, else the stored IPFS_ENDPOINT /
    # IPFS_TOKEN; the token is sent verbatim as the Authorization header)
    # takes precedence. Otherwise the publish runs its own Kubo, peered with
    # the bootnode, which holds the image until its certificate is on chain.
    ipfs_endpoint = os.environ.get("ECLD_IPFS_ENDPOINT", "").strip() or (config.read("IPFS_ENDPOINT") or "")
    ipfs_token = os.environ.get("ECLD_IPFS_TOKEN", "").strip() or (config.read("IPFS_TOKEN") or "")
    # The publish's containers: its Kubo, and the registry serving this
    # build's image tree, which the publish measures and harvests from
    # (started by _publish once docker is checked). Both are started inside
    # the try, so the finally reaches them when the publish ends, on success
    # and on every failure path alike, an interrupt during the Kubo's start
    # included: the registry is removed; the Kubo is released, which removes
    # it unless it serves a registered image whose certificate is not on
    # chain yet (`LocalKubo.release`), a node taken over from a previous
    # publish included.
    local_kubo = LocalKubo(project_name) if not own_endpoint(ipfs_endpoint) else None
    local_registry = LocalRegistry(project_name, os.path.join(os.getcwd(), "build", "registry"))
    try:
        if local_kubo is not None:
            # The spinner prints an exception the start raises and returns None.
            if not spinner.spin_till_done("Starting the publish's IPFS node", local_kubo.start):
                exit(1)
            ipfs_client = IPFSClient(local_kubo.api_url, None)
        else:
            ipfs_client = IPFSClient(ipfs_endpoint, ipfs_token or None)
        # The public API, for the pins a V1 registry needs (below); it takes a
        # pin only with a token.
        public_ipfs = IPFSClient(PUBLIC_IPFS_API, ipfs_token) if ipfs_token else None
        _publish(private_key, spinner, ipfs_client, local_kubo, local_registry, recorded_build, public_ipfs)
    finally:
        local_registry.stop()
        if local_kubo is not None:
            local_kubo.release()


def _pin_on_public_api(spinner, public_ipfs, cids):
    """On a V1 registry nothing is recorded before the certificate, so the
    bootnode's mirror pins nothing from the publish's Kubo, and the
    certificate extraction service and the nodes, which fetch from the
    bootnode, would wait on an image it never receives: the image and the
    compose are pinned on the public API, which fetches them from the
    publish's Kubo over the connection that Kubo holds to it. The pin takes a
    token; without one the publish stops here, before anything is on chain."""
    if public_ipfs is None:
        print("\t✖  This network's image registry records an image only with its certificate, "
              "so the image must be pinned on the public IPFS API before the certificate is extracted, "
              "and the public API takes a pin only with a token.")
        print("\t   Set ECLD_IPFS_TOKEN (or IPFS_TOKEN in .config.json) to a writer token of ipfs.ethernity.cloud and publish again.")
        exit(1)
    for cid in cids:
        if not spinner.spin_till_done(f"Pinning {cid} on the public IPFS API", public_ipfs.pin, cid):
            print(f"\t✖  The public IPFS API did not pin {cid}")
            exit(1)


def _record_epc_need(ipfs_hash):
    """The EPC need ECLD_EPC_MIB states, recorded for the registered image
    `ipfs_hash` (ImageRegistry.record_epc_need), and what the developer is
    told. The publish ends when a need recorded already differs, when the
    write is refused and when the registry's answer cannot be read."""
    try:
        told = image_registry.record_epc_need(ipfs_hash, epc_units_of_setting(os.environ.get(EPC_SETTING)))
    except Exception as e:
        print(f"\t✖  {e}")
        exit(1)
    if told:
        print(f"\t   {told}")


def _write_key_set(road, harvest_text, ipfs_hash, network):
    """The securelock's suite-2 key set written for the registered image
    `ipfs_hash` on `road` (key_set_publish): the harvest's key, on the
    attested road the members' record of the session's key set in the key
    store of the network's ValidatorRegistry, then setImageKeySet. The
    publish ends, with no key set and no certificate written, at a step
    that refuses and where the registry's answer cannot be read."""
    try:
        key = key_set_publish.harvested_key(harvest_text)
        record = None
        if road == key_set_publish.ROAD_ATTESTED:
            validator_registry = BlockchainNetworks.get_validator_registry_address(network)
            print(f"\t   Waiting for the members' record of {config.read('SECURELOCK_SESSION')}'s key set")
            record = key_set_publish.wait_for_record(
                lambda name: image_registry.members_record(validator_registry, name),
                config.read("SECURELOCK_SESSION"))
        told = image_registry.write_key_set(ipfs_hash, key_set_publish.value_of(road, key, record))
    except Exception as e:
        print(f"\t✖  {e}")
        exit(1)
    print(f"\t✔  {told}")


def _check_key_set(road, ipfs_hash, network):
    """The image's key set as the registry holds it, read back with the
    readers' checks (key_set_publish.read_back_refusal); the publish ends
    where it fails: the image takes no order."""
    validator_registry = BlockchainNetworks.get_validator_registry_address(network)
    try:
        session = image_registry.image_session(ipfs_hash) if road == key_set_publish.ROAD_ATTESTED else ""
        why = key_set_publish.read_back_refusal(
            road, image_registry.image_key_set(ipfs_hash) or b"", session,
            lambda name: image_registry.members_record(validator_registry, name))
    except Exception as e:
        print(f"\t✖  The image's suite-2 key set could not be read back: {e}")
        exit(1)
    if why is not None:
        print(f"\t✖  The image's suite-2 key set fails {why}: the image takes no order")
        exit(1)
    print(f"\t✔  The image's suite-2 key set passes the readers' checks")


def _publish(private_key, spinner, ipfs_client, local_kubo, local_registry, recorded_build, public_ipfs=None):

    BLOCKCHAIN_NETWORK = config.read("BLOCKCHAIN_NETWORK")
    DAPP_TYPE = config.read("DAPP_TYPE")

    BLOCKCHAIN_CONFIG = BlockchainNetworks.get_details_by_enum_name(BLOCKCHAIN_NETWORK)

    TEMPLATE_CONFIG = BLOCKCHAIN_CONFIG.template_image.get(DAPP_TYPE)

    # The road of the securelock's suite-2 key set (key_set_publish): an
    # image of a session whose name gets no key-set record is not registered.
    try:
        key_set_road = key_set_publish.road(BLOCKCHAIN_CONFIG, TEMPLATE_CONFIG.trusted_zone_image)
    except key_set_publish.KeySetRefusal as refusal:
        print(f"\t✖  {refusal}")
        exit(1)
    session_refusal = key_set_publish.session_refusal(key_set_road, config.read("SECURELOCK_SESSION") or "")
    if session_refusal is not None:
        print(f"\t✖  Refusing to publish: {session_refusal}")
        exit(1)

    IPFS_HASH = ""
    IPFS_DOCKER_COMPOSE_HASH = ""
    IPFS_HASH_PUBLISH = ""

    global current_dir, build_dir, certs_dir, run_dir
    current_dir = os.getcwd()
    build_dir = Path.cwd()  / "build" / "securelock" / "run"
    certs_dir = Path.cwd()  / "build" / "certs"

    # make sure it exists
    os.makedirs(build_dir, exist_ok=True)
    os.makedirs(certs_dir, exist_ok=True)
    run_dir = Path(__file__).resolve().parent / "run"
    registry_path = local_registry.tree
    config.write("REGISTRY_PATH", registry_path)

    result = spinner.spin_till_done("Checking docker service", get_docker_server_info)

    if not result:
        print("Error: Docker version not found. Please install and run docker service.")
        exit(1)

    if not spinner.spin_till_done("Serving this build's image tree", local_registry.start):
        exit(1)

    project_services.svc_notice(current_dir, "ecld-publish")

    if not spinner.spin_till_done("Updating docker composer files", update_docker_compose_files, build_dir, local_registry.host):
        exit(1)

    os.chdir(build_dir)

    if not spinner.spin_till_done("Pulling this build's images", pull_build_images):
        exit(1)

    mrenclave_securelock = spinner.spin_till_done(
        "Calculating enclave hash",
        extract_scone_hash,
        "etny-securelock")
    if not mrenclave_securelock:
        exit(1)

    # ----- The measured image is this build's -----
    # The local compose names the registry serving this project's own tree,
    # so the measurement is of the image the publish uploads and registers,
    # whatever the machine's localhost:5000 registry holds; the digest and
    # the signed MRENCLAVE ecld-build recorded are checked against the tree's
    # on every network.
    recorded_digest, recorded_signed = recorded_build
    served_digest = served_securelock_digest(local_registry.image("etny-securelock"))
    if served_digest != recorded_digest:
        print(f"Error: the securelock served by this build's image tree has digest {served_digest or 'none'}, "
              f"not the SECURELOCK_IMAGE_DIGEST recorded at build ({recorded_digest}).")
        print("       The tree does not hold the image ecld-build recorded. Refusing to publish; run ecld-build again.")
        exit(1)
    if mrenclave_securelock != recorded_signed:
        print(f"Error: securelock runtime MRENCLAVE ({mrenclave_securelock}) != MRENCLAVE_SECURELOCK_SIGNED recorded at build ({recorded_signed}).")
        print("       The measured enclave is not the one ecld-build signed. Refusing to publish; run ecld-build again.")
        exit(1)
    print(f"\t✔  The measured securelock is this build's image ({served_digest})")

    # ----- MRENCLAVE match-gate (mainnet) -----
    # The runtime enclave (measured just above via SCONE_HASH, with the same env
    # the harvest uses) MUST match the MRENCLAVE signed --production at build
    # time. A mismatch means SCONE recomputed the measurement at load because the
    # runtime enclave-creation params drifted from the signed binary -- and a
    # runtime recompute produces a DEBUG enclave that CAS rejects ("Debug mode is
    # enabled"). Refuse to publish such an image instead of failing opaquely
    # later (or registering an untrusted identity on-chain).
    if BLOCKCHAIN_CONFIG.cas_provisioned:
        signed_mrenclave = extract_signed_mrenclave("etny-securelock")
        if not signed_mrenclave or signed_mrenclave != mrenclave_securelock:
            print(f"Error: securelock runtime MRENCLAVE ({mrenclave_securelock}) != signed MRENCLAVE ({signed_mrenclave}).")
            print("       The runtime enclave differs from the --production-signed binary (SCONE recomputed -> debug).")
            print("       Refusing to publish. Rebuild with the current SDK (ecld-build) and retry.")
            exit(1)
        print("\t✔  MRENCLAVE match-gate passed: runtime enclave matches the --production-signed MRENCLAVE")

    if mrenclave_securelock != config.read("MRENCLAVE_SECURELOCK"):

        config.write("MRENCLAVE_SECURELOCK", mrenclave_securelock)
        
        spinner.spin_till_done(
            "Deploying configuration template",
            process_yaml_template,
            "etny-securelock-test.yaml.tpl",
            "etny-securelock-test.yaml",
        )
        
        # Where the session goes depends on who provisions the securelock.
        # mainnet: POSTed to the Scontain CAS. A testnet with a SessionRegistry:
        # registered ON-CHAIN there, below, once the image is registered. A
        # testnet without one: no session at all -- the enclave self-signs from
        # MR_ENCLAVE, and a CAS-issued SERVER_CERT would not match the key it
        # generates.
        if BLOCKCHAIN_CONFIG.network_type == 'mainnet':
            # Generate certificates if needed
            key_pem_path = certs_dir / "key.pem"
            cert_pem_path = certs_dir / "cert.pem"

            if (
                not os.path.exists(key_pem_path)
                or not os.path.exists(cert_pem_path)
            ):
                spinner.spin_till_done("Generating certificate for session registration", generate_certificates)

            spinner.spin_till_done("Registering session into CAS", update_cas_session)
        elif not BLOCKCHAIN_CONFIG.cas_provisioned:
            print("\t✔  Testnet: skipping CAS session registration (enclave self-signs from MR_ENCLAVE)")

        config.write("MRENCLAVE_SECURELOCK", mrenclave_securelock)

    else:
        IPFS_HASH = config.read("IPFS_HASH")
        IPFS_DOCKER_COMPOSE_HASH = config.read("IPFS_DOCKER_COMPOSE_HASH")
        # A CAS testnet registers the session on every publish, below, from
        # this file; updating the compose files recreated the directory.
        if BLOCKCHAIN_CONFIG.cas_provisioned and BLOCKCHAIN_CONFIG.network_type != 'mainnet':
            render_session_file("etny-securelock-test.yaml.tpl", "etny-securelock-test.yaml")

    # The IPFS hashes point at THIS build's image + compose before the
    # certificate extraction, whichever extraction path (local SGX or the
    # remote service) is taken below.
    #
    # The upload is cached KEYED ON THE BUILD CONTENT: the on-disk registry +
    # compose are fingerprinted locally and the stored CID is reused only when
    # the fingerprint matches what was last uploaded, so a publish retry of an
    # unchanged build does not re-send the ~1.2GB image (an IPFS add is a full
    # HTTP POST; content-addressing dedups only on the receiving node). A hash
    # left over from a DIFFERENT build never matches and triggers a fresh
    # upload. Only an IPFS endpoint of the application's own keeps what was
    # uploaded to it: the publish's own Kubo starts empty, so with it the
    # build is always added.
    build_fingerprint = spinner.spin_till_done(
        "Fingerprinting built enclave image",
        _local_build_fingerprint,
        registry_path,
        "docker-compose-final.yml",
    )
    stored_fingerprint = config.read("IPFS_UPLOAD_FINGERPRINT")
    stored_ipfs_hash = config.read("IPFS_HASH")
    stored_compose_hash = config.read("IPFS_DOCKER_COMPOSE_HASH")
    reuse_upload = bool(
        local_kubo is None
        and build_fingerprint
        and build_fingerprint == stored_fingerprint
        and stored_ipfs_hash
        and stored_compose_hash
    )

    # On a two-step registry (ECImageRegistryV2 and later) the image is
    # recorded before its certificate exists, from the publishing wallet, with
    # the IPFS node that holds it: the bootnode's mirror pins it and the
    # extraction service queues it from that record, and the same wallet
    # writes the certificate below. The record is made first, under the CIDs
    # the upload gives, hashed before anything is stored: on
    # ECImageRegistryV3 that binds the image name to this wallet before the
    # upload, the session registration or anything else discloses it. A V1
    # registry takes the record and the certificate in one addImage call.
    try:
        registry_v2 = image_registry.is_v2()
    except Exception as e:
        print(f"\t✖  Could not read the image registry: {e}")
        exit(1)
    if key_set_road is not None and not registry_v2:
        print("\t✖  This network's image registry records an image only with its certificate and holds no "
              "suite-2 key sets: an image with no key set takes no order. Nothing is registered.")
        exit(1)
    if reuse_upload:
        IPFS_HASH = stored_ipfs_hash
        IPFS_DOCKER_COMPOSE_HASH = stored_compose_hash
        print(f"\t\u2714  Build unchanged since last upload; reusing pinned CID {IPFS_HASH}")
    elif registry_v2:
        try:
            IPFS_DOCKER_COMPOSE_HASH = spinner.spin_till_done(
                "Hashing docker compose file for IPFS",
                ipfs_client.upload,
                "docker-compose-final.yml",
                True,
            )
        except Exception as e:
            print(f"\t\u2716  Could not hash docker-compose-final.yml for IPFS: {e}")
            exit(1)
        IPFS_HASH = ipfs_client.upload(registry_path, only_hash=True)
        if not IPFS_HASH or not IPFS_DOCKER_COMPOSE_HASH:
            print("\t\u2716  Error: Could not hash the enclave for IPFS")
            exit(1)

    ipfs_peer = ""
    if registry_v2:
        if local_kubo is not None:
            ipfs_peer = local_kubo.peer_multiaddr()
        try:
            image_registry.register_image(IPFS_HASH, IPFS_DOCKER_COMPOSE_HASH, ipfs_peer)
        except Exception as e:
            print(f"\t\u2716  {e}")
            exit(1)
        # From here the registered image's source is this Kubo, until its
        # certificate is on chain.
        if local_kubo is not None:
            local_kubo.serving = True
        # The image's EPC need (ECLD_EPC_MIB), written once, after the
        # registration and before the certificate.
        _record_epc_need(IPFS_HASH)

    if not reuse_upload:
        registered_cids = (IPFS_HASH, IPFS_DOCKER_COMPOSE_HASH)
        try:
            IPFS_DOCKER_COMPOSE_HASH = spinner.spin_till_done(
                "Uploading and pinning docker compose file to IPFS",
                ipfs_client.upload,
                "docker-compose-final.yml"
            )
        except Exception as e:
            print("\t\u2716  Could not upload docker-compose-final.yml to IPFS")
            print(f"\t Error uploading: {e}")
            exit(1)
        config.write("IPFS_DOCKER_COMPOSE_HASH", IPFS_DOCKER_COMPOSE_HASH)

        IPFS_HASH = ipfs_client.upload(registry_path)
        if not IPFS_HASH:
            print("\t\u2716  Error: Could not upload enclave to IPFS")
            exit(1)
        config.write("IPFS_HASH", IPFS_HASH)
        if registry_v2 and (IPFS_HASH, IPFS_DOCKER_COMPOSE_HASH) != registered_cids:
            print(f"\t\u2716  The upload gave {IPFS_HASH} (compose {IPFS_DOCKER_COMPOSE_HASH}), "
                  f"not the registered {registered_cids[0]} (compose {registered_cids[1]})")
            exit(1)
        # Record what these CIDs were computed from, so future publishes only
        # reuse them while the on-disk build is byte-identical.
        config.write("IPFS_UPLOAD_FINGERPRINT", build_fingerprint)

    if registry_v2 and local_kubo is not None:
        local_kubo.provide(IPFS_HASH)
        local_kubo.provide(IPFS_DOCKER_COMPOSE_HASH)
    elif not registry_v2 and local_kubo is not None:
        _pin_on_public_api(spinner, public_ipfs, (IPFS_DOCKER_COMPOSE_HASH, IPFS_HASH))

    # A testnet with a SessionRegistry: the session is registered ON-CHAIN
    # there, which the validator set reads, on every publish (a body already
    # registered is reported and left as it is), now that the image name is
    # this wallet's: the SessionRegistry takes a securelock session only from
    # the wallet that owns it. The session body is added through the same
    # IPFS API as the image, with the same Authorization header. The publish
    # then waits until the validators serve the session, because the
    # public-key harvest below provisions the enclave from them.
    if BLOCKCHAIN_CONFIG.cas_provisioned and BLOCKCHAIN_CONFIG.network_type != 'mainnet':
        registry_address = BlockchainNetworks.get_session_registry_address(BLOCKCHAIN_NETWORK)
        with open("etny-securelock-test.yaml", "rb") as f:
            session_body = f.read()
        name, session_hash_hex, body_cid, registered = session_registry.register(
            BLOCKCHAIN_CONFIG, registry_address,
            BlockchainNetworks.get_session_rules_form(BLOCKCHAIN_NETWORK),
            private_key, session_body, ipfs_client.api_url,
            ipfs_headers=ipfs_client.headers)
        if registered:
            print(f"\t\u2714  Session {name} registered on-chain (body {body_cid})")
            session_registry.wait_visible(
                BLOCKCHAIN_CONFIG.rpc_url, registry_address, name, session_hash_hex)
        else:
            print(f"\t\u2714  Session {name} already registered on-chain with this body (0x{session_hash_hex})")

    print('\n\u276f\u276f Extracting public key from enclave')

    if os.path.exists("certificate.securelock.crt"):
        os.remove("certificate.securelock.crt")


    ENCLAVE_PUBLIC_KEY = spinner.spin_till_done("Extracing public key using local docker", extract_public_key_local)
    # The text the harvest's SUITE2_KEY:0051: line is read from: the
    # enclave's output at the local harvest, the service's answer at the
    # remote one.
    harvest_text = harvest_output

    if not ENCLAVE_PUBLIC_KEY:
        print("\n\t\tTo publish the eclave, the public key needs to be extracted and for this SGX technology is required.\n\t\tIt seems that your machine is not configured to use SGX.\n")

        # Answering "always" persists the choice to .config.json, so subsequent
        # publishes use the remote extraction service without asking again.
        # Delete REMOTE_CERT_EXTRACTION from .config.json (or set it to
        # anything other than "always") to be prompted once more.
        # ECLD_REMOTE_CERT_EXTRACTION overrides both (RFC §9): "always"/"never".
        env_choice = os.environ.get("ECLD_REMOTE_CERT_EXTRACTION", "").strip().lower()
        if env_choice == "never":
            print("\t\t✘  Remote extraction disabled by ECLD_REMOTE_CERT_EXTRACTION=never")
            print("\n\t\tPlease configure local SGX support and run the setup again")
            exit(1)
        saved_choice = env_choice or str(config.read("REMOTE_CERT_EXTRACTION") or "").lower()
        if saved_choice == "always":
            print("\t\t✔  Using Ethernity Cloud public key extraction service (saved choice: always)")
            should_generate_certificates = "y"
        else:
            options = ["y", "n", "yes", "no", "always"]
            should_generate_certificates = prompt_options(
                "\t\tDo you want to use Ethernity Cloud public key extraction service? [Y/n/always]:",
                options,
                "y",
            ).lower()
            if should_generate_certificates == "always":
                config.write("REMOTE_CERT_EXTRACTION", "always")
                print("\t\t✔  Saved: remote certificate extraction will run automatically from now on")
                should_generate_certificates = "y"

        if should_generate_certificates != "y" and should_generate_certificates != "yes":
            print("\n\t\tPlease configure local SGX support and run the setup again")
            exit(1)

        print()
        # IPFS_HASH / IPFS_DOCKER_COMPOSE_HASH point at THIS build (added
        # above, before the extraction). The remote extraction service fetches
        # the image by them, from the publish's IPFS node or the bootnode.
        # The service takes strings; VERSION is stored as a number.
        ENCLAVE_PUBLIC_KEY = public_key_service.main(
            enclave_name=BLOCKCHAIN_CONFIG.securelock_name(config.read("PROJECT_NAME")),
            protocol_version="v3",
            network=config.read("BLOCKCHAIN_NETWORK"),
            template_version=str(config.read("VERSION")),
            ipfs_hash=IPFS_HASH,
            docker_composer_hash=IPFS_DOCKER_COMPOSE_HASH,
            chain_registered=registry_v2,
        )
        # The service may return either the bare cert or a dict that also
        # carries the enclave's ESR wallet address (RFC §5.2).
        if isinstance(ENCLAVE_PUBLIC_KEY, dict):
            _esr_remote = ENCLAVE_PUBLIC_KEY.get("esrWalletAddress")
            ENCLAVE_PUBLIC_KEY = ENCLAVE_PUBLIC_KEY.get("publicKey")
            if _esr_remote:
                _capture_esr_wallet_address(f"ESR_WALLET_ADDRESS: {_esr_remote}")
        harvest_text = str(ENCLAVE_PUBLIC_KEY or "")

        _esr_cfg = config.read_esr()
        if _esr_cfg.get("enabled") and not _esr_cfg.get("wallet_address"):
            print()
            print("\t⚠  ESR is enabled but the enclave's wallet address is unknown.")
            print("\t   The address is derived from the enclave identity key, which on")
            print("\t   mainnet exists only inside the enclave — the remote extraction")
            print("\t   service cannot compute it. Run one publish on an SGX-capable host")
            print("\t   (local extraction) to record ESR.wallet_address, then republish.")
            print()

    os.chdir(current_dir)

    # Guard: never register a malformed public key on-chain. Whichever path
    # produced ENCLAVE_PUBLIC_KEY (local docker extraction or the remote
    # extraction service), it MUST be a proper PEM certificate. A past bug stored
    # surrounding log noise (e.g. an IPFS "Saving file(s) to Qm..." line) as the
    # cert; the node then couldn't decrypt the client challenge and every task
    # failed with "MAC check failed". On-chain image registrations are effectively
    # permanent for that version, so fail loudly here instead of poisoning it.
    if not _is_valid_certificate(ENCLAVE_PUBLIC_KEY):
        preview = (str(ENCLAVE_PUBLIC_KEY) or "")[:120].replace("\n", "\\n")
        print(
            "\n\t\u2716  Refusing to register: the extracted enclave public key is "
            "not a valid PEM certificate."
        )
        print(f"\t   got: {preview!r}")
        print(
            "\t   This usually means the certificate extraction captured log "
            "output instead of the enclave cert. Re-run extraction (ensure SGX/"
            "the extraction service returned a -----BEGIN CERTIFICATE----- block) "
            "before registering."
        )
        exit(1)

    print(f'\n\u276f\u276f Registering enclave on {BLOCKCHAIN_NETWORK}')

    # The suite-2 key set before the certificate, so that the image is
    # reachable by name (which needs the certificate) with its key set there.
    if key_set_road is not None:
        _write_key_set(key_set_road, harvest_text, IPFS_HASH, BLOCKCHAIN_NETWORK)
    elif image_registry.newest_key_set(BLOCKCHAIN_CONFIG.securelock_name(config.read("PROJECT_NAME"))):
        print(f"\t\u2716  The newest certified image of {BLOCKCHAIN_CONFIG.securelock_name(config.read('PROJECT_NAME'))} "
              "holds a suite-2 key set and this publish writes none: no certificate is written.")
        exit(1)

    if not registry_v2:
        # A V1 registry records no EPC need: _record_epc_need tells the
        # developer when ECLD_EPC_MIB states one above a unit.
        _record_epc_need(IPFS_HASH)
    try:
        if registry_v2:
            image_registry.set_image_cert(IPFS_HASH, ENCLAVE_PUBLIC_KEY)
        else:
            image_registry.register_securelock_image(ENCLAVE_PUBLIC_KEY)
    except Exception as e:
        print(f"\t\u2716  {e}")
        exit(1)
    if local_kubo is not None:
        local_kubo.serving = False
    if key_set_road is not None:
        _check_key_set(key_set_road, IPFS_HASH, BLOCKCHAIN_NETWORK)

    # The on-chain session points at the image it admits, so a validator can
    # pin the image beside the body it serves.
    if BLOCKCHAIN_CONFIG.cas_provisioned and BLOCKCHAIN_CONFIG.network_type != 'mainnet':
        session_registry.link_image(
            BLOCKCHAIN_CONFIG,
            BlockchainNetworks.get_session_registry_address(BLOCKCHAIN_NETWORK),
            private_key, config.read("SECURELOCK_SESSION"), IPFS_HASH)
        print(f"\t✔  Session {config.read('SECURELOCK_SESSION')} linked to image {IPFS_HASH}")

    # The LAST thing a publish prints: the ESR identity address, where it
    # cannot scroll away. State commits are relayed and paid by the node, so
    # there is nothing to fund. Never allowed to fail the publish.
    try:
        _esr_summary()
    except Exception as e:
        print(f"\t⚠  could not print the ESR summary: {e}")
