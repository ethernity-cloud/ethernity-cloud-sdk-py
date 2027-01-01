import os
import queue
import sys
import time
import threading
import subprocess
import re
import shutil
import yaml


from ethernity_cloud_sdk_py.commands import cli_env
from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from ethernity_cloud_sdk_py.commands.pynithy import (cas_resolver, key_set_publish, project_services, publish_bounds,
                                                     session_registry)
import ethernity_cloud_sdk_py.commands.pynithy.run.public_key_service as public_key_service
from ethernity_cloud_sdk_py.commands.pynithy.run.image_registry import (EPC_SETTING, ImageRegistry,
                                                                       epc_units_of_setting, reward_address_of,
                                                                       seeding_refusal)
from ethernity_cloud_sdk_py.commands.pynithy.ipfs_client import PIN_WAIT_SECONDS, IPFSClient, wait_until_pinned
from ethernity_cloud_sdk_py.commands.pynithy.local_kubo import PUBLIC_IPFS_API, LocalKubo, exit_on_interrupt, own_endpoint
from ethernity_cloud_sdk_py.commands.pynithy.local_registry import LocalRegistry, container_name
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


def recorded_trustedzone_build():
    """The trustedzone ecld-build bundled, as it recorded it in .config.json:
    the digest of the manifest it pushed into the tree
    (TRUSTEDZONE_IMAGE_DIGEST) and the measurement the image is signed with
    (MRENCLAVE_TRUSTEDZONE_SIGNED). A build without them ends the publish."""
    digest = str(config.read("TRUSTEDZONE_IMAGE_DIGEST") or "").strip()
    signed = str(config.read("MRENCLAVE_TRUSTEDZONE_SIGNED") or "").strip()
    if not digest or not signed:
        print("Error: this build records no TRUSTEDZONE_IMAGE_DIGEST and MRENCLAVE_TRUSTEDZONE_SIGNED.")
        print("       Run ecld-build, then publish again.")
        exit(1)
    return digest, signed


def recorded_las_build():
    """The LAS ecld-build pushed into its tree, as it recorded it in
    .config.json: the digest of the manifest it pushed (LAS_IMAGE_DIGEST),
    empty on an -unsafe network, whose tree carries none. A build that
    records none on another network ends the publish."""
    digest = str(config.read("LAS_IMAGE_DIGEST") or "").strip()
    network = BlockchainNetworks.get_details_by_enum_name(config.read("BLOCKCHAIN_NETWORK"))
    if not digest and not network.is_unsafe:
        print("Error: this build records no LAS_IMAGE_DIGEST.")
        print("       Run ecld-build, then publish again.")
        exit(1)
    return digest


def recorded_build_target():
    """Ends the publish, before anything is started, where the build was made
    for another network or template than the project is set to, or with
    saved state on bakes another state registry than the network's, or
    records none of them (BUILD_NETWORK, BUILD_TEMPLATE,
    BUILD_STATE_REGISTRY: pynithy/build.py record_build)."""
    network, template = config.read("BLOCKCHAIN_NETWORK"), config.read("DAPP_TYPE")
    built = (config.read("BUILD_NETWORK") or "", config.read("BUILD_TEMPLATE") or "")
    if not all(built):
        print("Error: this build records no network and template it was made for.")
        print("       Run ecld-build, then publish again.")
        exit(1)
    if built != (network, template):
        print(f"Error: this build was made for {built[0]} ({built[1]}), and the project is set to "
              f"{network} ({template}).")
        print("       Refusing to publish; run ecld-build again.")
        exit(1)
    esr = config.read_esr()
    baked = str(config.read("BUILD_STATE_REGISTRY") or "")
    state_registry = BlockchainNetworks.get_esr_contract_address(network)
    if esr.get("enabled") and baked.lower() != state_registry.lower():
        print(f"Error: this build bakes the state registry {baked or 'none'}, and the state registry of "
              f"{network} is {state_registry}.")
        print("       Refusing to publish; run ecld-build again.")
        exit(1)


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
            return sha256_hash
        else:
            raise Exception(f"No SHA256 hash found in the output.")

    except subprocess.CalledProcessError as e:
        raise Exception(f"Error while executing {command}: {e.output.decode().strip()}")

def extract_signed_mrenclave(service):
    """Read the MRENCLAVE that was signed at build time (baked into the image as
    /signed_mrenclave.txt by its Dockerfile). Used by the match-gate of a
    CAS-attested network: if the runtime SCONE_HASH measurement differs from this value,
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


# The heap the trustedzone of a PoX 2.0 network is signed and registered
# with by its pipeline (--heap=512M), which the composes name for
# etny-trustedzone: SCONE measures the enclave with the heap it is started
# with, and another heap is another enclave than the registered one.
TRUSTEDZONE_HEAP = "512M"
# What each enclave runs, word for word as its image's ENTRYPOINT, its
# session's command and its fixed start's vector name it: the composes'
# command of etny-securelock and of etny-trustedzone.
SECURELOCK_COMMAND = ["/usr/local/bin/python", "-I", "/etny-securelock/securelock.py"]
TRUSTEDZONE_COMMAND = ["/usr/local/bin/python", "-I", "/etny-trustedzone/trustedzone.py"]
# The extension an -unsafe trustedzone's self-signed certificate records its
# MR_ENCLAVE in, as hex text.
MEASUREMENT_EXTENSION = "1.3.6.1.4.1.99999.1"


def certificate_measurement(certificate):
    """The MR_ENCLAVE an -unsafe enclave's certificate (PEM text) records in
    MEASUREMENT_EXTENSION, as 64 lower-case hex digits; None where it records
    none of that form or the text is no certificate."""
    from cryptography import x509
    try:
        cert = x509.load_pem_x509_certificate(str(certificate).encode("ascii"))
        value = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(MEASUREMENT_EXTENSION)).value.value
        recorded = value.decode("ascii").strip().lower()
    except (ValueError, UnicodeError, x509.ExtensionNotFound, AttributeError):
        return None
    return recorded if re.fullmatch(r"[0-9a-f]{64}", recorded) else None


def _normalised(measurement):
    """A measurement as the members compare one: trimmed, without a leading
    0x, in lower case."""
    text = str(measurement).strip().lower()
    return text[2:] if text.startswith("0x") else text


def trustedzone_session_of(trustedzone_name):
    """The session of the newest certified image of `trustedzone_name`
    (getTrustedZoneImageSession of the hash
    getLatestTrustedZoneImageCertPublicKey(name, "v3") answers). Raises
    RuntimeError where the registry records none."""
    session = None
    trustedzone_hash = image_registry.get_trusted_zone_hash(trustedzone_name, "v3")
    if trustedzone_hash:
        session = image_registry.get_trustezone_image_session(trustedzone_hash)
    if not session:
        raise RuntimeError(f"the image registry records no trustedzone session for {trustedzone_name}")
    return session


def trustedzone_admission_refusal(blockchain_config, measured):
    """Why the trustedzone this build's tree bundles, which measures
    `measured`, is refused: on a CAS-attested network where the rules of the
    latest version of its session in the SessionRegistry do not list it for
    the service `application`, on an -unsafe network where the newest
    certificate of the trustedzone's name records another measurement. None
    where it is admitted, and on any other network."""
    name = config.read("TRUSTED_ZONE_IMAGE")
    network = blockchain_config.name
    if blockchain_config.cas_provisioned:
        session = trustedzone_session_of(name)
        admitted = session_registry.admitted_measurements(
            blockchain_config, BlockchainNetworks.get_session_registry_address(network),
            BlockchainNetworks.get_session_rules_form(network), session, "application")
        if admitted is None:
            return f"the SessionRegistry holds no version of the trustedzone's session {session}"
        if _normalised(measured) not in {_normalised(m) for m in admitted}:
            return (f"the trustedzone of this build's tree measures {measured}, which the rules of its session "
                    f"{session} do not list")
    elif blockchain_config.is_unsafe:
        recorded = certificate_measurement(image_registry.get_trusted_zone_certificate(name))
        if recorded != _normalised(measured):
            return (f"the trustedzone of this build's tree measures {measured}, and the newest certificate of "
                    f"{name} records {recorded or 'no measurement'}")
    return None


def process_yaml_template(template_file, output_file):

    config.write("IPFS_HASH", "")
    config.write("IPFS_DOCKER_COMPOSE_HASH","")
    config.write("IPFS_HASH_PUBLISH", "")

    return render_session_file(template_file, output_file)


def render_session_file(template_file, output_file):
    """Write the securelock's CAS session from its template, for the
    MRENCLAVE_SECURELOCK and SECURELOCK_SESSION in the config. Its lines end
    in LF alone on every machine: the body's bytes are what the members hash
    and read, and what the registration hashes."""
    MRENCLAVE_SECURELOCK = config.read("MRENCLAVE_SECURELOCK")
    SECURELOCK_SESSION = config.read("SECURELOCK_SESSION")

    # A CAS-provisioned enclave takes its environment from the session, not
    # from the image's ENV, so the ESR registry address goes in here as well.
    esr = config.read_esr()
    esr_address = str(esr.get("contract_address") or "").strip()
    if esr.get("enabled") and re.fullmatch(r"0x[0-9a-fA-F]{40}", esr_address):
        esr_environment = f'ESR_CONTRACT_ADDRESS: "{esr_address}"'
    else:
        esr_environment = "# ESR not enabled"

    replacements = {
        "__MRENCLAVE__": MRENCLAVE_SECURELOCK,
        "__ENCLAVE_NAME__": SECURELOCK_SESSION,
        "__ESR_ENVIRONMENT__": esr_environment,
    }

    if not os.path.exists(template_file):
        print(f"Error: Template file {template_file} not found!")
        exit(1)
    with open(template_file, "r", encoding="utf-8") as f:
        content = f.read()
    for key, value in replacements.items():
        content = content.replace(f"{key}", value)
    with open(output_file, "w", encoding="utf-8", newline="\n") as f:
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
def local_las_name(project):
    """The container name of the LAS the local compose runs for `project`:
    `ecld-las-<project>` (local_registry.container_name)."""
    return container_name("ecld-las", project)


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
            trustedzone = trustedzone_session_of(config.read("TRUSTED_ZONE_IMAGE"))
        memory = config.read("MEMORY_TO_ALLOCATE")

        # The CAS each compose names on a CAS-attested network: the local
        # compose, which harvests the certificate, names a validator that
        # answered (or ECLD_CAS_ADDR), and the shipped compose the first
        # validator in registry order, so that a rerun of this publish renders
        # the same compose. The node and the extraction service resolve a CAS
        # again before they run it.
        harvest_cas_addr = published_cas_addr = None
        if BLOCKCHAIN_CONFIG.cas_provisioned:
            validator_registry = BlockchainNetworks.get_validator_registry_address(BLOCKCHAIN_NETWORK)
            harvest_cas_addr = cas_resolver.cas_address_for(BLOCKCHAIN_CONFIG.rpc_url, validator_registry)
            published_cas_addr = cas_resolver.published_cas_address(BLOCKCHAIN_CONFIG.rpc_url, validator_registry)
            print(f"\t✔  CAS for this network: {harvest_cas_addr} (the published compose names {published_cas_addr})")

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
                        'command': list(SECURELOCK_COMMAND),
                        'restart': 'on-failure',
                        'depends_on': ['las'],
                    },
                    'etny-trustedzone': {
                        'container_name': 'etny-trustedzone',
                        'privileged': True,
                        'image': f'{registry_host}/etny-trustedzone',
                        'entrypoint': "",
                        'command': list(TRUSTEDZONE_COMMAND),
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
                    'SCONE_HEAP': TRUSTEDZONE_HEAP,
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
                    # SCONE_HEAP is baked into the enclave measurement (MRENCLAVE):
                    # TRUSTEDZONE_HEAP, the heap the trustedzone is signed and
                    # registered with, so that the enclave started is the
                    # registered one, whose key the client challenge is sealed to.
                    'SCONE_HEAP': TRUSTEDZONE_HEAP,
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
            elif not is_final:
                # The local compose's LAS is the project's (local_las_name),
                # reached as `las` on the compose's network: it publishes no
                # port, is started again by nothing, and main removes it.
                las = data['services']['las']
                las['container_name'] = local_las_name(config.read("PROJECT_NAME") or "publish")
                del las['ports']
                del las['restart']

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


# The bound of the local harvest: the run of the securelock is ended this
# long after it began when its output does not hold both the certificate's
# block and the suite-2 key's line by then.
HARVEST_SECONDS = 900


def _harvest_process(command):
    """The harvest's run: `command` in the run directory, its output and its
    errors on one pipe."""
    return subprocess.Popen(command, cwd=build_dir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)


def _remove_container(name):
    """`docker rm -f` of the container `name`; nothing where none runs."""
    try:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    except OSError:
        pass


def _harvested(output):
    """Whether the harvest's output holds the certificate's block and the
    suite-2 key's line."""
    return bool(_extract_certificate_pem(output)) and key_set_publish.holds_key_line(output)


def run_harvest(command, container):
    """Runs the harvest `command`, whose container is `container`, and reads
    its output as it comes, line by line, until it holds the certificate's
    block and the suite-2 key's line, the output ends, or HARVEST_SECONDS
    pass since the run began. A run still going then is ended, and the
    container is removed in every case. Answers (the output, the exit status
    where the output ended by itself, else None)."""
    process = _harvest_process(command)
    lines = queue.Queue()

    def read():
        for line in iter(process.stdout.readline, b""):
            lines.put(line)
        lines.put(None)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    output, ended = "", False
    deadline = time.monotonic() + HARVEST_SECONDS
    try:
        while not _harvested(output):
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                line = lines.get(timeout=min(left, 1.0))
            except queue.Empty:
                continue
            if line is None:
                ended = True
                break
            output += line.decode("utf-8", "replace")
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        _remove_container(container)
        reader.join(timeout=10)
    return output, process.returncode if ended else None


def extract_public_key_local():
        """The certificate of the local harvest: the securelock run once
        under the local compose (run_harvest). A run whose output holds the
        certificate's block and the suite-2 key's line is a harvest however
        it ended; so is one that ended with status 0 and printed the
        certificate. Any other run gives no certificate (False). The whole
        output stays in harvest_output, which the key set is read from and
        a failed harvest's cause and tail (_extract_certificate)."""
        global harvest_output
        container = f"ecld-harvest-{re.sub(r'[^A-Za-z0-9_.-]', '-', config.read('PROJECT_NAME') or 'publish')}"
        _remove_container(container)
        output, status = run_harvest(["docker-compose", "run", "--rm", "--name", container, "etny-securelock"],
                                     container)
        harvest_output = output
        # The enclave prints its certificate as a MULTI-LINE PEM block,
        # possibly announced by a "PUBLIC_KEY:"/"PUBLIC_CERT:" marker on the
        # same line as "-----BEGIN CERTIFICATE-----": the whole block between
        # the BEGIN/END markers is the certificate.
        result = _extract_certificate_pem(output)
        if not (_harvested(output) or (result and status == 0)):
            return False
        # The enclave prints its wallet address on the same channel as the
        # certificate; on a CAS-attested network it comes from here alone,
        # the identity key held by the enclave.
        _capture_esr_wallet_address(output)
        return result


def _print_extraction_output(output, lines=15):
        """Print the tail of the enclave's output when no certificate came
        out: its last `lines` lines that hold anything, which are answered."""
        tail = [l for l in (output or "").strip().splitlines() if l.strip()][-lines:]
        if not tail:
            print("\t   (the enclave produced no output)")
            return tail
        print(f"\t   last {len(tail)} line(s) from the enclave:")
        for l in tail:
            print(f"\t   | {l}")
        return tail


def _capture_esr_wallet_address(output):
        """Persist an ESR_WALLET_ADDRESS emitted by the enclave, if present.

        Only the ADDRESS is ever emitted (never the key); .config.json keeps
        it, the address the state's records of this enclave name.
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
            # The address is a function of the enclave identity: another
            # address is another identity's, whose state the new address does
            # not hold.
            print(f"\t⚠  ESR wallet address changed: {esr['wallet_address']} -> {address}")
            print("\t   The previous address was the previous enclave identity's; an enclave's wallet holds no tokens "
                  "and is funded by nobody.")
        esr["wallet_address"] = address
        config.write_esr(esr)
        print(f"\t✔  ESR identity address: {address}")
        if "[TESTNET-INSECURE]" in (output or ""):
            print("\t⚠  This network's enclave identity is NOT secret: it is reproducible")
            print("\t   by anyone who runs the published image. Testnet state is not private.")
        return address


def _esr_summary():
        """End-of-publish ESR banner: the enclave's on-chain identity.

        The chain fee of the state commits and the new keys a request
        declares is part of the request's escrow, so the enclave's wallet is
        never funded. This prints the address LAST, where it cannot scroll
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
        print("  A request pays the chain fee of the state commits and new keys it")
        print("  declares in its escrow; the enclave's wallet needs no funds.")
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
        from cryptography import x509
        try:
            x509.load_pem_x509_certificate(pem.encode("utf-8"))
            return True
        except ValueError:
            return False


def main(private_key):
    # A SIGTERM or SIGHUP ends the publish as Ctrl+C does, through the
    # finally below.
    exit_on_interrupt()
    spinner = Spinner()
    recorded_build = recorded_securelock_build()
    recorded_trustedzone_build()
    recorded_las_build()
    recorded_build_target()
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
    # ECLD_CAS_ADDR, a CAS of the developer's own: a value of another form
    # than host:port (cas_resolver.cas_override) ends the publish here,
    # before anything is resolved, rendered or sent.
    try:
        cas_resolver.cas_override()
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
            # The network's IPFS node: the bootnode this Kubo is peered
            # with, which the members' nodes and the agents fetch from.
            network_ipfs = IPFSClient(PUBLIC_IPFS_API, ipfs_token or None)
        else:
            ipfs_client = IPFSClient(ipfs_endpoint, ipfs_token or None)
            network_ipfs = ipfs_client
        _publish(private_key, spinner, ipfs_client, local_kubo, local_registry, recorded_build, network_ipfs)
    finally:
        local_registry.stop()
        _remove_container(local_las_name(project_name))
        if local_kubo is not None:
            local_kubo.release()


def saved_state_notice(ipfs_hash):
    """Before the registration of `ipfs_hash` with saved state on, says that
    the version starts with empty saved state: a new version is a new
    enclave identity and a new state wallet. The state wallet of the version
    before is ESR.wallet_address, which its publish took from its harvest;
    the number of keys it committed in the network's state registry
    (keyCount) is said with it. Where it committed any, a terminal is asked
    whether to go on, and an answer other than yes ends the publish with
    nothing registered; without a terminal the publish goes on. Nothing is
    said with saved state off and for an image registered already. A read
    of the count that fails ends the publish."""
    esr = config.read_esr()
    if not esr.get("enabled"):
        return
    details = image_registry.get_image_details(ipfs_hash)
    if details is not None and int(str(details.owner), 16) != 0:
        return
    print("\t⚠  A new version starts with empty saved state: its enclave is a new identity with a state "
          "wallet of its own.")
    wallet = str(esr.get("wallet_address") or "").strip()
    if not wallet:
        print("\t   No state wallet of a version before is recorded in .config.json.")
        return
    state_registry = BlockchainNetworks.get_esr_contract_address(config.read("BLOCKCHAIN_NETWORK"))
    try:
        keys = image_registry.state_key_count(state_registry, wallet)
    except Exception as e:
        print(f"\t✖  Could not read the keys the version before saved (keyCount of {wallet}): {e}")
        exit(1)
    print(f"\t   The version before saved {keys} key(s) under its state wallet {wallet}; they stay readable by "
          "that version alone.")
    if keys == 0 or non_interactive():
        return
    answer = prompt_options("\tPublish this version with empty saved state? [y/N]:", ["y", "n", "yes", "no"], "n")
    if answer not in ("y", "yes"):
        print("\t✖  Nothing was registered.")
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
    store of the network's ValidatorRegistry, then setImageKeySet; then the
    key set read back until its value is seen (a replica behind answers the
    state before the write). The publish ends, with no key set or no
    certificate written, at a step that refuses and where the registry's
    answer cannot be read."""
    try:
        key = key_set_publish.harvested_key(harvest_text)
        record = None
        if road == key_set_publish.ROAD_ATTESTED:
            validator_registry = BlockchainNetworks.get_validator_registry_address(network)
            print(f"\t   Waiting for the members' record of {config.read('SECURELOCK_SESSION')}'s key set")
            record = key_set_publish.wait_for_record(
                lambda name: image_registry.members_record(validator_registry, name),
                config.read("SECURELOCK_SESSION"))
        value = key_set_publish.value_of(road, key, record)
        print(f"\t✔  {image_registry.write_key_set(ipfs_hash, value)}")
        print(f"\t✔  {image_registry.wait_for_key_set(ipfs_hash, value)}")
    except Exception as e:
        print(f"\t✖  {e}")
        exit(1)


def _wait_for_pins(network_ipfs, ipfs_hash, compose_hash):
    """Waits until the network's IPFS node (`network_ipfs`) holds the image's
    tree and its compose pinned (ipfs_client.wait_until_pinned); the publish
    ends, with no certificate written, where one is not pinned within the
    wait's bound. Run again, the publish goes on from there: the
    registration and the key set stand, and the publish's own IPFS node
    keeps serving the image meanwhile."""
    print(f"\t   No certificate is written before {network_ipfs.api_url} holds the image {ipfs_hash} "
          f"and its compose {compose_hash} pinned.", flush=True)
    for cid in (ipfs_hash, compose_hash):
        if not wait_until_pinned(network_ipfs, cid):
            print(f"\t✖  {network_ipfs.api_url} has not pinned {cid} within {PIN_WAIT_SECONDS} s: no certificate "
                  f"is written. Publish again once it is pinned: the publish goes on from there.")
            exit(1)


# A harvest the members refuse for a session or a service they do not hold
# yet is tried again this long after it, while that fits inside
# key_set_publish.SESSION_WAIT_SECONDS of the harvest's start.
HARVEST_AGAIN_SECONDS = 60
# The device of this machine's SGX enclaves: where it is not there, no
# enclave runs here.
SGX_DEVICE = "/dev/sgx_enclave"
# What a member answers an enclave for a session or a service it does not
# hold ("Failed to retrieve service attestation configuration: the session or
# service was not found"), looked for in the harvest's output in any case.
NOT_HELD = re.compile(r"session or service (was )?not found", re.IGNORECASE)


def harvest_cause(output):
    """The cause of a failed harvest whose output is `output`: "session"
    where it holds a member's answer that it does not hold the session or
    the service (NOT_HELD), else "sgx" where this machine has no
    SGX_DEVICE, else "output"."""
    if NOT_HELD.search(output or ""):
        return "session"
    if not os.path.exists(SGX_DEVICE):
        return "sgx"
    return "output"


def _extract_certificate(spinner, blockchain_config, ipfs_hash, compose_hash, sleep=time.sleep, now=time.monotonic):
    """The securelock's certificate, the PEM block alone, and the text the
    harvest's SUITE2_KEY:0051: line is read from: the enclave's output at the
    local harvest; on a twin whose machine has no SGX_DEVICE, the extraction
    service's answer (_service_certificate). On a network whose trustedzone
    attests (a SessionRegistry) the members hold the session first
    (key_set_publish.wait_for_session), and a harvest refused for a session
    or service they do not hold yet is made again HARVEST_AGAIN_SECONDS
    later while that fits inside the same bound; every other failure prints
    the tail of the harvest's output and ends the publish with status 1.
    `sleep` and `now` are the waits' pause and clock."""
    if os.path.exists("certificate.securelock.crt"):
        os.remove("certificate.securelock.crt")
    print('\n\u276f\u276f Extracting public key from enclave')
    attested = blockchain_config.cas_provisioned
    session = config.read("SECURELOCK_SESSION")
    deadline = now() + key_set_publish.SESSION_WAIT_SECONDS
    if attested:
        validator_registry = BlockchainNetworks.get_validator_registry_address(config.read("BLOCKCHAIN_NETWORK"))
        try:
            key_set_publish.wait_for_session(lambda name: image_registry.members_record(validator_registry, name),
                                             session, sleep=sleep, now=now, log=lambda line: print(line, flush=True))
        except key_set_publish.KeySetRefusal as refusal:
            print(f"\t\u2716  {refusal}")
            exit(1)
    while True:
        ENCLAVE_PUBLIC_KEY = spinner.spin_till_done("Extracing public key using local docker", extract_public_key_local)
        if ENCLAVE_PUBLIC_KEY:
            harvest_text = harvest_output
            break
        cause = harvest_cause(harvest_output)
        if cause == "session" and attested and now() + HARVEST_AGAIN_SECONDS < deadline:
            print(f"\t   The members do not hold the session {session} yet; the harvest is tried again in "
                  f"{HARVEST_AGAIN_SECONDS} s", flush=True)
            sleep(HARVEST_AGAIN_SECONDS)
            continue
        tail = _print_extraction_output(harvest_output)
        if cause != "sgx" or not blockchain_config.is_unsafe:
            print(f"\t\u2716  the harvest gave no certificate: {tail[-1] if tail else 'the enclave produced no output'}")
            exit(1)
        ENCLAVE_PUBLIC_KEY, harvest_text = _service_certificate(blockchain_config, ipfs_hash, compose_hash)
        break

    # Guard: never register a malformed public key on-chain. Whichever path
    # produced ENCLAVE_PUBLIC_KEY (local docker extraction or the remote
    # extraction service), it MUST be a proper PEM certificate: the node
    # cannot decrypt the client challenge with anything else, and an image's
    # certificate is written once.
    if not _is_valid_certificate(ENCLAVE_PUBLIC_KEY):
        preview = (str(ENCLAVE_PUBLIC_KEY) or "")[:120].replace("\n", "\\n")
        print(
            "\n\t\u2716  Refusing to register: the extracted enclave public key is "
            "not a valid PEM certificate."
        )
        print(f"\t   got: {preview!r}")
        print(
            "\t   The certificate is the -----BEGIN CERTIFICATE----- block the "
            "enclave prints at its start, on local SGX or through the extraction "
            "service. Nothing was registered."
        )
        exit(1)
    # The certificate on chain is the PEM block alone, from its BEGIN line to
    # its END line.
    return _extract_certificate_pem(str(ENCLAVE_PUBLIC_KEY)), harvest_text


def _service_certificate(blockchain_config, ipfs_hash, compose_hash):
    """On a twin whose machine has no SGX_DEVICE: the certificate and the
    text of the suite-2 key's line as the extraction service answers them, by
    its two members, publicKey (the certificate) and suite2Key (the line as
    the harvest printed it, absent where the output holds none). The service
    is used without a question where ECLD_REMOTE_CERT_EXTRACTION is
    `always`; `never` ends the publish with status 1. Else the question is
    asked at a terminal, ECLD_ASSUME_YES of 1, true or yes answering yes, an
    answer of no ending the publish with status 1; where there is no
    terminal (cli_env.non_interactive: no terminal, or ECLD_NON_INTERACTIVE
    of 1, true or yes) the question cannot be asked and the publish ends
    with status 2. A twin has no state registry
    (BlockchainNetworks.get_esr_contract_address): ecld-build bakes none into
    its images, and no state wallet is read from the answer."""
    print(f"\n\t\tThis machine has no {SGX_DEVICE}: the securelock's certificate cannot be harvested here.\n")
    choice = os.environ.get("ECLD_REMOTE_CERT_EXTRACTION", "").strip().lower()
    if choice == "never":
        print("\t\t✘  Remote extraction disabled by ECLD_REMOTE_CERT_EXTRACTION=never")
        print("\n\t\tPlease configure local SGX support and run the setup again")
        exit(1)
    if choice != "always":
        if cli_env.non_interactive():
            print("\t\u2716  the harvest gave no certificate and there is no terminal to ask whether to use the "
                  "Ethernity Cloud public certificate extraction service: set ECLD_REMOTE_CERT_EXTRACTION=always to "
                  "use it.")
            exit(2)
        answer = "yes" if cli_env.assume_yes() else prompt_options(
            "\t\tDo you want to use the Ethernity Cloud public certificate extraction service? [y/N]:",
            ["y", "n", "yes", "no"], "n").lower()
        if answer not in ("y", "yes"):
            print("\t\tExiting: the image is registered without its certificate and takes no order until a "
                  "publish writes it.")
            exit(1)

    print()
    # The remote extraction service fetches the image by its CIDs from
    # the publish's IPFS node or the bootnode. The service takes strings;
    # VERSION is stored as a number.
    answer = public_key_service.main(
        enclave_name=blockchain_config.securelock_name(config.read("PROJECT_NAME")),
        protocol_version="v3",
        network=config.read("BLOCKCHAIN_NETWORK"),
        template_version=str(config.read("VERSION")),
        ipfs_hash=ipfs_hash,
        docker_composer_hash=compose_hash,
        chain_registered=True,
    ) or {}
    return answer.get("publicKey"), str(answer.get("suite2Key") or "")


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


def _publish(private_key, spinner, ipfs_client, local_kubo, local_registry, recorded_build, network_ipfs=None):
    """The publish of this build: `ipfs_client` the API the image is added
    to, `network_ipfs` the network's IPFS node whose pins the certificate
    waits for (`ipfs_client` where None)."""
    network_ipfs = network_ipfs or ipfs_client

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

    global current_dir, build_dir, run_dir
    current_dir = os.getcwd()
    build_dir = Path.cwd()  / "build" / "securelock" / "run"

    # make sure it exists
    os.makedirs(build_dir, exist_ok=True)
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

    # ----- MRENCLAVE match-gate -----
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

    # ----- The bundled trustedzone is this build's and is admitted -----
    # Measured as the securelock is, under the local compose (its heap
    # TRUSTEDZONE_HEAP), it is the image ecld-build pushed into the tree, the
    # measurement it is signed with, and one its network admits: listed by
    # the rules of its session, on an -unsafe network recorded by the newest
    # certificate of its name.
    trustedzone_digest, trustedzone_signed = recorded_trustedzone_build()
    served_trustedzone = served_securelock_digest(local_registry.image("etny-trustedzone"))
    if served_trustedzone != trustedzone_digest:
        print(f"Error: the trustedzone served by this build's image tree has digest {served_trustedzone or 'none'}, "
              f"not the TRUSTEDZONE_IMAGE_DIGEST recorded at build ({trustedzone_digest}).")
        print("       Refusing to publish; run ecld-build again.")
        exit(1)
    mrenclave_trustedzone = spinner.spin_till_done(
        "Calculating the trustedzone's enclave hash", extract_scone_hash, "etny-trustedzone")
    if not mrenclave_trustedzone:
        exit(1)
    signed_trustedzone = extract_signed_mrenclave("etny-trustedzone")
    if not (mrenclave_trustedzone.lower() == signed_trustedzone.lower() == trustedzone_signed.lower()):
        print(f"Error: trustedzone runtime MRENCLAVE ({mrenclave_trustedzone}) != the MRENCLAVE it is signed with "
              f"({signed_trustedzone or 'none'}; recorded at build {trustedzone_signed}).")
        print("       Refusing to publish; run ecld-build again.")
        exit(1)
    try:
        refusal = trustedzone_admission_refusal(BLOCKCHAIN_CONFIG, mrenclave_trustedzone)
    except Exception as e:
        print(f"\t✖  Could not read what the network admits of the trustedzone: {e}")
        exit(1)
    if refusal is not None:
        print(f"Error: {refusal}.")
        print("       Refusing to publish; run ecld-build again.")
        exit(1)
    print(f"\t✔  The bundled trustedzone is this build's and is admitted ({mrenclave_trustedzone})")

    # ----- The LAS is this build's -----
    # On every network but an -unsafe one, whose compose runs no LAS, the
    # tree's LAS is the one ecld-build pushed.
    las_digest = recorded_las_build()
    if not BLOCKCHAIN_CONFIG.is_unsafe:
        served_las = served_securelock_digest(local_registry.image("etny-las"))
        if served_las != las_digest:
            print(f"Error: the LAS served by this build's image tree has digest {served_las or 'none'}, "
                  f"not the LAS_IMAGE_DIGEST recorded at build ({las_digest}).")
            print("       Refusing to publish; run ecld-build again.")
            exit(1)
        print(f"\t✔  The LAS is this build's image ({served_las})")

    if mrenclave_securelock != config.read("MRENCLAVE_SECURELOCK"):

        config.write("MRENCLAVE_SECURELOCK", mrenclave_securelock)
        
        spinner.spin_till_done(
            "Deploying configuration template",
            process_yaml_template,
            "etny-securelock-test.yaml.tpl",
            "etny-securelock-test.yaml",
        )
        
        # A network with a SessionRegistry registers the session ON-CHAIN
        # there, below, once the image is registered. A network without one
        # has no session at all -- the enclave self-signs from MR_ENCLAVE,
        # and a CAS-issued SERVER_CERT would not match the key it generates.
        if not BLOCKCHAIN_CONFIG.cas_provisioned:
            print("\t✔  Testnet: skipping CAS session registration (enclave self-signs from MR_ENCLAVE)")

        config.write("MRENCLAVE_SECURELOCK", mrenclave_securelock)

    else:
        IPFS_HASH = config.read("IPFS_HASH")
        IPFS_DOCKER_COMPOSE_HASH = config.read("IPFS_DOCKER_COMPOSE_HASH")
        # A CAS-attested network registers the session on every publish,
        # below, from this file; updating the compose files recreated the
        # directory.
        if BLOCKCHAIN_CONFIG.cas_provisioned:
            render_session_file("etny-securelock-test.yaml.tpl", "etny-securelock-test.yaml")

    # A session name whose latest version holds another body than this
    # publish's is another build's: registered again, this body would become
    # the name's next version, which the members install in the place of the
    # running image's.
    if BLOCKCHAIN_CONFIG.cas_provisioned:
        with open("etny-securelock-test.yaml", "rb") as f:
            session_body = f.read()
        try:
            in_use = session_registry.body_in_use(
                BLOCKCHAIN_CONFIG, BlockchainNetworks.get_session_registry_address(BLOCKCHAIN_NETWORK),
                config.read("SECURELOCK_SESSION"), session_body)
        except Exception as e:
            print(f"\t✖  Could not read the session's latest version: {e}")
            exit(1)
        if in_use:
            print(f"\t✖  {config.read('SECURELOCK_SESSION')}: this session name is in use, run ecld-build again")
            exit(1)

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
    # build is always added; so it is where the endpoint states no size of
    # one of the two stored roots (IPFSClient.stated_size), which the publish
    # holds to its bounds below.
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
        and ipfs_client.stated_size(stored_ipfs_hash) is not None
        and ipfs_client.stated_size(stored_compose_hash) is not None
    )

    # The image is recorded before its certificate exists (registerImage,
    # then setImageCert), from the publishing wallet, with the IPFS node that
    # holds it, and the same wallet writes the certificate below. The record
    # is made first, under the CIDs the upload gives, hashed before anything
    # is stored: that binds the image name to this wallet before the upload,
    # the session registration or anything else discloses it. A registry
    # that holds no suite-2 key sets (imageKeySet("", 2) reverts or answers
    # no data: every registry before ECImageRegistryV4) is refused.
    try:
        holds_key_sets = image_registry.holds_key_sets()
    except Exception as e:
        print(f"\t✖  Could not read the image registry: {e}")
        exit(1)
    if not holds_key_sets:
        print(f"\t✖  The image registry {image_registry.image_registry_address} holds no suite-2 key sets "
              "(imageKeySet reverts): an image with no key set takes no order. Nothing is registered.")
        exit(1)
    if reuse_upload:
        IPFS_HASH = stored_ipfs_hash
        IPFS_DOCKER_COMPOSE_HASH = stored_compose_hash
        print(f"\t\u2714  Build unchanged since last upload; reusing pinned CID {IPFS_HASH}")
    else:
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

    # The compose and the image tree the registration names are held to the
    # sizes the nodes and the members take (publish_bounds), as the API they
    # are added to states them, before the first transaction and before the
    # upload.
    tree_stated = ipfs_client.stated_size(IPFS_HASH)
    size_refusal = (publish_bounds.compose_refusal(os.path.getsize("docker-compose-final.yml"),
                                                   ipfs_client.stated_size(IPFS_DOCKER_COMPOSE_HASH))
                    or publish_bounds.tree_refusal(tree_stated))
    if size_refusal is not None:
        print(f"\t\u2716  Refusing to publish: {size_refusal}.")
        exit(1)
    print(f"\t\u2714  The image tree's root states {tree_stated:,} bytes "
          f"(at most {publish_bounds.TREE_STATED_MAX_BYTES:,})")

    # REWARD_ADDRESS is held to an address that is not zero before the
    # registration's send (reward_address_of).
    try:
        reward_address = reward_address_of(config.read("REWARD_ADDRESS"))
    except ValueError as e:
        print(f"\t\u2716  {e}")
        exit(1)
    saved_state_notice(IPFS_HASH)
    ipfs_peer = ""
    if local_kubo is not None:
        ipfs_peer = local_kubo.peer_multiaddr()
    try:
        image_registry.register_image(IPFS_HASH, IPFS_DOCKER_COMPOSE_HASH, ipfs_peer,
                                      int(config.read("DEVELOPER_FEE") or 0))
        # The reward address with the registration and before the
        # certificate, at every run where one is configured: the PoX keeps
        # the reward address the registry answers at the first request that
        # names the image, and a request by name needs the certificate.
        if reward_address:
            image_registry.set_reward_address(IPFS_HASH, reward_address)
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
        if (IPFS_HASH, IPFS_DOCKER_COMPOSE_HASH) != registered_cids:
            print(f"\t\u2716  The upload gave {IPFS_HASH} (compose {IPFS_DOCKER_COMPOSE_HASH}), "
                  f"not the registered {registered_cids[0]} (compose {registered_cids[1]})")
            exit(1)
        # Record what these CIDs were computed from, so future publishes only
        # reuse them while the on-disk build is byte-identical.
        config.write("IPFS_UPLOAD_FINGERPRINT", build_fingerprint)

    if local_kubo is not None:
        local_kubo.provide(IPFS_HASH)
        local_kubo.provide(IPFS_DOCKER_COMPOSE_HASH)

    # A network with a SessionRegistry: the session is registered ON-CHAIN
    # there, which the validator set reads, on every publish (a body already
    # registered is reported and left as it is), now that the image name is
    # this wallet's: the SessionRegistry takes a securelock session only from
    # the wallet that owns it. The session body is added through the same
    # IPFS API as the image, with the same Authorization header. The publish
    # waits until the chain shows the version registered here; the harvest
    # below, which provisions the enclave from the members, waits until they
    # hold the session (_extract_certificate).
    if BLOCKCHAIN_CONFIG.cas_provisioned:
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

    os.chdir(current_dir)

    # An image certified by a publish before is not harvested again: the
    # publish goes on to its link.
    details = image_registry.get_image_details(IPFS_HASH)
    if details is not None and details.public_key:
        print(f"\t\u2714  {IPFS_HASH} is certified: the publish goes on to its link")
    else:
        os.chdir(build_dir)
        certificate, harvest_text = _extract_certificate(spinner, BLOCKCHAIN_CONFIG, IPFS_HASH, IPFS_DOCKER_COMPOSE_HASH)
        os.chdir(current_dir)

        print(f'\n\u276f\u276f Registering enclave on {BLOCKCHAIN_NETWORK}')

        # The suite-2 key set before the certificate, so that the image is
        # reachable by name (which needs the certificate) with its key set
        # there, read back until its value is seen and held to the readers'
        # checks.
        _write_key_set(key_set_road, harvest_text, IPFS_HASH, BLOCKCHAIN_NETWORK)
        _check_key_set(key_set_road, IPFS_HASH, BLOCKCHAIN_NETWORK)
        # No certificate before the network's IPFS node holds the tree and
        # the compose: the members' nodes and the agents fetch from it.
        _wait_for_pins(network_ipfs, IPFS_HASH, IPFS_DOCKER_COMPOSE_HASH)
        try:
            image_registry.set_image_cert(IPFS_HASH, certificate)
        except Exception as e:
            print(f"\t\u2716  {e}")
            exit(1)
    if local_kubo is not None:
        local_kubo.serving = False

    # The on-chain session points at the image it admits, so a validator can
    # pin the image beside the body it serves.
    if BLOCKCHAIN_CONFIG.cas_provisioned:
        session_registry.link_image(
            BLOCKCHAIN_CONFIG,
            BlockchainNetworks.get_session_registry_address(BLOCKCHAIN_NETWORK),
            private_key, config.read("SECURELOCK_SESSION"), IPFS_HASH)
        print(f"\t✔  Session {config.read('SECURELOCK_SESSION')} linked to image {IPFS_HASH}")

    # The LAST thing a publish prints: the ESR identity address, where it
    # cannot scroll away. Never allowed to fail the publish.
    try:
        _esr_summary()
    except Exception as e:
        print(f"\t⚠  could not print the ESR summary: {e}")
