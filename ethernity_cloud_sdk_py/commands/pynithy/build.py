import os
import re
import sys
import shutil
import subprocess
from pathlib import Path
from ethernity_cloud_sdk_py.commands.enums import SDK_REGISTRY, BlockchainNetworks
from ethernity_cloud_sdk_py.commands.config import Config, config
from ethernity_cloud_sdk_py.commands.spinner import Spinner
from ethernity_cloud_sdk_py.commands.pynithy import project_services

config = Config(Path(".config.json").resolve())
config.load()

# For accessing package resources
try:
    from importlib.resources import path as resources_path
except ImportError:
    # For Python versions < 3.7
    from importlib_resources import path as resources_path  # type: ignore

def run_command(command, redirect_output=False):
    """
    Execute a shell command without producing output on the terminal.
    """

    stdout = subprocess.DEVNULL if redirect_output else None  # Redirect standard output to devnull
    stderr = subprocess.DEVNULL if redirect_output else None

    result = subprocess.run(command, stdout=stdout, stderr=stderr, text=True, shell=True)

    if result.returncode != 0:
        # Handle non-zero exit code
        raise RuntimeError(f"\n\nCommand '{command}' failed with exit code {result.returncode}")

    return result


def get_command_output(command):
    """
    Execute a shell command and return its output.
    """
    result = subprocess.run(
        command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    if result.returncode != 0:
        return None
    return result.stdout.decode("utf-8").strip()


def get_docker_server_info():
    try:
        # Ask the daemon directly for its server version. This is the robust way
        # to tell "Docker is running": it returns a non-empty version and exit 0
        # only when the daemon is reachable. The previous approach parsed the
        # human-readable `docker info` output and broke at the first empty line
        # in the Server section, which produced false negatives on Docker
        # versions whose output layout differed.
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

def container_ids(name):
    """The ids of the containers, running or stopped, named exactly `name`;
    none when docker fails. `docker ps` runs from an argument list, without a
    shell, so the filter `name=^/<name>$` reaches docker unchanged on every
    OS: cmd.exe keeps single quotes in the argument and takes `^` as its
    escape character."""
    result = subprocess.run(
        ["docker", "ps", "-a", "-q", "--filter", f"name=^/{name}$"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode != 0:
        return []
    return result.stdout.split()


def clean_up_registry():
    # Remove the 'registry' directory if it exists
    shutil.rmtree("./build/registry", ignore_errors=True)

    # Stop and remove the containers THIS build and publish create: the local
    # registry, and the compose services `las`, `etny-securelock` and
    # `etny-trustedzone`. Matched by exact name -- `--filter name=` is a
    # substring regex, and the unanchored `name=las` it used to pass removed
    # an unrelated `ecas-las2`, the quoting service of a CAS validator set
    # running on the same host. `-v` removes their anonymous volumes too:
    # registry:2 keeps its pushed images in one, about 1.3 GB per build.
    for name in ("registry", "las", "etny-securelock", "etny-trustedzone", "etny-swift-stream"):
        containers = " ".join(container_ids(name))
        if containers:
            run_command(f"docker stop {containers}", True)
            run_command(f"docker rm -f -v {containers}", True)

    dockerImgReg = get_command_output(
        'docker images --filter reference="*registry*" -q'
    )

    if dockerImgReg:
        run_command(f'docker rmi {" ".join(dockerImgReg.splitlines())} -f', True)

    dockerImgReg = get_command_output(
        'docker images --filter reference="*etny*" -q'
    )
    if dockerImgReg:
        run_command(f'docker rmi {" ".join(dockerImgReg.splitlines())} -f', True)

    return True

# The name of a file src/serverless does not hold: .env or .env.<anything>.
SERVERLESS_ENV_FILE = re.compile(r"\.env(\..*)?", re.DOTALL)


def serverless_env_files(src_dir):
    """The entries under `src_dir` named .env or .env.<anything> that are not
    directories, at any depth, as sorted paths relative to `src_dir` with /
    between the names. A link to a directory is entered, and each directory
    once. A `src_dir` that does not exist holds none."""
    found = []
    entered = set()
    for folder, folders, files in os.walk(src_dir, followlinks=True):
        real = os.path.realpath(folder)
        if real in entered:
            folders[:] = []
            continue
        entered.add(real)
        found.extend((Path(folder) / name).relative_to(src_dir).as_posix()
                     for name in files if SERVERLESS_ENV_FILE.fullmatch(name))
    return sorted(found)


def refuse_serverless_env_files(src_dir):
    """Ends the build with status 1 when `src_dir`, the project's
    src/serverless, holds a .env file. The build copies the directory whole
    into the securelock's image, which is published; its files are measured,
    not encrypted, and the enclaves read no .env file from the image."""
    found = serverless_env_files(src_dir)
    if not found:
        return
    print("ERROR: src/serverless holds a file named .env or .env.<name>:")
    for name in found:
        print(f"       src/serverless/{name}")
    print("       Everything in src/serverless is published with the enclave image and readable by anyone.")
    print("       A secret belongs in the task's payload or input, which are encrypted for the enclave.")
    print("       Remove each file listed from src/serverless before building.")
    sys.exit(1)


def copy_backend_to_build_dir(build_dir):
    # Copy serverless source code (including subdirectories) to the build directory

    src_dir = Path.cwd() / "src" / "serverless"
    dest_dir = Path(build_dir) / "securelock" / "src" / "serverless"

    # Fail the build NOW if the backend is missing or unparseable. An enclave
    # built without a valid backend runs every task into
    # "name 'X' is not defined" / IMPORT_ERROR on-chain — expensive to
    # discover after building, publishing and paying for a task.
    backend_file = src_dir / "backend.py"
    if not backend_file.is_file():
        print(f"ERROR: {backend_file} not found.")
        print("       The securelock enclave loads your functions from src/serverless/backend.py;")
        print("       without it no backend function will exist inside the enclave.")
        print("       Run ecld-init to scaffold it, or create the file before building.")
        sys.exit(1)
    backend_source = backend_file.read_text(encoding="utf-8")
    try:
        import ast as _ast

        _ast.parse(backend_source)
    except SyntaxError as e:
        print(f"ERROR: src/serverless/backend.py has a syntax error and cannot be imported")
        print(f"       inside the enclave: line {e.lineno}: {e.msg}")
        sys.exit(1)

    # Safety lint: flag dynamic code execution -- especially of task input --
    # before the image is sealed. A hard error only for the case that actually
    # opens the enclave to a submitter (eval/exec/compile of ___etny_data_set___);
    # everything else is a warning. See payload_lint.py for scope + opt-out.
    try:
        from ethernity_cloud_sdk_py.commands.pynithy.payload_lint import analyze as _lint
    except Exception:
        _lint = None
    if _lint is not None:
        findings, opted_out = _lint(backend_source, filename="src/serverless/backend.py")
        errors = [f for f in findings if f.severity == "error"]
        warnings = [f for f in findings if f.severity == "warning"]
        for f in warnings:
            print(f"WARNING: src/serverless/backend.py:{f.line}: {f.message}")
        if errors:
            print("")
            print("ERROR: unsafe dynamic execution of task input in "
                  "src/serverless/backend.py:")
            for f in errors:
                print(f"       line {f.line}: {f.message}")
            print("")
            print("       This would let a task submitter run arbitrary code inside "
                  "your enclave")
            print("       and reach other users' state. Fix it, or if the input is "
                  "genuinely trusted,")
            print("       add `# ecld: allow-eval` on that line to acknowledge the "
                  "risk.")
            sys.exit(1)

    # Remove destination directory if it exists to avoid conflicts
    if dest_dir.exists():
        shutil.rmtree(dest_dir)

    # Copy entire directory tree
    shutil.copytree(src_dir, dest_dir)

    return True


def copy_from_module_to_build_dir(build_dir):
    # Copy module files from module dir to build dir
    module_dir = Path(__file__).resolve().parent

    build_dir.mkdir(parents=True, exist_ok=True)

    scripts_dir = build_dir / "securelock" / "scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)


    src_file = module_dir / "build" / "securelock" / "Dockerfile.base.tpl"
    dest_file = build_dir / "securelock" / "Dockerfile.base.tpl"
    shutil.copy(src_file, dest_file)


    src_file = module_dir / "build" / "securelock" / "Dockerfile.tpl"
    dest_file = build_dir / "securelock" / "Dockerfile.tpl"
    shutil.copy(src_file, dest_file)

    src_file = module_dir / "build" / "securelock" / "scripts" / "binary-fs-build.sh"
    dest_file = build_dir / "securelock" / "scripts" / "binary-fs-build.sh"
    shutil.copy(src_file, dest_file)

    # pyfreeze.sh renders securelock.py and compiles site-packages' bytecode,
    # and enclave-root.sh assembles the enclave's root, both in the pyfreeze
    # build stage; the Dockerfile runs them from the build dir's scripts/.
    for script in ("pyfreeze.sh", "enclave-root.sh"):
        src_file = module_dir / "build" / "securelock" / "scripts" / script
        dest_file = build_dir / "securelock" / "scripts" / script
        shutil.copy(src_file, dest_file)

    # The fixed start the binfs stage links into the extension.
    src_file = module_dir / "build" / "securelock" / "fixed-start"
    dest_file = build_dir / "securelock" / "fixed-start"
    if dest_file.exists():
        shutil.rmtree(dest_file)
    shutil.copytree(src_file, dest_file)

    src_file = module_dir / "build" / "securelock" / "src"
    dest_file = build_dir / "securelock" / "src"
    # Remove dest if it exists (since copytree fails if dest exists)

    if dest_file.exists():
        shutil.rmtree(dest_file)
    # The SGX key-gen module ships as a PREBUILT get_sgx_report.so (never the
    # .c source). Guard the build with a clear error if the .so is missing --
    # e.g. a checkout that never ran scripts/build_keygen_so.sh.
    so_path = src_file / "get_sgx_report.so"
    if not so_path.is_file():
        print(f"ERROR: {so_path} not found.")
        print("       The SDK ships the SGX key-gen module as a prebuilt .so, not source.")
        print("       It is a build artifact of the etny-pynithy / etny-nodenithy")
        print("       pipelines. Copy it in with scripts/get_keygen_so.sh and commit")
        print("       src/get_sgx_report.so (see scripts/README-keygen.md).")
        sys.exit(1)
    shutil.copytree(src_file, dest_file)

    return True

def update_dockerfile():
    PROJECT_NAME = config.read("PROJECT_NAME")
    BLOCKCHAIN_NETWORK = config.read("BLOCKCHAIN_NETWORK")
    VERSION = config.read("VERSION")
    TRUSTED_ZONE_IMAGE = config.read("TRUSTED_ZONE_IMAGE")
    DOCKER_REPO_URL = config.read("DOCKER_REPO_URL")
    BASE_IMAGE_TAG = config.read("BASE_IMAGE_TAG")

    # Generate the enclave name for securelock. The network part is the
    # member's session_tag, so the -unsafe variant of a testnet never shares
    # the CAS variant's session name.
    SESSION_TAG = BlockchainNetworks.get_details_by_enum_name(BLOCKCHAIN_NETWORK).session_tag
    SECURELOCK_SESSION = f"{PROJECT_NAME}-SECURELOCK-V3-{SESSION_TAG}-{VERSION}".replace(
        "/", "_"
    ).replace(
        "-", "_"
    )

    config.write("SECURELOCK_SESSION", SECURELOCK_SESSION)

    os.chdir("securelock")
   
    # Modify Dockerfile based on the template
    with open("Dockerfile.base.tpl", "r") as f:
        dockerfile_secure_template = f.read()

    with open("Dockerfile.base", "w") as f:
        f.write(render_base_dockerfile(dockerfile_secure_template, DOCKER_REPO_URL, BASE_IMAGE_TAG))

    return True


def render_base_dockerfile(template, docker_repo_url, base_image_tag):
    """Dockerfile.base from Dockerfile.base.tpl: the SCONE Python base image
    the securelock's base is built from."""
    return template.replace("__DOCKER_REPO_URL__", docker_repo_url).replace("__BASE_IMAGE_TAG__", base_image_tag)


# A securelock's CAS session name, as render_securelock_dockerfile takes it.
SESSION_NAME = re.compile(r"[A-Za-z0-9._-]+")


def render_securelock_dockerfile(template, blockchain_network, securelock_session, trusted_zone_image, memory, esr,
                                 production):
    """The securelock's Dockerfile from Dockerfile.tpl, as ecld-build builds it.

    blockchain_network is the BlockchainNetworks name of the build's network,
    memory its SCONE_HEAP, esr validate_esr_config()'s answer and production
    whether the securelock is signed --production (a CAS-provisioned one).

    securelock_session is the securelock's CAS session name. The link line
    gives it to the launcher as a C string literal inside a shell word
    (FIXED_START_SESSION), and it names the directories the session places
    its files in: a name that is not letters, digits, dots, dashes and
    underscores alone raises ValueError.
    """
    if not SESSION_NAME.fullmatch(securelock_session):
        raise ValueError(f"the session name {securelock_session!r} is not letters, digits, dots, dashes and "
                         "underscores alone")
    network = BlockchainNetworks.get_details_by_enum_name(blockchain_network)
    content = (
        template.replace("__SECURELOCK_SESSION__", securelock_session)
        .replace("__BUCKET_NAME__", trusted_zone_image + "-v3")
        .replace("__SMART_CONTRACT_ADDRESS__", network.protocol_contract_address)
        .replace("__IMAGE_REGISTRY_ADDRESS__", network.image_registry_contract_address)
        .replace("__RPC_URL__", network.rpc_url)
        .replace("__CHAIN_ID__", str(network.chain_id))
        .replace("__TRUSTED_ZONE_IMAGE__", trusted_zone_image)
        .replace("__NETWORK_TYPE__", network.network_type)
        # ethernity-cas ValidatorRegistry, baked so the enclave can verify the
        # CAS that provisions it (ECAS_CAS_QUOTE). "" = no registry on this
        # network -> the enclave skips the check.
        .replace("__VALIDATOR_REGISTRY_ADDRESS__",
                 BlockchainNetworks.get_validator_registry_address(blockchain_network) or "")
        .replace("__MEMORY_TO_ALLOCATE__", memory)
    )

    # ESR env injection (RFC §5.4). Disabled projects get the placeholder line
    # removed entirely, so the rendered Dockerfile is byte-identical to a
    # pre-ESR render and existing MRENCLAVEs are unaffected. Enabled projects
    # get the address(es) baked as runtime env in the final (signed) stage.
    esr_env_block = ""
    if esr.get("enabled"):
        esr_env_block = f"ENV ESR_CONTRACT_ADDRESS={esr['contract_address']}\n"
        if (esr.get("wallet_address") or "").strip():
            esr_env_block += f"ENV ESR_WALLET_ADDRESS={esr['wallet_address']}\n"
    content = content.replace("__ESR_ENV__\n", esr_env_block)

    # The signed binary is /usr/local/bin/python, the one the ENTRYPOINT runs
    # (/usr/local/bin/python3 is a separate symlink to python3.14). The
    # enclave-creation parameters (--heap/--stack/--dlopen/--extensions) are
    # passed explicitly and match the runtime environment: scone-signer embeds
    # SCONE's defaults for anything not passed as a flag, and a drift makes
    # SCONE recompute MRENCLAVE and re-sign the enclave as debug at load.
    # Values mirror publish.py's securelock_env.
    sign_flags = (
        f"--key=/enclave-key.pem --env --heap={memory} "
        f"--stack=4M --tcs=64 --dlopen=1 --extensions=/lib/libbinary-fs.so"
    )
    return content.replace(
        "__SCONE_SIGN__",
        f"RUN scone-signer sign {sign_flags}{' --production' if production else ''} /usr/local/bin/python",
    ).replace("__SCONE_ALLOW_DLOPEN__", "ENV SCONE_ALLOW_DLOPEN=1")


def start_local_registry():
    # Set up Docker registry
    run_command("docker pull registry:2", True)
    run_command("docker run -d --restart=always -p 5000:5000 --name registry registry:2", True)

    return True


# The securelock and the trustedzone as this build pushes them to the local
# registry.
SECURELOCK_IMAGE = "localhost:5000/etny-securelock"
TRUSTEDZONE_IMAGE = "localhost:5000/etny-trustedzone"
# What a build records of itself beside its images, for ecld-publish to
# refuse a publish for another network or template than the build's; a
# build clears them at its start (commands/build.py) and writes them at its
# end (record_build).
BUILD_RECORD = ("BUILD_NETWORK", "BUILD_TEMPLATE", "BUILD_STATE_REGISTRY", "TRUSTEDZONE_IMAGE_REF",
                "TRUSTEDZONE_IMAGE_DIGEST", "MRENCLAVE_TRUSTEDZONE_SIGNED")


def _pushed_digest(image):
    """The digest of the manifest of `image` as pushed (`sha256:...`,
    docker's RepoDigest of the local registry's tag); the build fails where
    docker records none."""
    prefix = f"{image}@"
    digests = get_command_output(
        f'docker inspect {image} --format "{{{{range .RepoDigests}}}}{{{{println .}}}}{{{{end}}}}"') or ""
    digest = next((line.strip()[len(prefix):] for line in digests.splitlines() if line.strip().startswith(prefix)), "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        print(f"ERROR: docker records no digest of {image} after the push (got '{digests.strip()}').")
        sys.exit(1)
    return digest


def _signed_mrenclave(image, what):
    """The 64 hex digits of `image`'s /signed_mrenclave.txt, the measurement
    it is signed with; the build fails where the image holds none."""
    signed = get_command_output(f"docker run --rm --entrypoint cat {image} /signed_mrenclave.txt") or ""
    match = re.search(r"\b[a-fA-F0-9]{64}\b", signed)
    if not match:
        print(f"ERROR: the {what} image holds no signed MRENCLAVE in /signed_mrenclave.txt (got '{signed.strip()}').")
        sys.exit(1)
    return match.group(0)


def record_securelock_image():
    """Record in .config.json which securelock this build pushed, for
    ecld-publish to check the image its tree serves against before it
    measures it: SECURELOCK_IMAGE_DIGEST, the digest of the pushed manifest
    (`sha256:...`, docker's RepoDigest of the local registry's tag), and
    MRENCLAVE_SECURELOCK_SIGNED, the /signed_mrenclave.txt the Dockerfile
    wrote from the signature, 64 hex digits. The build fails when either
    cannot be read: a publish of a build without them is refused."""
    digest = _pushed_digest(SECURELOCK_IMAGE)
    signed = _signed_mrenclave("etny-securelock:latest", "securelock")
    config.write("SECURELOCK_IMAGE_DIGEST", digest)
    config.write("MRENCLAVE_SECURELOCK_SIGNED", signed)
    return True


def record_trustedzone_image(reference):
    """Record in .config.json which trustedzone this build pushed into its
    tree: TRUSTEDZONE_IMAGE_REF, `reference`, the SDK registry's tag it was
    pulled by; TRUSTEDZONE_IMAGE_DIGEST, the digest of the manifest pushed to
    the local registry; MRENCLAVE_TRUSTEDZONE_SIGNED, the image's
    /signed_mrenclave.txt, the measurement its pipeline signed and registered
    it with. The build fails when either cannot be read."""
    digest = _pushed_digest(TRUSTEDZONE_IMAGE)
    signed = _signed_mrenclave(reference, "trustedzone")
    config.write("TRUSTEDZONE_IMAGE_REF", reference)
    config.write("TRUSTEDZONE_IMAGE_DIGEST", digest)
    config.write("MRENCLAVE_TRUSTEDZONE_SIGNED", signed)
    return True


def record_build(network, template, esr):
    """Record in .config.json, at the end of a build, the network and the
    template it was made for and the state registry baked into it (empty
    with saved state off)."""
    config.write("BUILD_NETWORK", network)
    config.write("BUILD_TEMPLATE", template)
    config.write("BUILD_STATE_REGISTRY", esr["contract_address"] if esr.get("enabled") else "")
    return True


# The SCONE 6.0.7 LAS the composes of every network but an -unsafe one run
# beside the enclaves.
LAS_IMAGE = ("registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/"
             "sconecuratedimages/las:scone6.0.7")


def push_las_image(network):
    """Push the LAS to the local registry as localhost:5000/etny-las, into the
    image tree ecld-publish uploads, on `network` (a BlockchainNetworks
    member) unless it is an -unsafe variant: an -unsafe network's compose
    runs no LAS (pynithy/publish.py generate_compose_data), so its tree
    carries none. Returns whether the LAS was pushed."""
    if network.is_unsafe:
        print()
        print(f"❯❯ No las image: {network.display_name} runs no LAS")
        print()
        return False

    print()
    print(f"❯❯ Building las image")
    print()

    run_command(f"docker pull {LAS_IMAGE}")
    run_command(f"docker tag {LAS_IMAGE} localhost:5000/etny-las")

    print()
    print(f"❯❯ Pushing las image to local registry")
    print()

    run_command("docker push localhost:5000/etny-las")
    return True


def validate_esr_config():
    """ESR fail-fast gate (RFC §5.4): never build an ESR-enabled enclave with
    an unresolved registry address — inside the sealed image it would read as
    empty and every task would fail after gas is spent.

    The address is the state registry of the network's PoX 2.0
    (BlockchainNetworks.get_esr_contract_address), the one the trustedzone
    bakes and the members hold an order's state in. A configured
    contract_address is taken where it is that address; any other, and a
    network with no state registry, fail the build here rather than sealing
    a value into the image that no order of the network reads.
    """
    esr = config.read_esr()
    if not esr.get("enabled"):
        return esr

    network = config.read("BLOCKCHAIN_NETWORK")
    configured = (esr.get("contract_address") or "").strip()
    addr = (BlockchainNetworks.get_esr_contract_address(network) or "").strip()
    source = "the state registry of the network's PoX 2.0"

    if configured and not re.fullmatch(r"0x[0-9a-fA-F]{40}", configured):
        print("ERROR: ESR is enabled but the ESR contract_address is not a valid"
              f" address (got {configured!r}).")
        print("       Set it with ecld-init (ESR step), ECLD_ESR_CONTRACT, or")
        print("       .config.json ESR.contract_address")
        sys.exit(1)
    if not addr:
        print(f"ERROR: ESR is enabled but no ESR registry is deployed on {network}.")
        print("       The enclave is sealed: an empty address bakes in and every task")
        print("       fails at runtime after gas is spent. Build for a network")
        print("       that has one.")
        sys.exit(1)
    if configured and configured.lower() != addr.lower():
        print(f"ERROR: ESR is enabled with the registry {configured}, and the state registry of")
        print(f"       {network}'s PoX 2.0 is {addr}, the one its trustedzone and its members")
        print("       read an order's state from. Set ECLD_ESR_CONTRACT to it, or leave")
        print("       .config.json ESR.contract_address empty.")
        sys.exit(1)

    # Persist the resolved address so publish/runtime see the same value the
    # image was built with, and the developer can see what was baked in.
    if esr.get("contract_address") != addr:
        esr["contract_address"] = addr
        config.write_esr(esr)
    print(f"\t✔  ESR registry [{source}]: {addr}")
    return esr


def main():
    global current_dir
    # Set current directory
    current_dir = os.getcwd()
    # Set the build directory path
    build_dir = Path.cwd() / "build"

    # Before anything is copied or built.
    refuse_serverless_env_files(Path.cwd() / "src" / "serverless")

    ESR = validate_esr_config()

    copy_from_module_to_build_dir(build_dir)

    spinner = Spinner()

    BLOCKCHAIN_NETWORK = config.read("BLOCKCHAIN_NETWORK")
    DAPP_TYPE = config.read("DAPP_TYPE")

    BLOCKCHAIN_CONFIG = BlockchainNetworks.get_details_by_enum_name(BLOCKCHAIN_NETWORK)
    # The trustedzone the tree bundles is pulled by the tag the trustedzones'
    # pipelines push it under (BlockchainNetworks.trustedzone_tag).
    if BLOCKCHAIN_CONFIG.trustedzone_tag is None:
        print(f"ERROR: no trustedzone of {BLOCKCHAIN_CONFIG.display_name} is published in the SDK registry;")
        print("       a securelock is built for a network once its trustedzone is.")
        sys.exit(1)

    TEMPLATE_CONFIG = BLOCKCHAIN_CONFIG.template_image.get(DAPP_TYPE)

    TRUSTED_ZONE_IMAGE = TEMPLATE_CONFIG.trusted_zone_image
    DOCKER_REPO_URL = TEMPLATE_CONFIG.docker_repo_url
    BASE_IMAGE_TAG = TEMPLATE_CONFIG.base_image_tag
    DOCKER_LOGIN = TEMPLATE_CONFIG.docker_login
    DOCKER_PASSWORD = TEMPLATE_CONFIG.docker_password

    config.write("TRUSTED_ZONE_IMAGE", TRUSTED_ZONE_IMAGE)
    config.write("BASE_IMAGE_TAG",BASE_IMAGE_TAG)
    config.write("DOCKER_REPO_URL", DOCKER_REPO_URL)
    config.write("DOCKER_LOGIN", DOCKER_LOGIN)
    config.write("DOCKER_PASSWORD", DOCKER_PASSWORD)



    # In non-interactive mode (ECLD_NON_INTERACTIVE / ECLD_ASSUME_YES, or no TTY
    # such as CI/CD) don't block on input(); use ECLD_MEMORY_TO_ALLOCATE if set,
    # otherwise the 1GB default.
    def _memory_non_interactive():
        if os.environ.get("ECLD_NON_INTERACTIVE", "").strip().lower() in ("1", "true", "yes"):
            return True
        if os.environ.get("ECLD_ASSUME_YES", "").strip().lower() in ("1", "true", "yes"):
            return True
        try:
            return not sys.stdin.isatty()
        except Exception:
            return False

    while config.read("MEMORY_TO_ALLOCATE") is None:
        if _memory_non_interactive():
            memory_input = os.environ.get("ECLD_MEMORY_TO_ALLOCATE", "1GB").strip()
            print(f"\n\tMemory to allocate [non-interactive -> {memory_input}]")
        else:
            memory_input = input("\n\tEnter memory to allocate (e.g., '2GB', '512M', '4 G', etc.) [1GB]: ").strip()

        if memory_input == "":
            memory_input = "1GB"

        # Regex pattern to extract the integer and unit (GB or MB)
        match = re.match(r'^(\d+)\s*(gb|g|mb|m)?$', memory_input, re.IGNORECASE)

        if match:
            value = int(match.group(1))
            unit = match.group(2)

            if unit is None:
                # Default to GB if no unit provided
                unit = 'GB'
            else:
                unit = unit.upper()


            if unit in ('GB', 'G'):
                if 1 <= value < 128:
                    final_value = f"{value}G"
                    config.write("MEMORY_TO_ALLOCATE", final_value)
                    break
                else:
                    print("Please enter a valid memory allocation between 1 and 128GB.")
            elif unit in ('MB', 'M'):
                if 128 <= value < 131072:  # Between 128 MB and 128 GB
                    if value % 1024 == 0:
                        final_value = f"{value // 1024}G"
                    else:
                        final_value = f"{value}M"
                    config.write("MEMORY_TO_ALLOCATE", final_value)
                    break
                else:
                    print("Please enter a valid memory allocation between 128MB and 131072MB (128GB).")
            else:
                print("Invalid unit. Please enter memory in GB or MB.")
        else:
            print("Invalid format. Please enter a number followed by 'GB', 'MB', 'G', or 'M' (e.g., '16GB', '512M').")

    dockerPS = spinner.spin_till_done("Checking docker service", get_docker_server_info)

    if dockerPS == False:
        print("""
\t\tDocker service is not running. Please start docker to continue.
\t\tMore information about installing and running Docker can be founde here: https://docs.docker.com/engine/install/
""")
        exit(1)
  
    MEMORY_TO_ALLOCATE = config.read("MEMORY_TO_ALLOCATE")

    spinner.spin_till_done(f"Binary will use {MEMORY_TO_ALLOCATE} memory", get_docker_server_info)

    spinner.spin_till_done("Cleanup local registry", clean_up_registry)

    spinner.spin_till_done("Copy backend files from src to build directory", copy_backend_to_build_dir, build_dir)

    project_services.svc_notice(current_dir, "ecld-build")

    spinner.spin_till_done("Start local registry", start_local_registry)

    
    # Change directory to the build directory
    os.chdir(build_dir)

    spinner.spin_till_done("Update dockerfile ", update_dockerfile)

    SECURELOCK_SESSION = config.read("SECURELOCK_SESSION")

    # Build and push Docker image for etny-securelock-base

    print()
    print(f"\u276f\u276f Building base image")
    print()

    run_command("docker build -f Dockerfile.base -t etny-securelock-base:latest .")

    # Adding dockerfile customizations

    if os.path.exists("src/serverless/Dockerfile.serverless"):
        print()
        print(f"\u276f\u276f Adding customizations from Dockerfile.serverless")
        print()
        run_command("docker build -f src/serverless/Dockerfile.serverless -t etny-securelock-serverless:latest .")
    else:
        run_command("docker tag localhost:5000/etny-securelock-base:latest etny-securelock-serverless:latest")

    print()
    print(f"\u276f\u276f Building securelock image")
    print()

    with open("Dockerfile.tpl", "r") as f:
        dockerfile_secure_template = f.read()

    # A CAS-provisioned securelock (a network with a SessionRegistry) is
    # signed --production: the CAS session admits
    # production enclaves only, and a debug-signed one is refused at
    # attestation. A self-signing testnet securelock is signed debug.
    with open("Dockerfile", "w") as f:
        f.write(render_securelock_dockerfile(
            dockerfile_secure_template, BLOCKCHAIN_NETWORK, SECURELOCK_SESSION, TRUSTED_ZONE_IMAGE,
            MEMORY_TO_ALLOCATE, ESR, BLOCKCHAIN_CONFIG.cas_provisioned))


    # Adding dockerfile customizations

    # Build and push Docker image for etny-securelock
    
    run_command(
        f"docker build --build-arg SECURELOCK_SESSION={SECURELOCK_SESSION} -t etny-securelock:latest ."
    )
    run_command("docker tag etny-securelock localhost:5000/etny-securelock")

    print()
    print(f"\u276f\u276f Pushing securelock image to local registry")
    print()

    run_command(f"docker push {SECURELOCK_IMAGE}")

    record_securelock_image()
    print(f"\t✔  Securelock image {config.read('SECURELOCK_IMAGE_DIGEST')}, "
          f"signed MRENCLAVE {config.read('MRENCLAVE_SECURELOCK_SIGNED')}")

    # Return to the build directory
    os.chdir("..")

    # Build etny-trustedzone
    print()
    print(f"\u276f\u276f Building trustedzone image")
    print()

    # The tag the trustedzones' pipelines push the network's trustedzone
    # under once it is registered (BlockchainNetworks.trustedzone_tag).
    trustedzone_ref = f"{SDK_REGISTRY}/{TRUSTED_ZONE_IMAGE}/trustedzone:{BLOCKCHAIN_CONFIG.trustedzone_tag}"
    run_command(f"docker pull {trustedzone_ref}")
    run_command(f"docker tag {trustedzone_ref} localhost:5000/etny-trustedzone")

    print()
    print(f"\u276f\u276f Pushing trustedzone image to local registry")
    print()

    run_command(f"docker push {TRUSTEDZONE_IMAGE}")

    record_trustedzone_image(trustedzone_ref)
    print(f"\t✔  Trustedzone image {config.read('TRUSTEDZONE_IMAGE_DIGEST')}, "
          f"signed MRENCLAVE {config.read('MRENCLAVE_TRUSTEDZONE_SIGNED')}")

    # # Build etny-validator
    # print("Building validator")
    # os.chdir("../validator")
    # run_command("docker build -t etny-validator:latest .")
    # run_command("docker tag etny-validator localhost:5000/etny-validator")
    # run_command("docker push localhost:5000/etny-validator")

    push_las_image(BLOCKCHAIN_CONFIG)

    print()
    print(f"\u276f\u276f Cleaning up")
    print()
    # Return to the original directory
    os.chdir(current_dir)
    run_command("docker cp registry:/var/lib/registry ./build/registry")

    dest_dir = os.path.join(build_dir, "securelock", "src", "serverless")
    shutil.rmtree(dest_dir, ignore_errors=True)

    record_build(BLOCKCHAIN_NETWORK, DAPP_TYPE, ESR)
