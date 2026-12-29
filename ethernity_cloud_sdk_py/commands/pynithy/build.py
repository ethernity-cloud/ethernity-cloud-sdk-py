"""ecld-build of a Pynithy project: the securelock's image, built from the
project's src/serverless, and the image tree the publish uploads.

The build's own docker objects are the registry it pushes to
(`ecld-build-<project>-registry`, on 127.0.0.1 at a port free there, its
storage a volume of its own; local_registry.LocalRegistry), the containers
it reads its images with (`ecld-build-<project>-*`), the images it builds
(`etny-securelock-base`, `etny-securelock-serverless`, `etny-securelock`)
and the tags of its registry's address; it removes no other container and
no other image. Its registry is removed, with its volume and those tags,
when the build ends, on success and on failure alike. Every docker command
runs from an argument list, without a shell, and one that fails ends the
build with its reason (BuildError).

The tree is the build registry's storage: the securelock, the trustedzone
the network's pipeline published and, but on an -unsafe network, the LAS,
each in its repository with the tag `latest`. The digest of each manifest
pushed is recorded in .config.json, and the publish holds the tree to the
three.
"""
import fnmatch
import os
import posixpath
import re
import sys
import shutil
import subprocess
from pathlib import Path
from ethernity_cloud_sdk_py.commands.enums import SDK_REGISTRY, BlockchainNetworks
from ethernity_cloud_sdk_py.commands.config import Config, config
from ethernity_cloud_sdk_py.commands.spinner import Spinner
from ethernity_cloud_sdk_py.commands.pynithy import project_services
from ethernity_cloud_sdk_py.commands.pynithy.local_registry import LocalRegistry, container_name

config = Config(Path(".config.json").resolve())
config.load()

# For accessing package resources
try:
    from importlib.resources import path as resources_path
except ImportError:
    # For Python versions < 3.7
    from importlib_resources import path as resources_path  # type: ignore


class BuildError(Exception):
    """A step of the build that failed; str() names it and its reason."""


# The most bytes a payload or an input of an order may hold: the rules'
# fileMaxBytes where the network's parameter set names none
# (pox-smart-contract-litvm spec verdict-word.json memberRecords.sizeLimit).
FILE_MAX_BYTES = 104_857_600
# The part of the securelock's heap the build takes for the runtime's own
# need beside an order's two files: the interpreter, the modules the
# securelock and its backend import, and the objects one run makes.
HEAP_RESERVE_BYTES = 256 * 1024 * 1024
MIB = 1024 * 1024


def heap_bytes(memory):
    """The bytes of a heap setting of the form <n>G or <n>M
    (MEMORY_TO_ALLOCATE), None for a setting of another form."""
    form = re.fullmatch(r"([0-9]+)([GM])", memory or "")
    return None if form is None else int(form[1]) * (1024 ** 3 if form[2] == "G" else MIB)


def heap_file_sizes(memory):
    """(narrow, wide): the largest size of a payload and of an input, taken
    equal, that the heap `memory` holds beside HEAP_RESERVE_BYTES with both
    files' bytes and both their texts, each byte once: narrow where the
    texts are of one-byte characters, (heap - reserve) / 4; wide where they
    are of four-byte characters, the widest a text of the interpreter holds,
    (heap - reserve) / 10; 0 where the heap holds less than the reserve."""
    free = max(0, heap_bytes(memory) - HEAP_RESERVE_BYTES)
    return free // 4, free // 10


def heap_line(memory):
    """The line ecld-build prints of what the securelock's heap `memory`
    holds of an order's files (heap_file_sizes): None where the wide figure
    is FILE_MAX_BYTES or more, or the setting is of no form heap_bytes
    reads; a line where the narrow figure is FILE_MAX_BYTES or more; a
    WARNING line where it is less. The build goes on in every case."""
    if heap_bytes(memory) is None:
        return None
    narrow, wide = heap_file_sizes(memory)
    if wide >= FILE_MAX_BYTES:
        return None
    sizes = (f"a payload and an input of {narrow:,} bytes ({narrow / MIB:.1f} MiB) each as text of one-byte "
             f"characters, and of {wide:,} bytes ({wide / MIB:.1f} MiB) each as text of four-byte characters")
    if narrow >= FILE_MAX_BYTES:
        return f"\t   The securelock's heap of {memory} holds {sizes}."
    return (f"WARNING: the securelock's heap of {memory} holds {sizes}, below the {FILE_MAX_BYTES:,} bytes a file "
            "of an order may hold: an order with larger files ends with no result.")


def docker(*args, capture=False):
    """Runs `docker <args>` from an argument list, without a shell. With
    `capture` its output is answered, else it goes to the terminal. A run
    that exits other than 0 raises BuildError naming the command and, where
    it is captured, docker's error output."""
    result = subprocess.run(["docker", *args], text=True,
                            stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.PIPE if capture else None)
    if result.returncode != 0:
        detail = f": {result.stderr.strip()}" if capture and (result.stderr or "").strip() else ""
        raise BuildError(f"docker {' '.join(args)} exited with {result.returncode}{detail}")
    return result.stdout if capture else ""


def get_docker_server_info():
    """Whether the docker daemon answers: `docker info` names its server's
    version and exits 0."""
    try:
        return bool(docker("info", "--format", "{{.ServerVersion}}", capture=True).strip())
    except (BuildError, OSError):
        return False


def _step(spinner, message, function, *args):
    """`function(*args)` under the spinner's `message`; a step that raises or
    answers nothing ends the build (the spinner prints its exception)."""
    result = spinner.spin_till_done(message, function, *args)
    if not result:
        raise BuildError(f"{message}: the step failed")
    return result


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


# The setting that names the entries of src/serverless the build bakes though
# HELD_NAMES or a link that leads out of the directory holds them back: paths
# relative to src/serverless, commas between them.
BAKE_SETTING = "ECLD_BAKE"
# The names, matched in lower case, of the files the build bakes only where
# BAKE_SETTING names them: .env*, key files and the files of a package
# index's or a host's credentials.
HELD_NAMES = (".env*", "*.pem", "*.key", "*.p12", "id_*", ".npmrc", ".netrc", "pip.conf", ".pypirc")
# Where the enclave holds src/serverless.
SERVERLESS_IN_ENCLAVE = "/etny-securelock/serverless"
# The launcher's bounds of an entry (fixed-start/fixed_start.c): at most 64
# names below the root, a path of fewer than 4096 bytes.
DEPTH_MAX = 64
PATH_MAX = 4096


def baked_exceptions(text):
    """The paths BAKE_SETTING's `text` names, relative to src/serverless with
    / between the names; none for an unset or empty setting."""
    found = set()
    for part in (text or "").split(","):
        part = part.strip().replace("\\", "/")
        if part:
            found.add(posixpath.normpath(part).removeprefix("./"))
    return found


def _entries(directory, rel):
    """(path, kind, link target) of the entries below `directory`, depth
    first in name order, without following links: kind "file", "link",
    "empty" for a directory the image holds no entry of, "other" for an
    entry that is neither a file, a directory nor a link. A __pycache__
    directory is not baked."""
    entries = []
    for entry in sorted(os.scandir(directory), key=lambda e: e.name):
        path = f"{rel}/{entry.name}" if rel else entry.name
        if entry.is_symlink():
            entries.append((path, "link", os.readlink(entry.path)))
        elif entry.is_dir(follow_symlinks=False):
            if entry.name != "__pycache__":
                entries.extend(_entries(entry.path, path))
        elif entry.is_file(follow_symlinks=False):
            entries.append((path, "file", None))
        else:
            entries.append((path, "other", None))
    if rel and not [e for e in entries if e[1] != "empty"]:
        return [(rel, "empty", None)]
    return entries


def _leads_out(rel, target):
    """Whether the link at `rel` (relative to src/serverless) names a target
    outside src/serverless: an absolute one, or a relative one that leaves
    the directory, read from the link's own directory."""
    if target.startswith("/") or re.match(r"[A-Za-z]:[\\/]", target) or target.startswith("\\"):
        return True
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(rel), target.replace("\\", "/")))
    return joined == ".." or joined.startswith("../")


def baked_files(src_dir, exceptions):
    """The entries of `src_dir`, the project's src/serverless, the build
    bakes into the securelock's image: (path, link target or None) in name
    order. Ends the build with status 1, each case in its own words, where
    an entry is neither a regular file, a directory nor a link, lies more
    than DEPTH_MAX names below the enclave's root or at a path of PATH_MAX
    bytes or more, holds a newline in its path or its target, and where a
    file of HELD_NAMES or a link that leads out of src/serverless is not
    among `exceptions` (BAKE_SETTING), or `exceptions` names a path that is
    neither. An empty directory is said and not baked: the image holds
    none."""
    entries = _entries(src_dir, "")
    refusals, held, empty = [], [], []
    for path, kind, target in entries:
        in_enclave = f"{SERVERLESS_IN_ENCLAVE}/{path}"
        if "\n" in path or (target is not None and "\n" in target):
            refusals.append(f"src/serverless/{path!r}: a path or a link's target holds a newline")
        elif kind == "other":
            refusals.append(f"src/serverless/{path} is neither a regular file, a directory nor a symbolic link: "
                            "the image holds no such entry")
        elif in_enclave.count("/") > DEPTH_MAX:
            refusals.append(f"src/serverless/{path} lies more than {DEPTH_MAX} names below the enclave's root")
        elif len(in_enclave.encode("utf-8")) >= PATH_MAX:
            refusals.append(f"src/serverless/{path} takes {PATH_MAX} bytes or more as the enclave's path {in_enclave}")
        elif kind == "empty":
            empty.append(path)
        elif kind == "link" and _leads_out(path, target):
            held.append((path, f"a link to {target}, outside src/serverless"))
        elif kind == "file" and any(fnmatch.fnmatchcase(posixpath.basename(path).lower(), p) for p in HELD_NAMES):
            held.append((path, "a .env*, key or credentials file"))
    stray = sorted(exceptions - {path for path, _ in held})
    if refusals:
        print("ERROR: src/serverless holds what the enclave's image cannot hold:")
        for refusal in refusals:
            print(f"       {refusal}")
        sys.exit(1)
    unnamed = [(path, why) for path, why in held if path not in exceptions]
    if unnamed or stray:
        print("ERROR: src/serverless holds files the build bakes only where they are named:")
        for path, why in unnamed:
            print(f"       src/serverless/{path} ({why})")
        for path in stray:
            print(f"       {BAKE_SETTING} names {path}, which src/serverless holds as no such file")
        print("       Everything in src/serverless is published with the enclave image and readable by anyone.")
        print(f"       Remove each file listed, or name it in {BAKE_SETTING} (paths under src/serverless, commas "
              "between them).")
        sys.exit(1)
    for path in empty:
        print(f"\t   src/serverless/{path}/ holds nothing: the image holds no empty directory, and it is not baked.")
    return [(path, target) for path, kind, target in entries if kind in ("file", "link")]


def print_payload_form(backend_source):
    """On a project whose payload is held to the form (every project but
    one that runs scripts, BlockchainNetworks.runs_scripts): the names of
    the backend's text a payload may call (payload_form.backend_names, the
    file's text alone: the load's test is the securelock's), the SDK's calls
    and the form, or a warning where the text gives none; and a warning
    where the process's environment holds an ECLD_TEST_CODE, stripped,
    outside a plain task's form with those names. The build goes on in every
    case."""
    from ethernity_cloud_sdk_py.commands.test import load_payload_form

    form = load_payload_form()
    names = form.backend_names(backend_source)
    print("A payload of this dApp is one call of one of these functions, with literal values.")
    print(f"  of src/serverless/backend.py: {', '.join(names) if names else 'none'}")
    print(f"  of the SDK: {', '.join(form.SDK_CALL_NAMES)}")
    print("Any other payload ends with task code 5 (PAYLOAD_NOT_DEFINED).")
    print("A name that is bound again when the backend loads is not called.")
    if not names:
        print('WARNING: src/serverless/backend.py defines no function a payload can call. A function is called '
              'where the file defines it at its top with "def name(...)" or "async def name(...)" and its name '
              'does not begin with "_".')
    sample = os.environ.get("ECLD_TEST_CODE", "").strip()
    if sample and form.held(sample, dict.fromkeys(names)) is None:
        print(f'WARNING: ECLD_TEST_CODE is not a payload this dApp takes ("{form.PAYLOAD_REFUSED_TEXT}"). '
              'The build goes on.')


def copy_backend_to_build_dir(build_dir, held=False):
    # Copy serverless source code (including subdirectories) to the build
    # directory; where `held`, the project's payload held to the form,
    # print_payload_form once the backend's text parsed.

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
    if held:
        print_payload_form(backend_source)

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

    baked = baked_files(src_dir, baked_exceptions(os.environ.get(BAKE_SETTING)))
    print("\u276f\u276f The files of src/serverless the securelock's image holds, published and readable by anyone:")
    for path, target in baked:
        print(f"\t   src/serverless/{path}" + (f" -> {target}" if target is not None else ""))

    # Remove destination directory if it exists to avoid conflicts
    if dest_dir.exists():
        shutil.rmtree(dest_dir)

    # The directory as it is, its links kept as links.
    shutil.copytree(src_dir, dest_dir, symlinks=True, ignore=shutil.ignore_patterns("__pycache__"))

    return True


# The files of build/securelock/src that are the build's and not the
# enclave's: the template pyfreeze.sh renders securelock.py from, which the
# build directory holds in template/.
SECURELOCK_TEMPLATE = "securelock.py.tmpl"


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

    # The securelock's packages the freeze stage installs (Dockerfile.tpl).
    shutil.copy(module_dir / "build" / "securelock" / "requirements.txt", build_dir / "securelock" / "requirements.txt")

    # binary-fs-build.sh makes the binary-fs in the binfs stage; pyfreeze.sh
    # renders securelock.py and compiles site-packages' bytecode, and
    # enclave-root.sh assembles the enclave's root, both in the pyfreeze
    # stage. The Dockerfile copies them from the build dir's scripts/ to
    # /etny-securelock-build, outside the enclave's root.
    for script in ("binary-fs-build.sh", "pyfreeze.sh", "enclave-root.sh"):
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
    # .c source). Guard the build with a clear error if the .so is missing.
    so_path = src_file / "get_sgx_report.so"
    if not so_path.is_file():
        print(f"ERROR: {so_path} not found.")
        print("       The SDK ships the SGX key-gen module as a prebuilt .so, not source.")
        print("       It is a build artifact of the etny-pynithy / etny-nodenithy")
        print("       pipelines. Copy it in with scripts/get_keygen_so.sh and commit")
        print("       src/get_sgx_report.so (see scripts/README-keygen.md).")
        sys.exit(1)
    # The enclave's files: src/ less the template and the bytecode of the
    # machine the SDK runs on.
    shutil.copytree(src_file, dest_file, ignore=shutil.ignore_patterns("__pycache__", SECURELOCK_TEMPLATE))
    template_dir = build_dir / "securelock" / "template"
    template_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy(src_file / SECURELOCK_TEMPLATE, template_dir / SECURELOCK_TEMPLATE)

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


# The images this build makes, by the tags the Dockerfiles name them.
BASE_IMAGE = "etny-securelock-base:latest"
SERVERLESS_IMAGE = "etny-securelock-serverless:latest"
SECURELOCK_BUILT = "etny-securelock:latest"
# The files the securelock's image holds beside the enclave's: the
# measurement it is signed with, and the packages of the enclave's
# site-packages as pip lists them (Dockerfile.tpl).
SIGNED_MRENCLAVE_FILE = "/signed_mrenclave.txt"
PACKAGES_FILE = "/securelock_packages.txt"
# What a build records of itself beside its images, for ecld-publish to
# refuse a publish for another network or template than the build's and a
# tree other than the build's; a build clears them at its start
# (commands/build.py) and writes them as it goes and at its end
# (record_build).
BUILD_RECORD = ("BUILD_NETWORK", "BUILD_TEMPLATE", "BUILD_STATE_REGISTRY", "TRUSTEDZONE_IMAGE_REF",
                "TRUSTEDZONE_IMAGE_DIGEST", "MRENCLAVE_TRUSTEDZONE_SIGNED", "LAS_IMAGE_DIGEST")


def _pushed_digest(image):
    """The digest of the manifest of `image` as pushed (`sha256:...`,
    docker's RepoDigest of the registry's tag); the build fails where docker
    records none."""
    prefix = f"{image}@"
    digests = docker("inspect", image, "--format", "{{range .RepoDigests}}{{println .}}{{end}}", capture=True)
    digest = next((line.strip()[len(prefix):] for line in digests.splitlines() if line.strip().startswith(prefix)), "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        print(f"ERROR: docker records no digest of {image} after the push (got '{digests.strip()}').")
        sys.exit(1)
    return digest


def _image_file(image, path):
    """The text of the file `path` of `image`, read with `cat` in a container
    of the build's own (`ecld-build-<project>-read`), removed as it ends."""
    container = container_name("ecld-build", config.read("PROJECT_NAME") or "build") + "-read"
    subprocess.run(["docker", "rm", "-f", container], capture_output=True, text=True)
    return docker("run", "--rm", "--name", container, "--entrypoint", "cat", image, path, capture=True)


def _signed_mrenclave(image, what):
    """The 64 hex digits of `image`'s /signed_mrenclave.txt, the measurement
    it is signed with; the build fails where the image holds none."""
    try:
        signed = _image_file(image, SIGNED_MRENCLAVE_FILE)
    except BuildError as e:
        signed = str(e)
    match = re.search(r"\b[a-fA-F0-9]{64}\b", signed)
    if not match:
        print(f"ERROR: the {what} image holds no signed MRENCLAVE in /signed_mrenclave.txt (got '{signed.strip()}').")
        sys.exit(1)
    return match.group(0)


def push(image, registry, repository):
    """Tags `image` as `repository` of `registry` with the tag `latest` and
    pushes it. Answers the reference pushed."""
    reference = f"{registry.image(repository)}:latest"
    docker("tag", image, reference)
    docker("push", reference)
    return reference


def record_securelock_image(registry):
    """Record in .config.json which securelock this build pushed, for
    ecld-publish to check the image its tree serves against before it
    measures it: SECURELOCK_IMAGE_DIGEST, the digest of the manifest pushed
    to `registry`, and MRENCLAVE_SECURELOCK_SIGNED, the /signed_mrenclave.txt
    the Dockerfile wrote from the signature, 64 hex digits. The build fails
    when either cannot be read: a publish of a build without them is
    refused."""
    digest = _pushed_digest(registry.image("etny-securelock"))
    signed = _signed_mrenclave(SECURELOCK_BUILT, "securelock")
    config.write("SECURELOCK_IMAGE_DIGEST", digest)
    config.write("MRENCLAVE_SECURELOCK_SIGNED", signed)
    return True


def record_trustedzone_image(reference, registry):
    """Record in .config.json which trustedzone this build pushed into its
    tree: TRUSTEDZONE_IMAGE_REF, `reference`, the SDK registry's tag it was
    pulled by; TRUSTEDZONE_IMAGE_DIGEST, the digest of the manifest pushed to
    `registry`; MRENCLAVE_TRUSTEDZONE_SIGNED, the image's
    /signed_mrenclave.txt, the measurement its pipeline signed and registered
    it with. The build fails when either cannot be read."""
    digest = _pushed_digest(registry.image("etny-trustedzone"))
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


def print_packages():
    """Prints the packages of the securelock's site-packages, as the image
    records them (PACKAGES_FILE): the securelock's and the dApp's
    requirements as pip resolved them."""
    print("\u276f\u276f The packages the securelock's enclave holds, as pip resolved them:")
    for line in _image_file(SECURELOCK_BUILT, PACKAGES_FILE).splitlines():
        if line.strip():
            print(f"\t   {line.strip()}")


# The SCONE 6.0.7 LAS the composes of every network but an -unsafe one run
# beside the enclaves, named by its tag and by the digest docker pulls.
LAS_IMAGE = ("registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/"
             "sconecuratedimages/las:scone6.0.7"
             "@sha256:ef62f107aa9b8c72444b334e5f654b5c6728aa76f5a48bb2da63aa90d99f10c8")


def push_las_image(network, registry):
    """Push the LAS to `registry` as its repository etny-las, into the image
    tree ecld-publish uploads, on `network` (a BlockchainNetworks member)
    unless it is an -unsafe variant: an -unsafe network's compose runs no
    LAS (pynithy/publish.py generate_compose_data), so its tree carries
    none. Records the digest of the manifest pushed as LAS_IMAGE_DIGEST,
    empty for none. Returns whether the LAS was pushed."""
    if network.is_unsafe:
        print()
        print(f"❯❯ No las image: {network.display_name} runs no LAS")
        print()
        config.write("LAS_IMAGE_DIGEST", "")
        return False

    print()
    print(f"❯❯ Pushing the las image to the build's registry")
    print()

    docker("pull", LAS_IMAGE)
    push(LAS_IMAGE, registry, "etny-las")
    config.write("LAS_IMAGE_DIGEST", _pushed_digest(registry.image("etny-las")))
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
    # The configuration as the file holds it now: ecld-build (commands/build.py)
    # has written the version it counts and emptied the records of the build
    # before through an object of its own.
    if os.path.isfile(config.file_path):
        config.load()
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
    print(f"\t✔  The securelock's heap: {MEMORY_TO_ALLOCATE}")
    held = heap_line(MEMORY_TO_ALLOCATE)
    if held is not None:
        print(held)

    # The tree of a build before.
    shutil.rmtree("./build/registry", ignore_errors=True)

    copy_backend_to_build_dir(build_dir, held=not BLOCKCHAIN_CONFIG.runs_scripts(bool(ESR.get("enabled"))))

    project_services.svc_notice(current_dir, "ecld-build")

    registry = LocalRegistry.for_build(config.read("PROJECT_NAME") or "build")
    try:
        _step(spinner, "Start the build's registry", registry.start)

        # Change directory to the build directory
        os.chdir(build_dir)

        update_dockerfile()

        SECURELOCK_SESSION = config.read("SECURELOCK_SESSION")

        print()
        print(f"\u276f\u276f Building base image")
        print()

        docker("build", "-f", "Dockerfile.base", "-t", BASE_IMAGE, ".")

        if os.path.exists("src/serverless/Dockerfile.serverless"):
            print()
            print(f"\u276f\u276f Adding customizations from Dockerfile.serverless")
            print()
            docker("build", "-f", "src/serverless/Dockerfile.serverless", "-t", SERVERLESS_IMAGE, ".")
        else:
            docker("tag", BASE_IMAGE, SERVERLESS_IMAGE)

        print()
        print(f"\u276f\u276f Building securelock image")
        print()

        with open("Dockerfile.tpl", "r") as f:
            dockerfile_secure_template = f.read()

        # A CAS-provisioned securelock (a network with a SessionRegistry) is
        # signed --production: the CAS session admits production enclaves
        # only, and a debug-signed one is refused at attestation. A
        # self-signing testnet securelock is signed debug.
        with open("Dockerfile", "w") as f:
            f.write(render_securelock_dockerfile(
                dockerfile_secure_template, BLOCKCHAIN_NETWORK, SECURELOCK_SESSION, TRUSTED_ZONE_IMAGE,
                MEMORY_TO_ALLOCATE, ESR, BLOCKCHAIN_CONFIG.cas_provisioned))

        docker("build", "--build-arg", f"SECURELOCK_SESSION={SECURELOCK_SESSION}", "-t", SECURELOCK_BUILT, ".")
        print_packages()

        print()
        print(f"\u276f\u276f Pushing securelock image to the build's registry")
        print()

        push(SECURELOCK_BUILT, registry, "etny-securelock")

        record_securelock_image(registry)
        print(f"\t✔  Securelock image {config.read('SECURELOCK_IMAGE_DIGEST')}, "
              f"signed MRENCLAVE {config.read('MRENCLAVE_SECURELOCK_SIGNED')}")

        # Return to the build directory
        os.chdir("..")

        print()
        print(f"\u276f\u276f Pushing the trustedzone image to the build's registry")
        print()

        # The tag the trustedzones' pipelines push the network's trustedzone
        # under once it is registered (BlockchainNetworks.trustedzone_tag).
        trustedzone_ref = f"{SDK_REGISTRY}/{TRUSTED_ZONE_IMAGE}/trustedzone:{BLOCKCHAIN_CONFIG.trustedzone_tag}"
        docker("pull", trustedzone_ref)
        push(trustedzone_ref, registry, "etny-trustedzone")

        record_trustedzone_image(trustedzone_ref, registry)
        print(f"\t✔  Trustedzone image {config.read('TRUSTEDZONE_IMAGE_DIGEST')}, "
              f"signed MRENCLAVE {config.read('MRENCLAVE_TRUSTEDZONE_SIGNED')}")

        push_las_image(BLOCKCHAIN_CONFIG, registry)

        os.chdir(current_dir)
        _step(spinner, "Save the image tree", registry.save_tree, Path(current_dir) / "build" / "registry")

        record_build(BLOCKCHAIN_NETWORK, DAPP_TYPE, ESR)
    finally:
        os.chdir(current_dir)
        shutil.rmtree(os.path.join(build_dir, "securelock", "src", "serverless"), ignore_errors=True)
        registry.stop()
