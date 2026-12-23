import os
import sys
import shutil
import subprocess
import re
import getpass
from pathlib import Path
from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks, dAppTypes, TemplateConfig
from ethernity_cloud_sdk_py.commands.config import Config, config
from ethernity_cloud_sdk_py.commands import execution, pox_check
from ethernity_cloud_sdk_py.commands.cli_env import env_str, env_bool, non_interactive, die, resolve
from ethernity_cloud_sdk_py.commands.pynithy.run.image_registry import ImageRegistry

config = Config(Path(".config.json").resolve())
config.load()


# For accessing package resources
try:
    from importlib.resources import path as resources_path
except ImportError:
    # For Python versions < 3.7
    from importlib_resources import path as resources_path  # type: ignore

config = None

def initialize_config(file_path):
    """
    Initialize the global config variable with the specified file path.

    Args:
        file_path (str): Path to the configuration file.
    """
    global config
    config = Config(file_path)
    config.load()
    #print("Configuration loaded:", config.config)

# The project name is the securelock's image name, and <name>-unsafe on an
# -unsafe network. ECImageRegistryV3 takes 1 to 128 of [0-9A-Za-z._-], so a
# project name is at most 121 of them; spaces are written as '_'. It also
# begins the securelock's session name, <name>_SECURELOCK_V3_..., which the
# SessionRegistry refuses when "_SECURELOCK_" occurs in it twice, so a project
# name does not contain "SECURELOCK".
PROJECT_NAME_RULE = re.compile(r"(?!.*SECURELOCK)[0-9A-Za-z._-]{1,121}")
PROJECT_NAME_HELP = ("A project name is 1 to 121 letters, digits, '.', '-' or '_' (a space becomes '_'), "
                     "and does not contain SECURELOCK.")


def get_project_name():
    """
    Project name: ECLD_PROJECT_NAME, else prompt (required either way).
    """
    env_name = env_str("ECLD_PROJECT_NAME")
    if env_name:
        print(f"Project name (from ECLD_PROJECT_NAME): {env_name}")
        if not PROJECT_NAME_RULE.fullmatch(env_name.replace(" ", "_")):
            die(f"ECLD_PROJECT_NAME {env_name!r}: {PROJECT_NAME_HELP}")
        return env_name
    if non_interactive():
        die("ECLD_PROJECT_NAME is required in non-interactive mode.")
    while True:
        project_name = input("Choose a name for your project: ").strip()
        if not project_name:
            print("Project name cannot be blank. Please enter a valid name.")
        elif not PROJECT_NAME_RULE.fullmatch(project_name.replace(" ", "_")):
            print(f"{PROJECT_NAME_HELP} Please enter a valid name.")
        else:
            print(f"You have chosen the project name: {project_name}")
            return project_name


def prompt_options(message, options, default_option, env_name=None):
    """
    Prompt the user to select an option. An env var (RFC §9) or non-interactive
    mode short-circuits the prompt; env values match options case-insensitively.
    """
    if env_name:
        env_value = env_str(env_name)
        if env_value is not None:
            for option in options:
                if option.lower() == env_value.lower():
                    print(f"{message} [{env_name} -> {option}]")
                    return option
            die(f"{env_name}={env_value!r} is not one of: {', '.join(options)}")
    if non_interactive():
        print(f"{message} [non-interactive -> {default_option}]")
        return default_option
    while True:
        display_options(options)
        reply = input(message).strip()
        if not reply:
            print(f"No option selected. Defaulting to {default_option}.")
            return default_option
        elif reply.isdigit() and 1 <= int(reply) <= len(options):
            return options[int(reply) - 1]
        else:
            print(f"Invalid option '{reply}'. Please select a valid number.")

def display_options(options):
    """
    Display the list of options to the user.
    """
    for idx, option in enumerate(options, start=1):
        print(f"{idx}. {option}")



def configure_esr():
    """Opt-in Enclave State Registry step (ESR RFC §8). Skippable; defaults to
    disabled, so existing projects and plain runs are completely unaffected.

    Env equivalents: ECLD_ESR_ENABLE, ECLD_ESR_CONTRACT.
    """
    esr = config.read_esr()

    enable_env = env_str("ECLD_ESR_ENABLE")
    if enable_env is not None:
        enabled = enable_env.strip().lower() in ("1", "true", "yes", "y", "on")
        print(f"Enable Enclave State Registry? [ECLD_ESR_ENABLE -> {'yes' if enabled else 'no'}]")
    elif non_interactive():
        enabled = False
    else:
        answer = prompt_options(
            "Enable Enclave State Registry (persistent on-chain state)? (default is no): ",
            ["yes", "no"],
            "no",
        )
        enabled = answer == "yes"

    if not enabled:
        # Keep whatever was stored (re-running init must not silently disable a
        # previously configured ESR unless explicitly asked to).
        if enable_env is not None and not enabled:
            esr["enabled"] = False
            config.write_esr(esr)
        return

    address = env_str("ECLD_ESR_CONTRACT")
    if address is None:
        # The SDK ships the canonical registry per network, and ecld-build
        # already falls back to it, so asking here only invites a wrong answer
        # on a network we know the address for. Ask (or fail) only where the
        # ESR is not deployed yet.
        canonical = (
            BlockchainNetworks.get_esr_contract_address(
                config.read("BLOCKCHAIN_NETWORK") or ""
            )
            or ""
        ).strip()
        if canonical:
            address = canonical
            print(f"ESR registry contract address: {address} (shipped with the SDK)")
        elif non_interactive():
            die("ESR enabled but no contract address. Set ECLD_ESR_CONTRACT=0x...")
        else:
            while True:
                address = input("ESR registry contract address (0x...): ").strip()
                if re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
                    break
                print("Not a valid address. Enter a 0x-prefixed 40-hex-char address.")
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", address):
        die(f"ECLD_ESR_CONTRACT={address!r} is not a valid address.")

    esr["enabled"] = True
    esr["contract_address"] = address
    config.write_esr(esr)
    print(f"ESR enabled: contract {address}")
    print("A request pays the chain fee of the state commits and new keys it declares in its escrow "
          "(the execution's esr.expectedCommits and esr.expectedNewKeys).")
    print("The registry address will be baked into the enclave image at ecld-build.")


# The ecld-init prompt of each execution key that is asked for interactively;
# the other keys come from their ECLD_EXEC_* variable or keep their value.
EXECUTION_PROMPTS = (
    ("durationHours", "Order duration in hours (1-65535)"),
    ("session.expectedInputs", "Inputs the dApp expects to send per session (1-256)"),
    ("session.keepOpen", "Keep the session open until the dApp closes it? (true/false)"),
    ("session.renew", "Renew the session on another node when it expires with inputs pending? (true/false)"),
    ("session.maxRenewals", "Renewals allowed (>= 1 when renewing)"),
    ("esr.expectedCommits", "State commits the dApp makes per order (0-256)"),
    ("esr.expectedNewKeys", "Of those commits, the first commits of a state key (0 to the commits)"),
)


def _prompt_execution_value(block, dotted, question):
    """One execution value asked interactively; an empty reply keeps the
    block's value. The reply is parsed as an EXEC_* string is."""
    current = block
    for part in dotted.split("."):
        current = current[part]
    shown = ("true" if current else "false") if isinstance(current, bool) else str(current)
    reply = input(f"{question} (default is {shown}): ").strip()
    if reply == "":
        return
    target = block
    parts = dotted.split(".")
    for part in parts[:-1]:
        target = target[part]
    target[parts[-1]] = execution.parse_value(dotted, reply)


def configure_execution():
    """The execution step: writes a complete EXECUTION block (every key of
    pox-smart-contract-litvm spec/execution-spec.json) to .config.json.

    Each key takes its ECLD_EXEC_* variable when set (ECLD_EXEC_MODE,
    ECLD_EXEC_DURATION_HOURS, ... the EXEC_* names of execution.ENV_KEYS with
    the ECLD_ prefix), else, interactively, the answer to its prompt, else the
    value already stored, else the default. The session keys are asked only in
    mode "session" and the esr keys only with ESR enabled; a stored
    block or a value outside the schema, or an ECLD_EXEC_* variable that is
    not one of these, ends the run with its message (execution.check_env).
    """
    block = config.read_execution()
    if not isinstance(block, dict):
        die("execution must be an object")
    try:
        execution.check_env(os.environ, "ECLD_")
    except execution.ExecutionError as e:
        die(str(e))
    esr_enabled = bool(config.read_esr().get("enabled"))
    env = {env_key: env_str("ECLD_" + env_key) for env_key, _ in execution.ENV_KEYS}
    from_env = {dotted for env_key, dotted in execution.ENV_KEYS if env[env_key] is not None}
    for env_key, dotted in execution.ENV_KEYS:
        if env[env_key] is not None:
            print(f"{dotted} [ECLD_{env_key} -> {env[env_key]}]")
    for key in ("session", "esr"):
        if not isinstance(block[key], dict):
            die(f"execution.{key} must be an object")
    for key, value in execution.from_env(env).items():
        if isinstance(value, dict):
            block[key].update(value)
        else:
            block[key] = value

    if not non_interactive():
        print()
        if "mode" not in from_env:
            block["mode"] = prompt_options(
                f"How does the dApp run its orders? (default is {block['mode']}): ",
                ["task", "session"],
                block["mode"],
            )
        for dotted, question in EXECUTION_PROMPTS:
            if dotted in from_env:
                continue
            if dotted.startswith("session.") and block["mode"] != "session":
                continue
            if dotted == "session.maxRenewals" and not block["session"]["renew"]:
                continue
            if dotted.startswith("esr.") and not esr_enabled:
                continue
            if dotted == "esr.expectedNewKeys" and block["esr"]["expectedCommits"] == 0:
                continue
            _prompt_execution_value(block, dotted, question)

    try:
        block = execution.validate(block)
    except execution.ExecutionError as e:
        die(str(e))
    config.write_execution(block)
    relays = execution.relays_per_hour(block)
    print(f"Execution: mode {block['mode']}, {block['durationHours']} h, parallelism {block['parallelism']}, "
          f"{relays} relays/hour expected; ecld-run --help lists the flags that override it per run.")


def copy_template_files(template_dir, dest_dir):
    """Copies each file under `template_dir` to the same path under
    `dest_dir` where no file stands there; a file that stands is kept as it
    is. Answers (written, kept): the paths below `dest_dir`, in order."""
    written, kept = [], []
    template_dir = Path(template_dir)
    for root, dirs, files in os.walk(template_dir):
        dirs[:] = sorted(name for name in dirs if name != "__pycache__")
        for name in sorted(files):
            source = Path(root) / name
            relative = source.relative_to(template_dir)
            target = Path(dest_dir) / relative
            if target.exists():
                kept.append(relative.as_posix())
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
            written.append(relative.as_posix())
    return written, kept


def print_intro():
    intro = """
    ╔───────────────────────────────────────────────────────────────────────────────────────────────────────────────╗
    │                                                                                                               │
    │        .... -+++++++. ....                                                                                    │
    │     -++++++++-     .++++++++.      _____ _   _                     _ _             ____ _                 _   │
    │   .++-     ..    .++-     .++-    | ____| |_| |__   ___ _ __ _ __ (_) |_ _   _    / ___| | ___  _   _  __| |  │
    │  --++----      .++-         ...   |  _| | __| '_ \\ / _ \\ '__| '_ \\| | __| | | |  | |   | |/ _ \\| | | |/ _` |  │
    │  --++----    .++-.          ...   | |___| |_| | | |  __/ |  | | | | | |_| |_| |  | |___| | (_) | |_| | (_| |  │
    │   .++-     .+++.    .     .--.    |_____|\\__|_| |_|\\___|_|  |_| |_|_|\\__|\\__, |   \\____|_|\\___/ \\__,_|\\__,_|  │
    │     -++++++++.    .---------.                                            |___/                                │
    │        .... .-------. ....                                                                                    │
    │                                                                                                               │
    ╚───────────────────────────────────────────────────────────────────────────────────────────────────────────────╝
                                          Welcome to the Ethernity Cloud SDK

       The Ethernity Cloud SDK is a comprehensive toolkit designed to facilitate the development and management of
      decentralized applications (dApps) and serverless binaries on the Ethernity Cloud ecosystem. Geared towards
      developers proficient in Python or Node.js, this toolkit aims to help you effectively harness the key features
      of the ecosystem, such as data security, decentralized processing, and blockchain-driven transparency and
      trustless model for real-time data processing.
    """
    try:
        print(intro)
    except UnicodeEncodeError:
        # Piped/redirected stdout on Windows defaults to cp1252, which cannot
        # encode the box-drawing banner — exactly the unattended/CI condition.
        # The banner is cosmetic; never let it kill an init run.
        print("Welcome to the Ethernity Cloud SDK")


def main():
    initialize_config('.config.json')
    print_intro()
    project_name = get_project_name()

    config.write("PROJECT_NAME", project_name.replace(" ", "_"))

    # Step 2: Extract Display Options from the Dictionary Keys
    display_options_list = BlockchainNetworks.get_display_options()

    # Define the default display option
    default_display_option = "Bloxberg Testnet"

    prompt_message = (
        "On which Blockchain network do you want to have the dApp deployed up, as a starting point? "
        f"(default is '{default_display_option}'): "
    )

    # ECLD_BLOCKCHAIN_NETWORK accepts either the enum name (BLOXBERG_TESTNET)
    # or the display name ("Bloxberg Testnet"). Every network of the table is
    # offered, those without contracts too: ecld-build refuses them
    # (pox_check). A name of no network of the table, a mainnet's among them,
    # ends init with the 1.x package that serves it.
    env_network = env_str("ECLD_BLOCKCHAIN_NETWORK")
    if env_network:
        member = next((m for m in BlockchainNetworks if env_network.lower() in (m.name.lower(), m.display_name.lower())),
                      None)
        if member is None:
            die(pox_check.unknown_network(env_network))
        os.environ["ECLD_BLOCKCHAIN_NETWORK"] = member.display_name

    selected_display_option = prompt_options(
        prompt_message,
        display_options_list,
        default_display_option,
        env_name="ECLD_BLOCKCHAIN_NETWORK",
    )


    BLOCKCHAIN_ID = BlockchainNetworks.get_enum_name(selected_display_option)


    BLOCKCHAIN_CONFIG = BlockchainNetworks.get_network_details(selected_display_option)

    config.write("BLOCKCHAIN_NETWORK", BLOCKCHAIN_ID)
    print()

    if BLOCKCHAIN_CONFIG.is_unsafe:
        sibling = BLOCKCHAIN_CONFIG.cas_variant.display_name
        print(f"{BLOCKCHAIN_CONFIG.display_name} runs your dApp WITHOUT a CAS, on the chain of {sibling},")
        print("for SGX platforms the CAS cannot attest (EPID-only, SGX1). Its enclaves are debug-signed and")
        print("sign their own certificates from their measurement: a result proves which image ran, not that")
        print(f"an enclave ran it. The securelock is registered as <project>-unsafe; choose {sibling} for")
        print("a CAS-attested run.")
        print()

    print(
        f"Checking if the project named {BLOCKCHAIN_CONFIG.securelock_name(project_name)} is available on the {BLOCKCHAIN_CONFIG.display_name} network and ownership..."
    )


    dapp_types_options = [dAppType.value for dAppType in dAppTypes]
    default_dApp_type = "Pynithy"

    dApp_prompt_message = (
        "Select the type of code to be run during the compute layer "
        f"(default is {default_dApp_type}): "
    )

    selected_dApp_type = prompt_options(
        dApp_prompt_message,
        dapp_types_options,
        default_dApp_type,
        env_name="ECLD_DAPP_TYPE",
    )

    TEMPLATE_CONFIG = BLOCKCHAIN_CONFIG.template_image.get(selected_dApp_type)

    # Step 7: Handle Docker Variables Based on dApp Type
    docker_repo_url = docker_login = docker_password = base_image_tag = None
    if selected_dApp_type == dAppTypes.CUSTOM.value:

        # Prompt for Base Image Tag
        trusted_zone_image = input("Enter the trusted zone image name: ").strip()
        while not base_image_tag:
            print("Trusted zone image name cannot be empty.")
            trusted_zone_image = input("Enter the trusted zone inmage name: ").strip()

        # Prompt for Docker Repository URL with validation
        while True:
            docker_repo_url = input("Enter Docker repository URL: ").strip()
            if is_valid_url(docker_repo_url):
                break
            else:
                print("Invalid URL format. Please enter a valid Docker repository URL (e.g., https://repo.url).")
        
        # Prompt for Base Image Tag
        base_image_tag = input("Enter the image tag: ").strip()
        while not base_image_tag:
            print("Base image tag cannot be empty.")
            base_image_tag = input("Enter the image tag: ").strip()
        
        # Prompt for Docker Login (username)
        docker_login = input("Enter Docker Login (username): ").strip()
        while not docker_login:
            print("Docker Login cannot be empty.")
            docker_login = input("Enter Docker Login (username): ").strip()
        
        # Docker password: ECLD_DOCKER_PASSWORD, else prompt securely.
        docker_password = env_str("ECLD_DOCKER_PASSWORD")
        if docker_password is None:
            if non_interactive():
                die("Custom dApp type needs ECLD_DOCKER_PASSWORD in non-interactive mode.")
            docker_password = getpass.getpass("Enter Docker Password: ").strip()
            while not docker_password:
                print("Docker Password cannot be empty.")
                docker_password = getpass.getpass("Enter Docker Password: ").strip()

        config.write("TRUSTED_ZONE_IMAGE", trusted_zone_image)
        config.write("BASE_IMAGE_TAG", base_image_tag)
        config.write("DOCKER_REPO_URL", docker_repo_url)
        config.write("DOCKER_LOGIN", docker_login)
        config.write("DOCKER_PASSWORD", docker_password)

    config.write("DAPP_TYPE", selected_dApp_type)

    print()
    # Where ecld-publish adds the image. An empty IPFS_ENDPOINT means the
    # publish runs its own IPFS node in docker; a Kubo RPC API URL means that
    # node, with IPFS_TOKEN sent verbatim as the Authorization header when the
    # API requires one. ECLD_IPFS_ENDPOINT / ECLD_IPFS_TOKEN set both unattended.
    custom_url = ipfs_token = None
    if env_str("ECLD_IPFS_ENDPOINT"):
        custom_url = env_str("ECLD_IPFS_ENDPOINT")
        ipfs_token = env_str("ECLD_IPFS_TOKEN")
        print(f"IPFS API (from ECLD_IPFS_ENDPOINT): {custom_url}")
    else:
        own_node, own_api = "the publish's own IPFS node in docker (default)", "an IPFS API of your own"
        ipfs_service = prompt_options(
            "Where should ecld-publish add the enclave image? (default is the publish's own IPFS node): ",
            [own_node, own_api],
            own_node,
        )

        if ipfs_service == own_api:
            custom_url = input(
                "Enter the Kubo RPC API URL of your own node (e.g. http://127.0.0.1:5001): "
            ).strip()
            ipfs_token = input(
                "Enter the Authorization header value if that API requires one (empty for your own node): "
            ).strip()
        else:
            custom_url = ""

    os.makedirs("src/serverless", exist_ok=True)

    print()
    app_template_options = ["yes", "no"]
    use_app_template = prompt_options(
        "Do you want a 'Hello World' app template as a starting point? (default is yes): ",
        app_template_options,
        "yes",
        env_name="ECLD_APP_TEMPLATE",
    )

    if use_app_template == "yes":
        print("Bringing Cli/Backend templates...")
        package_name = "ethernity_cloud_sdk_py"
        with resources_path(f"{package_name}.templates", "src") as src_path:
            written, kept = copy_template_files(src_path, Path.cwd() / "src")
        for path in written:
            print(f"  src/{path} written")
        for path in kept:
            print(f"  src/{path} kept: the file stands, init leaves it as it is")
    else:
        print(
            "Define backend functions in src/serverless to be available for cli interaction."
        )

    config.write("IPFS_ENDPOINT", custom_url)
    config.write("IPFS_TOKEN", ipfs_token or "")
    # A VERSION that stands is kept: it names the securelock's session, and
    # a version made again would register another body under a name the
    # running image holds.
    version = config.read("VERSION")
    if version is None:
        config.write("VERSION", 0)
    else:
        print(f"VERSION {version} kept: ecld-build counts on from it")

    configure_esr()
    configure_execution()

    print()
    print(
        """=================================================================================================================

The customize the backend edit serverless/backend.py with your desired functions.
Please skip this step if you only want to run the helloworld example.

Now you are ready to build!
To start the build process run:

    ecld-build
        """
    )