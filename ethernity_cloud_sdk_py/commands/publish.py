import os
import sys
import subprocess
import getpass
from dotenv import load_dotenv
from pathlib import Path
from ethernity_cloud_sdk_py.commands.config import Config, config
from ethernity_cloud_sdk_py.commands import execution, pox_check
from ethernity_cloud_sdk_py.commands.cli_env import die
from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from ethernity_cloud_sdk_py.commands.private_key import PrivateKeyManager
from ethernity_cloud_sdk_py.commands.pynithy.run.image_registry import ImageRegistry
from ethernity_cloud_sdk_py.commands.spinner import Spinner

config = Config(Path(".config.json").resolve())
config.load()

image_registry = ImageRegistry()

envfile = Path("src/.env").resolve()

# For accessing package resources
try:
    from importlib.resources import path as resources_path
except ImportError:
    # For Python versions < 3.7
    from importlib_resources import path as resources_path  # type: ignore



def non_interactive():
    """
    True when the SDK should not block on interactive input(). Enabled by
    ECLD_NON_INTERACTIVE / ECLD_ASSUME_YES, or when stdin is not a TTY (CI/CD).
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

            
def write_env(key, value, env_file=envfile):
    """
    Write or update key-value pairs in a .env file in the current working directory.
    A line whose variable carries the execution prefix (execution.ENV_PREFIX) and
    is not one of execution.ENV_KEYS is dropped, so the file's execution variables
    are exactly those the template reads.
    """
    env_path = os.path.join(current_dir, env_file)
    execution_keys = {env_key for env_key, _ in execution.ENV_KEYS}
    if not os.path.exists(env_path):
        with open(env_path, "w") as f:
            f.write(f"{key}={value}\n")
    else:
        replaced = False
        with open(env_path, "r") as f:
            lines = f.readlines()
        with open(env_path, "w") as f:
            for line in lines:
                name = line.split("=", 1)[0].strip()
                if line.startswith(f"{key}="):
                    f.write(f"{key}={value}\n")
                    replaced = True
                elif name.startswith(execution.ENV_PREFIX) and name not in execution_keys:
                    continue
                else:
                    f.write(line)
            if not replaced:
                f.write(f"{key}={value}\n")

def main():
    global current_dir
    # Set current directory
    current_dir = os.getcwd()

    # The network is checked before anything else (pox_check): a refused
    # network ends the publish before a key is asked for or read.
    pox_check.require(config.read("BLOCKCHAIN_NETWORK"), config.read_esr().get("enabled"))

    PROJECT_NAME = config.read("PROJECT_NAME")
    BLOCKCHAIN_NETWORK = config.read("BLOCKCHAIN_NETWORK")
    # The runner's network for the member (RUNNER_NETWORKS), which the dApp's
    # runtime builds its runner from: BLOXBERG_TESTNET_UNSAFE is the runner's
    # BLOXBERG TESTNET_UNSAFE, which runs only -unsafe trustedzones.
    NETWORK_CONFIG = BlockchainNetworks.get_details_by_enum_name(BLOCKCHAIN_NETWORK)
    NETWORK_NAME, NETWORK_TYPE = NETWORK_CONFIG.runner_network
    ENC_PRIVATE_KEY = config.read("ENC_PRIVATE_KEY")
    DEVELOPER_FEE = config.read("DEVELOPER_FEE")
    DAPP_TYPE = config.read("DAPP_TYPE")
    VERSION = config.read("VERSION")
    WALLET_ADDRESS = config.read("WALLET_ADDRESS")
    IPFS_HASH = config.read("IPFS_HASH")

    # The EXECUTION block is exported to src/.env after the publish; a block
    # outside the schema ends the run here, before anything reaches the chain.
    try:
        execution.validate(config.read_execution())
    except execution.ExecutionError as e:
        die(str(e))

    spinner = Spinner()

    # Unattended key path (RFC §9): ECLD_PRIVATE_KEY supersedes every prompt.
    # With ECLD_KEY_PASSWORD also set, the key is additionally stored encrypted
    # in .config.json so later interactive runs work without the env var.
    ECLD_PRIVATE_KEY = os.environ.get("ECLD_PRIVATE_KEY", "").strip()
    ECLD_KEY_PASSWORD = os.environ.get("ECLD_KEY_PASSWORD", "")

    if ECLD_PRIVATE_KEY:
        PRIVATE_KEY = ECLD_PRIVATE_KEY
        try:
            image_registry.set_private_key(str(PRIVATE_KEY))
        except Exception as e:
            print(f"ERROR: ECLD_PRIVATE_KEY is not a usable private key: {e}")
            exit(2)
        pkm = PrivateKeyManager(ECLD_KEY_PASSWORD)
        WALLET_ADDRESS = pkm.extract_address_from_private_key(PRIVATE_KEY)
        config.write("WALLET_ADDRESS", WALLET_ADDRESS)
        if ECLD_KEY_PASSWORD:
            config.write("ENC_PRIVATE_KEY", pkm.encrypt_private_key(PRIVATE_KEY))
    elif not ENC_PRIVATE_KEY or not WALLET_ADDRESS:
        if non_interactive():
            print("ERROR: no wallet configured and no TTY to prompt on.")
            print("       Set ECLD_PRIVATE_KEY (optionally ECLD_KEY_PASSWORD) for unattended publish.")
            exit(2)
        has_wallet = prompt(
            "Do you have an existing wallet?", default_value="yes"
        ).lower()

        if has_wallet != "yes":
            print("Without a wallet, you will not be able to publish.")
            print(
                "Please refer to Blockchain Wallets Documentation (https://docs.ethernity.cloud/ethernity-node/prerequisites-ethernity-node/blockchain-wallets)."
            )
            exit(1)

        while True:
            PRIVATE_KEY = prompt("Enter your private key:")
            try:
                image_registry.set_private_key(str(PRIVATE_KEY))
                break
            except Exception as e:
                print(f"Unable to load private key: {e}")
                continue

        PASSWORD = getpass.getpass("Set a password for your private key:")

        pkm = PrivateKeyManager(PASSWORD)
        ENC_PRIVATE_KEY = pkm.encrypt_private_key(PRIVATE_KEY)
        config.write("ENC_PRIVATE_KEY", ENC_PRIVATE_KEY)
        WALLET_ADDRESS = pkm.extract_address_from_private_key(PRIVATE_KEY)
        config.write("WALLET_ADDRESS", WALLET_ADDRESS)
        print()
    else:
        if ECLD_KEY_PASSWORD:
            try:
                pkm = PrivateKeyManager(ECLD_KEY_PASSWORD)
                PRIVATE_KEY = pkm.decrypt_private_key(config.read("ENC_PRIVATE_KEY"))
            except Exception:
                print("ERROR: ECLD_KEY_PASSWORD does not decrypt the stored key.")
                exit(2)
        elif non_interactive():
            print("ERROR: stored key is encrypted and no TTY to prompt on.")
            print("       Set ECLD_KEY_PASSWORD (or ECLD_PRIVATE_KEY) for unattended publish.")
            exit(2)
        else:
            while True:
                try:
                    PASSWORD = getpass.getpass("Enter your private key password:")
                    ENC_PRIVATE_KEY = config.read("ENC_PRIVATE_KEY")
                    pkm = PrivateKeyManager(PASSWORD)
                    PRIVATE_KEY = pkm.decrypt_private_key(ENC_PRIVATE_KEY)
                    break
                except Exception as e:
                    print("Incorrect password. Please try again.")
                    continue

    image_registry.set_private_key(PRIVATE_KEY)


    
    print("\n\u276f\u276f Initializing")

    if image_registry == None:
        print(
            "\u2718 Unable to initialize blockchain network."
        )
        exit(1)

    try:
        result = spinner.spin_till_done("Checking gas balance", image_registry.check_balance)
    except Exception as e:
        print(f"\t\u2714  Error checking gas balance: {e}")
        exit(1)

    if float(result) < 0.001:
        print("\t\u2718  Insufficient gas. Please make sure you have enough gas to deploy the service.")
        if BLOCKCHAIN_NETWORK=="Bloxberg_Testnet" or BLOCKCHAIN_NETWORK=="Bloxberg_Mainnet":
            print ("""
        Please use the faucet here to fill your wallet with BERGs:
                                    
        https://faucet.bloxberg.org
""")
        if BLOCKCHAIN_NETWORK=="Polygon_Amoy" or BLOCKCHAIN_NETWORK=="Polygon_Mainnet":
            print ("""
        Please fill the wallet with at least 0.001 POL.

        On Polygon Amoy testnet, get free POL here:
        https://faucet.polygon.technology  (select Amoy)
""")
        exit(1)

    # On an EIP-1559 network the fee per gas is checked against its ceiling
    # (commands/fees.py) here, before the session is posted, anything is
    # pinned or a transaction is sent; each send checks it again, at the base
    # fee of the block that is the latest then. The spinner prints the refusal.
    if NETWORK_CONFIG.is_eip1559 and not spinner.spin_till_done(
            "Checking the fee per gas", image_registry.check_fee_per_gas):
        exit(1)

    if not spinner.spin_till_done("Checking enclave ownership", image_registry.check_image_permissions):
        print("\t\u2714 Enclave ownership verification failed.")
        print()
        print(
            "\tPlease ensure the assigned wallet is the owner of the enclave image with the current version"
        )
        exit(1)

    if IPFS_HASH != "":
        #print(f"# Checking if IPFS hash '{IPFS_HASH}' exists...")
        try:

            IMAGE_DETAILS = image_registry.get_image_details(IPFS_HASH)
            REGISTRY_ENCLAVE_HASH  = IMAGE_DETAILS.ipfs_hash
            REGISTRY_PUBLIC_KEY = IMAGE_DETAILS.public_key
            REGISTRY_DOCKER_COMPOSE_HASH = IMAGE_DETAILS.docker_compose_hash

            #print(REGISTRY_ENCLAVE_HASH, REGISTRY_PUBLIC_KEY, REGISTRY_DOCKER_COMPOSE_HASH)
            # An image is published once its certificate is on chain. A
            # two-step registry records it before the certificate exists, so
            # a record without one is a publish that stopped part-way, which
            # running ecld-publish again completes.
            if REGISTRY_ENCLAVE_HASH != "" and REGISTRY_PUBLIC_KEY:
                #print(f"IPFS hash '{IPFS_HASH}' exists.")
                #print(f"Registry Enclave Hash: {REGISTRY_ENCLAVE_HASH}")
                #print(f"Registry Public Key: {REGISTRY_PUBLIC_KEY}")
                #print(f"Registry Docker Composer Hash: {REGISTRY_DOCKER_COMPOSE_HASH}")
                #print()
                print(f"\t\033[91m\u2718\033[0m  The enclave is already published\n\n\t   If you have made modifications to the backend, you should run ecld-build\n")
                options = ["Y", "yes", "no", "n"]

                build = prompt_options(
                    f"\t\tDo you want to run `ecld-build` right now? [Y/n]:",
                    options,
                    "y",
                )


                if (build.lower() == "y" or build == "yes"):
                    print()
                    try:
                        subprocess.run(["ecld-build"], check=True)
                    except subprocess.CalledProcessError:
                        print("Error building the enclave image.")
                        exit(1)
                else:
                    print("\u276f\u276f Exiting...")
                    exit(1)
                
        except Exception as e:
            print(f"Error checking image: {e}")
            exit(1)

    if DAPP_TYPE == "Nodenithy":
        print("Adding prerequisites for Nodenithy...")
        run_script_path = Path(__file__).resolve().parent / "nodenithy" / "run.py"
        try:
            subprocess.run(["python", str(run_script_path)], check=True)
        except subprocess.CalledProcessError:
            print("Error running the Nodenithy run script.")
            exit(1)

    elif DAPP_TYPE == "Pynithy":
        import ethernity_cloud_sdk_py.commands.pynithy.publish as publishScript

        try:
            publishScript.main(PRIVATE_KEY)
            print("")
        except Exception as e:
            print(f"Error running the publish script: {e}")
            exit(1)

        options = ["y", "n", "yes", "no"]
        export = prompt_options(
            f"\t\tDo you want to export the runtime variables to '{envfile}'? [Y/n]:",
            options,
            "y",
        )


        if export.lower() == 'y' or export.lower() == 'yes':
            options = ["y", "n", "yes", "no"]
            private_key = prompt_options(
                "\t\tDo you want to save the private key encrypted? [Y/n]: ",
                options,
                "y",
            )
        else:
            exit(0)

        # The securelock the dApp's runtime runs (templates/src/ethernity_task.py
        # reads it as PROJECT_NAME): the name it was registered under here.
        write_env("PROJECT_NAME", NETWORK_CONFIG.securelock_name(PROJECT_NAME))
        write_env("VERSION", VERSION)
        write_env("NETWORK_NAME", NETWORK_NAME)
        write_env("NETWORK_TYPE", NETWORK_TYPE)
        write_env("TRUSTED_ZONE_IMAGE", config.read("TRUSTED_ZONE_IMAGE"))
        # The EXECUTION block of .config.json as the EXEC_* variables
        # templates/src/ethernity_task.py reads (execution.ENV_KEYS); write_env
        # drops every other EXEC_* line.
        for key, value in execution.to_env(config.read_execution()).items():
            write_env(key, value)

        if private_key == 'y':
            write_env("ENC_PRIVATE_KEY", ENC_PRIVATE_KEY)
        else:
            write_env("PRIVATE_KEY", PRIVATE_KEY)



        print("""
\t\tYour enclave containing the backend funcions was published successfully!
\t\tYou can run the example application like this:

\t\t\tpython src/ethernity_task.py
            """
        )

    else:
        print("Something went wrong")
        exit(1)