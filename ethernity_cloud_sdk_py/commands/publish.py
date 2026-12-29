import os
import re
import sys
import subprocess
import getpass
from dotenv import load_dotenv
from pathlib import Path
from ethernity_cloud_sdk_py.commands.config import Config, config
from web3 import Web3

from ethernity_cloud_sdk_py.commands import cli_env, execution, fees, pox_check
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


# The order of the group of secp256k1: a private key is a scalar from 1 to
# it less 1.
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def key_refusal(name, private_key):
    """None where `private_key` is a private key: 64 hex digits, with or
    without 0x before them, of a secp256k1 scalar from 1 to the group order
    less 1; else the one sentence that refuses it as the value of `name`,
    which names it and the form and holds nothing of the value. No library
    is handed the value to tell it."""
    text = str(private_key)
    digits = text[2:] if text.startswith("0x") else text
    if re.fullmatch(r"[0-9a-fA-F]{64}", digits) and 0 < int(digits, 16) < SECP256K1_N:
        return None
    return (f"{name} is not a private key: 64 hex digits, with or without 0x before them, of a secp256k1 scalar "
            "from 1 to the group order less 1.")


def fee_of(text, maximum):
    """The fee `text` gives: a whole number of one to three digits from 0
    to `maximum`; None for any other text."""
    if not re.fullmatch(r"[0-9]{1,3}", text) or int(text) > maximum:
        return None
    return int(text)


def developer_fee(registry, value):
    """The publisher's fee, in percent of each task's base price, held to the
    image registry's own bound (maximumFee()), which is read first: `value`
    (DEVELOPER_FEE of .config.json) where it is a whole number from 0 to that
    bound; where it is unset or empty, the answer at a terminal (an empty
    answer 0, any other that is no such number asked again), and 0 without a
    terminal (cli_env.non_interactive), said in one line. A value that is
    set and is no such number, and a registry that does not answer, end the
    publish with status 1."""
    try:
        maximum = registry.maximum_fee()
    except Exception as e:
        print(f"\t\u2718  the image registry {registry.image_registry_address} could not be read: {e}")
        exit(1)
    text = "" if value is None else str(value)
    if text != "":
        fee = fee_of(text, maximum)
        if fee is None:
            print(f"\t\u2718  DEVELOPER_FEE is '{text}', no whole number from 0 to {maximum}, the most the image "
                  f"registry {registry.image_registry_address} takes (maximumFee()).")
            exit(1)
        return fee
    if cli_env.non_interactive():
        print("DEVELOPER_FEE is not set and there is no terminal to ask for it: the fee is 0.")
        return 0
    while True:
        answer = input(f"Your fee as the publisher of this image, in % of each task's base price, 0 to {maximum} "
                       f"(default 0): ").strip()
        fee = 0 if answer == "" else fee_of(answer, maximum)
        if fee is not None:
            return fee
        print(f"{answer} is no whole number from 0 to {maximum}.")


def remove_env(key, env_file=envfile):
    """Remove every line of the variable `key` from the .env file, where it
    stands."""
    env_path = os.path.join(current_dir, env_file)
    if not os.path.exists(env_path):
        return
    with open(env_path, "r") as f:
        lines = f.readlines()
    with open(env_path, "w") as f:
        f.writelines(line for line in lines if line.split("=", 1)[0].strip() != key)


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
    # The encrypted key of the wallet the publish signs with, once resolved:
    # the one src/.env holds for the dApp's runtime. None where the
    # configuration holds none of that wallet (ECLD_PRIVATE_KEY without
    # ECLD_KEY_PASSWORD).
    resolved_encrypted_key = None

    if ECLD_PRIVATE_KEY:
        PRIVATE_KEY = ECLD_PRIVATE_KEY
        refused = key_refusal("ECLD_PRIVATE_KEY", PRIVATE_KEY)
        if refused is not None:
            print(f"ERROR: {refused}")
            exit(2)
        image_registry.set_private_key(str(PRIVATE_KEY))
        pkm = PrivateKeyManager(ECLD_KEY_PASSWORD)
        WALLET_ADDRESS = pkm.extract_address_from_private_key(PRIVATE_KEY)
        config.write("WALLET_ADDRESS", WALLET_ADDRESS)
        if ECLD_KEY_PASSWORD:
            resolved_encrypted_key = pkm.encrypt_private_key(PRIVATE_KEY)
            config.write("ENC_PRIVATE_KEY", resolved_encrypted_key)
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
            refused = key_refusal("The key entered", PRIVATE_KEY)
            if refused is None:
                image_registry.set_private_key(str(PRIVATE_KEY))
                break
            print(refused)

        PASSWORD = getpass.getpass("Set a password for your private key:")

        pkm = PrivateKeyManager(PASSWORD)
        resolved_encrypted_key = pkm.encrypt_private_key(PRIVATE_KEY)
        config.write("ENC_PRIVATE_KEY", resolved_encrypted_key)
        WALLET_ADDRESS = pkm.extract_address_from_private_key(PRIVATE_KEY)
        config.write("WALLET_ADDRESS", WALLET_ADDRESS)
        print()
    else:
        resolved_encrypted_key = config.read("ENC_PRIVATE_KEY")
        if ECLD_KEY_PASSWORD:
            try:
                pkm = PrivateKeyManager(ECLD_KEY_PASSWORD)
                PRIVATE_KEY = pkm.decrypt_private_key(resolved_encrypted_key)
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

    # The publisher's fee, held to the registry's maximumFee() before
    # anything is started (no docker, no IPFS node, no send), and kept in
    # .config.json for the next publish, as the JavaScript publish keeps it.
    config.write("DEVELOPER_FEE", developer_fee(image_registry, DEVELOPER_FEE))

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

    # On an EIP-1559 network the fee per gas is checked against its ceiling
    # (commands/fees.py) here, before the session is posted, anything is
    # pinned or a transaction is sent; each send checks it again, at the base
    # fee of the block that is the latest then. The spinner prints the refusal.
    if NETWORK_CONFIG.is_eip1559 and not spinner.spin_till_done(
            "Checking the fee per gas", image_registry.check_fee_per_gas):
        exit(1)

    # The balance covers the publish's gas (fees.PUBLISH_GAS) at the fee
    # ceiling, before anything is sent.
    cost = Web3.from_wei(fees.publish_cost(NETWORK_CONFIG), "ether")
    if result < cost:
        print(f"\t\u2718  Insufficient gas: the wallet {WALLET_ADDRESS} holds {result} of the network's coin, and the "
              f"publish's {fees.PUBLISH_GAS:,} gas at the fee ceiling of "
              f"{Web3.from_wei(fees.fee_ceiling(NETWORK_CONFIG), 'gwei')} gwei costs up to {cost}.")
        exit(1)

    if not spinner.spin_till_done("Checking enclave ownership", image_registry.check_image_permissions):
        print("\t\u2714 Enclave ownership verification failed.")
        print()
        print(
            "\tPlease ensure the assigned wallet is the owner of the enclave image with the current version"
        )
        exit(1)

    # A build published before goes through the publish again: each step
    # that stands on chain is passed over (pynithy/publish.py), and a
    # certified image goes on to its link.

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


        if export.lower() not in ("y", "yes"):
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

        # No plain key is written: the encrypted key of the wallet resolved
        # above, which the template reads, or no key line where the
        # configuration holds none of it; a PRIVATE_KEY line goes.
        remove_env("PRIVATE_KEY")
        if resolved_encrypted_key:
            write_env("ENC_PRIVATE_KEY", resolved_encrypted_key)
        else:
            remove_env("ENC_PRIVATE_KEY")
            print("\t\tsrc/.env holds no key: the configuration holds no encrypted key of this wallet. Publish with "
                  "ECLD_PRIVATE_KEY and ECLD_KEY_PASSWORD to store one.")


        print("""
\t\tYour enclave containing the backend functions was published successfully!
\t\tA task's files go to an IPFS API you name: set IPFS_API in src/.env to a Kubo RPC API URL
\t\t(and IPFS_TOKEN where it takes writes with a token), then run the example application:

\t\t\tpython src/ethernity_task.py
            """
        )

    else:
        print("Something went wrong")
        exit(1)