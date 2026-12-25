import os
import sys
import time
import getpass
import warnings
from dotenv import load_dotenv
warnings.filterwarnings("ignore")


from ethernity_cloud_runner_py.runner import EthernityCloudRunner
from ethernity_cloud_sdk_py.commands import execution
from ethernity_cloud_sdk_py.commands.private_key import PrivateKeyManager
from ethernity_cloud_sdk_py.commands.run import ipfs_api_url, nothing_sent, quoted_bid

code = "hello('World!')"

# The refusal of a task whose environment names no IPFS API.
NO_IPFS_API = ("IPFS_API is not set: a task's files go to an IPFS API you name. Set IPFS_API in src/.env to a "
               "Kubo RPC API URL, e.g. http://127.0.0.1:5001, and IPFS_TOKEN where it takes writes with a token. "
               "Nothing was sent.")


def print_progress(runner):
    """Prints each new progress phase of the run until it ends, each line
    written as it is printed."""
    seen = None
    while runner.is_running():
        state = runner.get_state()
        if state["progress"] != seen:
            seen = state["progress"]
            print(f"[{seen}] {state['status']}", flush=True)
        time.sleep(0.5)


def execute_task(code) -> None:

    load_dotenv(override=True)

    # The Kubo RPC API the task's files go to (/api/v0 is appended when the
    # URL does not end in it) and the token sent verbatim as its
    # Authorization header where the API takes writes with one.
    ipfs_api = (os.getenv("IPFS_API") or "").strip()
    if not ipfs_api:
        sys.exit(NO_IPFS_API)
    ENC_PRIVATE_KEY = os.getenv("ENC_PRIVATE_KEY")
    if not ENC_PRIVATE_KEY:
        sys.exit("src/.env holds no ENC_PRIVATE_KEY: run ecld-publish with ECLD_KEY_PASSWORD set, which stores "
                 "the key encrypted. Nothing was sent.")

    while True:
        try:
            PASSWORD = getpass.getpass("Enter your private key password:")
            pkm = PrivateKeyManager(PASSWORD)
            PRIVATE_KEY = pkm.decrypt_private_key(ENC_PRIVATE_KEY)
            break
        except Exception as e:
            print("Incorrect password. Please try again.")
            continue

    runner = EthernityCloudRunner(os.getenv("NETWORK_NAME"),os.getenv("NETWORK_TYPE"))
    runner.set_log_level("INFO")
    runner.set_private_key(PRIVATE_KEY)
    runner.set_storage_ipfs(ipfs_api_url(ipfs_api), os.getenv("IPFS_TOKEN") or "")
    runner.connect()

    # The execution object: the EXEC_* variables ecld-publish exported to
    # src/.env from .config.json's EXECUTION block (pox-smart-contract-litvm
    # spec/execution-spec.json), parsed and checked; an unset variable takes its
    # default, and an EXEC_* variable that is not one of execution.ENV_KEYS
    # is refused. It is passed nested beside the flat resources.
    execution_config = execution.validate(execution.from_env(os.environ))

    resources = {
        "cpu": 1,
        "memory": 1,
        "storage": 10,
        "bandwidth": 1,
        "execution": execution_config,
    }

    trustedzone_enclave = os.getenv("TRUSTED_ZONE_IMAGE")
    securelock_enclave = os.getenv("PROJECT_NAME")
    # runner.run()'s version argument is the protocol version "v3", the key
    # the image registry records an image's latest version under
    # (getLatestImageVersionPublicKey(name, "v3")), not the project's VERSION.
    securelock_protocol_version = "v3"

    # The bid: the price the runner's quote_task reads and the execution's
    # headroomPercent of it, printed with the escrow before the request.
    try:
        resources["max_price_per_cu_hour_wei"] = quoted_bid(
            runner, resources, securelock_enclave, trustedzone_enclave, sys.stdout)
    except RuntimeError as e:
        sys.exit(nothing_sent(e))

    runner.run(
        resources,
        securelock_enclave,
        securelock_protocol_version,
        code,
        "",
        trustedzone_enclave
    )

    print_progress(runner)

    state = runner.get_state()

    if state['status'] == "ERROR":
        print(f"Error: {state['last_error']}")
        # A task the enclave reported with a non-zero task code keeps its
        # result: the value is the enclave's error report.
        result = runner.get_result()
        if result:
            print(result['value'])
        print(f"Processed Events: {state['processed_events']}, Remaining Events: {state['remaining_events']}")

    elif state['status'] == "SUCCESS":
        result = runner.get_result()
        print(result['value'])

if __name__ == "__main__":
    execute_task(code)
