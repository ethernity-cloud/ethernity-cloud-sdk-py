"""The use of ecld-init, ecld-build and ecld-publish, printed for --help or
-h before the command's module is imported: nothing is read from a chain,
no .config.json is loaded or written and no VERSION is counted on."""

import sys

USAGE = {
    "ecld-init": [
        "Usage: ecld-init",
        "Sets the project up in the current directory and records it in .config.json: its name, its network (a row of",
        "this release's PoX 2.0 networks), its template (Pynithy, Custom), where ecld-publish adds the image (its own",
        "IPFS node, or an IPFS API of yours), the Hello World template in src/, saved state and the order's execution.",
        "Run again, it keeps VERSION and each file of src/ that stands. ECLD_PROJECT_NAME, ECLD_BLOCKCHAIN_NETWORK,",
        "ECLD_DAPP_TYPE, ECLD_IPFS_ENDPOINT, ECLD_ESR_ENABLE and the ECLD_EXEC_* variables give the answers without a",
        "terminal.",
    ],
    "ecld-build": [
        "Usage: ecld-build",
        "Checks the network against its PoX, counts VERSION on and builds the securelock with the network's",
        "trustedzone into the image tree build/registry, recording the build in .config.json.",
    ],
    "ecld-publish": [
        "Usage: ecld-publish",
        "Checks the network, the publisher's fee against the image registry's maximumFee(), the wallet's balance and",
        "the name's owner, then registers the build's image (build/registry), its reward address, its session, its",
        "key set and its certificate on the network. A publish that stopped goes on where it stood when run again.",
        "ECLD_PRIVATE_KEY (and ECLD_KEY_PASSWORD) give the key without a terminal; DEVELOPER_FEE and REWARD_ADDRESS of",
        ".config.json the publisher's fee and where it is paid; on an -unsafe network from a machine without",
        "/dev/sgx_enclave, ECLD_REMOTE_CERT_EXTRACTION=always uses the certificate extraction service without a",
        "question and ECLD_ASSUME_YES (1, true or yes) answers it yes.",
    ],
}


def exit_on_help(command, argv):
    """Prints the use of `command` and ends the process with status 0 where
    `argv` holds --help or -h."""
    if "--help" in argv or "-h" in argv:
        print("\n".join(USAGE[command]))
        sys.exit(0)
