"""ecld-run -- submit a payload to the Ethernity Cloud network and print the result.

The network-side sibling of `ecld-test`: same payload flags (a code string,
--file, --input/--input-text), but instead of executing locally it drives the
real runner (ethernity_cloud_runner_py.EthernityCloudRunner) end to end --
encrypt the payload, place the on-chain DO request, deliver the artefacts to
the bootnode's payload intake, wait for a node to process it, download and
decrypt the result.

Where ecld-test answers "does my CALL work?", ecld-run answers "does it work on
the network, on the enclave I published?" -- it costs gas and needs a funded
key.

Network and enclave come from the project's .config.json (falling back to
.env), exactly as `ecld-publish` wired them:

    BLOCKCHAIN_NETWORK   e.g. "BLOXBERG_TESTNET" -> network name + type
    PROJECT_NAME         the securelock enclave to run
    TRUSTED_ZONE_IMAGE   the trustedzone enclave

The signing key is resolved like ecld-test's caller, but here it must be a real
funded key (it pays for the order):

    1. ECLD_PRIVATE_KEY            -- a plaintext 0x-prefixed key (dev convenience)
    2. ENC_PRIVATE_KEY (.config/.env) -- encrypted; decrypted with ECLD_KEY_PASSWORD
                                     or an interactive prompt

The execution object (commands/execution.py, pox-smart-contract-litvm spec/execution-spec.json)
comes from .config.json's EXECUTION block, the EXEC_* variables of the
environment over it, and the flags over both: --mode, --duration-hours (or
--duration), --parallelism, --max-gflops, --headroom, --expected-inputs,
--keep-open, --renew, --max-renewals, --expected-commits. It is validated
before the runner is constructed and passed nested as resources["execution"],
with the flat resources["duration"] a runner without the PoX 2.0 execution
object reads. An EXEC_* variable outside execution.ENV_KEYS and an unknown
option are usage errors.
--relays-per-hour replaces the default execution.relays_per_hour computes.

The claims flags go to the runner's claims settings in the resources
(_claims_resources): with --bid-wei the request's V2 terms
(max_price_per_cu_hour_wei, the execution's maxGflops as max_gflops, the
relays per hour as relays_per_hour, and --bid-ceiling-wei, --escrow-wei,
--required-gflops, --gas-level and --epc-mib when given, each of which needs
--bid-wei); --min-node-score and --allow-marked-image beside them. On a
network that serves requests by claims the runner refuses a request without
a bid before anything is sent, and ecld-run prints that refusal and exits 1.

Usage, from the project root (where .config.json lives):

    ecld-run 'hello("World")'
    ecld-run --file payload.py
    ecld-run --input data.json 'process(___etny_data_set___)'
    ecld-run --network BLOXBERG_TESTNET --task-price 2.5 'esr_increment()'
    ecld-run --mode session --expected-inputs 5 --duration-hours 2 'serve()'
    ecld-run --bid-wei 1200000000000000000 --bid-ceiling-wei 2000000000000000000 --epc-mib 256 'hello("World")'
    ecld-run --json 'hello("World")'      # machine-readable result

Exit code 0 on a SUCCESS task result, 1 otherwise.
"""

import argparse
import json
import os
import re
import sys
import time
from decimal import Decimal, InvalidOperation
from urllib.parse import urlparse

from ethernity_cloud_sdk_py.commands import execution


# The runner queries the image registry with the PROTOCOL version ("v3"), not
# the enclave/template VERSION. See ethernity_task.py -- passing the template
# version resolves a stale/missing image. This is a fixed constant.
SECURELOCK_PROTOCOL_VERSION = "v3"

# `--ipfs intake` (the default): no IPFS API of our own; artefact CIDs are
# computed locally and the bytes are delivered to the bootnode's payload intake
# once the DO request is on chain (runner set_public_intake). `--ipfs <url>`
# uploads and reads through that Kubo RPC API instead (runner set_storage_ipfs,
# given the URL with /api/v0 appended when it does not end in it), with
# `--ipfs-token` / ECLD_IPFS_TOKEN sent verbatim as the Authorization header;
# the public API takes writes only with a token.
INTAKE_KEYWORD = "intake"
DEFAULT_IPFS = INTAKE_KEYWORD


def _load_config():
    """Return a Config over ./.config.json, or None if it cannot be read."""
    try:
        from ethernity_cloud_sdk_py.commands.config import Config
        cfg = Config(".config.json")
        cfg.load()
        return cfg
    except Exception:
        return None


def _cfg_or_env(cfg, key, env_key=None):
    """Prefer .config.json, then the matching .env / process-env value."""
    if cfg is not None:
        val = cfg.read(key)
        if val not in (None, ""):
            return str(val)
    return os.environ.get(env_key or key)


def _network_member(explicit, cfg, unsafe=False):
    """The BlockchainNetworks member named by --network, else by
    BLOCKCHAIN_NETWORK, or None when neither names one. With `unsafe`, its
    -unsafe variant (<NAME>_UNSAFE); a network without one raises ValueError."""
    from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
    raw = (explicit or _cfg_or_env(cfg, "BLOCKCHAIN_NETWORK") or "").strip().upper()
    if unsafe and raw and not raw.endswith("_UNSAFE"):
        raw = f"{raw}_UNSAFE"
        if raw not in BlockchainNetworks.__members__:
            raise ValueError(f"{raw[:-len('_UNSAFE')]} has no -unsafe variant")
    if raw in BlockchainNetworks.__members__:
        return BlockchainNetworks[raw]
    return None


def _trustedzone_for(member, cfg):
    """The trustedzone image of `member` for the project's dApp type, or None."""
    if member is None:
        return None
    template = member.template_image.get(_cfg_or_env(cfg, "DAPP_TYPE") or "Pynithy")
    return template.trusted_zone_image if template else None


def _resolve_network(explicit, cfg, member=None):
    """(network_name, network_type) from the network member when one is known
    (--network, else BLOCKCHAIN_NETWORK), else NETWORK_NAME/NETWORK_TYPE in the
    env, else the Bloxberg testnet.

    A member is the runner's network it maps to (RUNNER_NETWORKS):
    BLOXBERG_TESTNET_UNSAFE is the runner's BLOXBERG TESTNET_UNSAFE, which runs
    only -unsafe trustedzones."""
    if member is None:
        member = _network_member(explicit, cfg)
    if member is not None:
        return member.runner_network
    raw = explicit or _cfg_or_env(cfg, "BLOCKCHAIN_NETWORK")
    if raw and "_" in raw:
        name, _, ntype = raw.partition("_")
        return name.upper(), ntype.upper()
    name = os.environ.get("NETWORK_NAME")
    ntype = os.environ.get("NETWORK_TYPE")
    if name and ntype:
        return name.upper(), ntype.upper()
    return "BLOXBERG", "TESTNET"


def _resolve_private_key(cfg):
    """A real, funded signing key (it pays for the order). Resolution:

      1. ECLD_PRIVATE_KEY -- a plaintext 0x key (dev convenience).
      2. ENC_PRIVATE_KEY (.config.json / .env) -- decrypted with ECLD_KEY_PASSWORD,
         else an interactive password prompt.

    Returns a 0x-prefixed key string, or raises RuntimeError with a clear reason.
    """
    priv = os.environ.get("ECLD_PRIVATE_KEY", "").strip()
    if priv:
        return priv if priv.startswith("0x") else "0x" + priv

    enc = _cfg_or_env(cfg, "ENC_PRIVATE_KEY")
    if not enc:
        raise RuntimeError(
            "no signing key found. Set ECLD_PRIVATE_KEY to a funded 0x key, or "
            "run `ecld-publish` first so ENC_PRIVATE_KEY is stored, then set "
            "ECLD_KEY_PASSWORD (or enter it when prompted)."
        )

    pwd = os.environ.get("ECLD_KEY_PASSWORD")
    if pwd is None:
        try:
            import getpass
            pwd = getpass.getpass("Private key password (to sign the order): ")
        except Exception:
            raise RuntimeError(
                "ENC_PRIVATE_KEY is set but no password is available "
                "(set ECLD_KEY_PASSWORD)."
            )
    try:
        from ethernity_cloud_sdk_py.commands.private_key import PrivateKeyManager
        return PrivateKeyManager(pwd).decrypt_private_key(enc)
    except Exception as e:
        raise RuntimeError(f"could not decrypt ENC_PRIVATE_KEY (wrong password?): {e}")


def _task_price(text):
    """--task-price in tokens: a non-negative decimal. A whole number is passed
    as an int, a fractional one as the Decimal it was given (a runner without
    the PoX 2.0 execution object takes whole tokens only)."""
    try:
        price = Decimal(text.strip())
    except (InvalidOperation, ValueError, AttributeError):
        raise argparse.ArgumentTypeError(f"{text!r} is not a number")
    if not price.is_finite() or price < 0:
        raise argparse.ArgumentTypeError(f"{text!r} is not a non-negative number")
    return int(price) if price == price.to_integral_value() else price


# (flag dest, execution key) of every execution flag, in schema order.
EXECUTION_FLAGS = (
    ("mode", "mode"),
    ("duration_hours", "durationHours"),
    ("parallelism", "parallelism"),
    ("max_gflops", "maxGflops"),
    ("headroom", "headroomPercent"),
    ("expected_inputs", "session.expectedInputs"),
    ("keep_open", "session.keepOpen"),
    ("renew", "session.renew"),
    ("max_renewals", "session.maxRenewals"),
    ("expected_commits", "esr.expectedCommits"),
)


def _build_execution(args, cfg, env):
    """The run's execution object: .config.json's EXECUTION block, the EXEC_*
    variables of `env` over it, the flags over both; validated. A stored
    session or esr block that is not an object is left as stored, so the
    check names it instead of a variable or flag replacing it. Raises
    execution.ExecutionError with the schema's message."""
    block = cfg.read_execution() if cfg is not None else execution.complete({})
    if not isinstance(block, dict):
        raise execution.ExecutionError("execution must be an object")
    for key, value in execution.from_env(env).items():
        if not isinstance(value, dict):
            block[key] = value
        elif isinstance(block.get(key), dict):
            block[key].update(value)
    for dest, dotted in EXECUTION_FLAGS:
        given = getattr(args, dest)
        if given is None:
            continue
        parts = dotted.split(".")
        target = block if len(parts) == 1 else block.get(parts[0])
        if isinstance(target, dict):
            target[parts[-1]] = execution.parse_value(dotted, given)
    return execution.validate(block)


def _build_resources(args, run_execution, relays_per_hour):
    """The resources object run() expects: the flat keys from the flags, the
    validated execution nested, its durationHours as the flat duration a
    runner without the PoX 2.0 execution object reads, and the claims
    settings (_claims_resources)."""
    resources = {
        "taskPrice": args.task_price,
        "cpu": args.cpu,
        "memory": args.memory,
        "storage": args.storage,
        "bandwidth": args.bandwidth,
        "duration": run_execution["durationHours"],
        "validators": args.validators,
        "execution": run_execution,
    }
    resources.update(_claims_resources(args, run_execution, relays_per_hour))
    return resources


# The bounds of the claims flags, the runners' (ethernity-cloud-runner-py
# resources, ethernity-cloud-runner-js options.v2): a bid and a bid ceiling
# per CU-hour 1 to 2^128 - 1 wei and a gas level 1e18 to 2^128 - 1 (the PoX
# 2.0's MAX_PRICE and MAX_GAS_LEVEL; the pricing refuses a gas level below
# 1e18), a required GFLOPS figure 0 to 65,535, an EPC figure 1 to 4,194,240
# MiB (65,535 units of 64 MiB, which the runner rounds the figure up to) and
# a minimum node score 0 to 5.00 points.
UINT128_MAX = 2**128 - 1
UINT256_MAX = 2**256 - 1
GAS_LEVEL_MIN = 10**18
REQUIRED_GFLOPS_MAX = 65_535
EPC_MIB_MAX = 65_535 * 64
SCORE_MAX = Decimal(5)

# (flag, dest, the runner's resources key, lowest, highest) of each claims
# flag that states a V2 term of the request; each needs --bid-wei.
CLAIMS_FLAGS = (
    ("--bid-wei", "bid_wei", "max_price_per_cu_hour_wei", 1, UINT128_MAX),
    ("--bid-ceiling-wei", "bid_ceiling_wei", "max_bid_per_cu_hour_wei", 1, UINT128_MAX),
    ("--escrow-wei", "escrow_wei", "escrow_wei", 1, UINT256_MAX),
    ("--required-gflops", "required_gflops", "required_gflops", 0, REQUIRED_GFLOPS_MAX),
    ("--gas-level", "gas_level", "gas_level", GAS_LEVEL_MIN, UINT128_MAX),
    ("--epc-mib", "epc_mib", "epc_mib", 1, EPC_MIB_MAX),
)


def _whole_in(flag, low, high):
    """The argparse type of a whole-number flag from `low` to `high`."""
    def parse(text):
        if not re.fullmatch(r"[0-9]+", text.strip()):
            raise argparse.ArgumentTypeError(f"{flag} takes a whole number, got {text!r}")
        value = int(text.strip())
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"{flag} takes a whole number from {low} to {high}, got {value}")
        return value
    return parse


def _score(text):
    """--min-node-score: points, a plain decimal from 0 to 5.00."""
    if not re.fullmatch(r"[0-9]+(\.[0-9]+)?", text.strip()) or Decimal(text.strip()) > SCORE_MAX:
        raise argparse.ArgumentTypeError(f"--min-node-score takes a score from 0 to 5.00, got {text!r}")
    return float(text.strip())


def _claims_resources(args, run_execution, relays_per_hour):
    """The claims settings run()'s resources take: with --bid-wei the
    request's V2 terms (the bid, the execution's maxGflops as the GFLOPS
    ceiling, the relays per hour and each claims flag given);
    --min-node-score and --allow-marked-image when given. Without a claims
    flag, none."""
    found = {}
    if args.bid_wei is not None:
        found["max_gflops"] = run_execution["maxGflops"]
        found["relays_per_hour"] = relays_per_hour
        for _, dest, key, _, _ in CLAIMS_FLAGS:
            value = getattr(args, dest)
            if value is not None:
                found[key] = value
    if args.min_node_score is not None:
        found["min_node_score"] = args.min_node_score
    if args.allow_marked_image:
        found["allow_marked_image"] = True
    return found


def _unbid_flag(args):
    """The first claims flag given without --bid-wei, or None: a request is
    added with V2 terms only with a bid."""
    if args.bid_wei is not None:
        return None
    return next((flag for flag, dest, _, _, _ in CLAIMS_FLAGS if getattr(args, dest) is not None), None)


def _relays_per_hour(args, run_execution, cfg):
    """--relays-per-hour when given, else the default for this execution and
    the project's ESR setting."""
    if args.relays_per_hour is not None:
        return args.relays_per_hour
    esr_enabled = bool(cfg.read_esr().get("enabled")) if cfg is not None else False
    return execution.relays_per_hour(run_execution, esr_enabled)


def _ipfs_api_url(url):
    """The Kubo RPC API URL for runner.set_storage_ipfs(), which posts to
    <url>/add and <url>/cat: a node's base URL (http://127.0.0.1:5001) gets
    /api/v0 appended, a URL already ending in /api/v0 is kept."""
    url = url.strip().rstrip("/")
    if not urlparse(url).path.endswith("/api/v0"):
        url = f"{url}/api/v0"
    return url


def _print_progress(runner, timeout):
    """Poll the runner, printing each new progress phase, until it stops or
    the timeout elapses. Returns the final state dict."""
    seen = None
    started = time.monotonic()
    while runner.is_running():
        state = runner.get_state()
        phase = state.get("progress")
        if phase != seen:
            seen = phase
            status = state.get("status")
            print(f"[{phase}] {status}")
        if timeout and (time.monotonic() - started) > timeout:
            print(f"[timeout] no result after {timeout}s; the order may still "
                  f"process on-chain. Check later with the runner.", file=sys.stderr)
            break
        time.sleep(0.5)
    return runner.get_state()


def _positive_int(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not an integer")
    if value < 1:
        raise argparse.ArgumentTypeError(f"{text!r} is not >= 1")
    return value


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ecld-run",
        description="Submit a payload to the Ethernity Cloud network and print the result "
                    "(costs gas; needs a funded key). Local sibling: ecld-test.",
    )
    parser.add_argument("code", nargs="*", help="payload code string, e.g. 'hello(\"World\")'")
    parser.add_argument("--file", "-f", help="read the payload from a file instead")
    parser.add_argument("--input", "-i", dest="input_file",
                        help="file whose content becomes ___etny_data_set___")
    parser.add_argument("--input-text", dest="input_text",
                        help="literal string for ___etny_data_set___")
    parser.add_argument("--network",
                        help="override the network, e.g. BLOXBERG_TESTNET "
                             "(default: BLOCKCHAIN_NETWORK from .config.json)")
    parser.add_argument("--node", default="", help="target a specific node operator address")
    parser.add_argument("--unsafe", action="store_true",
                        help="run the -unsafe variant of the network: <PROJECT_NAME>-unsafe "
                             "on its -unsafe trustedzone, without a CAS")
    parser.add_argument("--securelock",
                        help="securelock enclave name (default: PROJECT_NAME, "
                             "<PROJECT_NAME>-unsafe on an -unsafe network)")
    parser.add_argument("--trustedzone",
                        help="trustedzone enclave name (default: the network's, "
                             "else TRUSTED_ZONE_IMAGE)")
    parser.add_argument("--ipfs", default=DEFAULT_IPFS,
                        help=f"'{INTAKE_KEYWORD}' (default) delivers the task's artefacts through the "
                             f"bootnode's payload intake; a Kubo RPC API URL is your own node, e.g. "
                             f"http://127.0.0.1:5001 (/api/v0 is appended when the URL does not end "
                             f"in it), which uploads and reads the artefacts instead (the public API "
                             f"takes writes only with a token, see --ipfs-token)")
    parser.add_argument("--ipfs-token", dest="ipfs_token", default=None,
                        help="sent verbatim as the Authorization header to the API --ipfs names, "
                             "when it requires one (default: ECLD_IPFS_TOKEN)")
    parser.add_argument("--timeout", type=int, default=600,
                        help="seconds to wait for a result before giving up (default: 600)")
    parser.add_argument("--log-level", default="ERROR",
                        help="runner log level: ERROR|WARNING|INFO|DEBUG (default: ERROR)")
    parser.add_argument("--json", action="store_true", help="print the full result as JSON")
    # Resource flags (run()'s resources object).
    parser.add_argument("--task-price", type=_task_price, default=3,
                        help="price in tokens (default: 3); a fractional price, e.g. 2.5, is passed as "
                             "given: no runner-py up to 0.5.38 can encode it into the request, and on a "
                             "network with an ERC-20 token it sends the approve transaction before "
                             "failing there")
    parser.add_argument("--cpu", type=int, default=1)
    parser.add_argument("--memory", type=int, default=1)
    parser.add_argument("--storage", type=int, default=10)
    parser.add_argument("--bandwidth", type=int, default=1)
    parser.add_argument("--validators", type=int, default=1)
    # Execution flags (resources["execution"]): each overrides the EXEC_*
    # variable and the .config.json EXECUTION key of the same name; values are
    # parsed as EXEC_* strings are (the two boolean flags take no value) and
    # checked against the schema.
    ex = parser.add_argument_group("execution",
                                   "override .config.json's EXECUTION block and the EXEC_* variables")
    ex.add_argument("--mode", choices=("task", "session"), help="task: one payload run per order; "
                    "session: the order stays open for inputs")
    ex.add_argument("--duration-hours", "--duration", dest="duration_hours", metavar="HOURS",
                    help="the order duration, 1-65535")
    ex.add_argument("--parallelism", metavar="N", help="orders opened at once, each its own enclave")
    ex.add_argument("--max-gflops", dest="max_gflops", metavar="GFLOPS",
                    help="the largest node paid for, in GFLOPS (one CU is 100 GFLOPS); 0 = any node")
    ex.add_argument("--headroom", metavar="PERCENT", help="margin over the quoted price, 0-100")
    ex.add_argument("--expected-inputs", dest="expected_inputs", metavar="N",
                    help="inputs the dApp expects to send per session, 1-256")
    ex.add_argument("--keep-open", dest="keep_open", action=argparse.BooleanOptionalAction, default=None,
                    help="keep the session open until the dApp closes it")
    ex.add_argument("--renew", action=argparse.BooleanOptionalAction, default=None,
                    help="open a new order on another node when the session expires with inputs pending")
    ex.add_argument("--max-renewals", dest="max_renewals", metavar="N", help="renewals allowed")
    ex.add_argument("--expected-commits", dest="expected_commits", metavar="N",
                    help="state commits the dApp expects to relay per order, 0-100")
    ex.add_argument("--relays-per-hour", dest="relays_per_hour", type=_positive_int, metavar="N",
                    help="relays the order needs per hour (default: 1 + expected inputs, + 10 with ESR)")
    # Claims flags (the runner's claims settings in run()'s resources).
    cl = parser.add_argument_group(
        "claims", "the request's V2 terms and the claims path's options; a network that serves requests by "
                  "claims takes none without --bid-wei")
    helps = {
        "--bid-wei": "the bid per CU-hour, in wei of the network token: the request is added with V2 terms, "
                     "with --max-gflops as its GFLOPS ceiling and --relays-per-hour",
        "--bid-ceiling-wei": "the most a raise of the bid goes to, wei per CU-hour",
        "--escrow-wei": "the most the request's add pulls, in wei",
        "--required-gflops": "the GFLOPS the request requires, 0 to 65535 (0: one CU)",
        "--gas-level": "the chain fee's gas level, 1e18 to 2^128 - 1 (default 1e18)",
        "--epc-mib": "the EPC the task needs, in MiB; the runner states it in units of 64 MiB",
    }
    for flag, dest, _, low, high in CLAIMS_FLAGS:
        cl.add_argument(flag, dest=dest, type=_whole_in(flag, low, high), metavar="N", help=helps[flag])
    cl.add_argument("--min-node-score", dest="min_node_score", type=_score, metavar="POINTS",
                    help="the minimum score of the node whose claim is approved, 0 to 5.00 (0: no test)")
    cl.add_argument("--allow-marked-image", dest="allow_marked_image", action="store_true",
                    help="send the request when the image is marked likely broken")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    unbid = _unbid_flag(args)
    if unbid is not None:
        parser.error(f"{unbid} states a V2 term of the request, which is added with V2 terms only with --bid-wei")

    # dotenv, if present, so ENC_PRIVATE_KEY / NETWORK_* are available.
    try:
        from dotenv import load_dotenv
        load_dotenv(override=False)
    except Exception:
        pass

    # ---- payload ----
    env = os.environ.get
    ipfs_token = args.ipfs_token if args.ipfs_token is not None else env("ECLD_IPFS_TOKEN", "")
    if args.ipfs_token is not None and args.ipfs == INTAKE_KEYWORD:
        parser.error("--ipfs-token needs --ipfs <url>: the payload intake takes no token")
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            code = fh.read()
    elif args.code:
        code = " ".join(args.code)
    elif env("ECLD_TEST_CODE", "").strip():
        code = env("ECLD_TEST_CODE").strip()
    else:
        parser.error("provide a payload string, --file, or ECLD_TEST_CODE")

    if args.input_file is not None and args.input_text is not None:
        parser.error("--input and --input-text are mutually exclusive")
    input_data = None
    if args.input_file is not None:
        with open(args.input_file, encoding="utf-8") as fh:
            input_data = fh.read()
    elif args.input_text is not None:
        input_data = args.input_text

    # ---- config / network / enclaves / key ----
    cfg = _load_config()
    try:
        member = _network_member(args.network, cfg, unsafe=args.unsafe)
    except ValueError as e:
        parser.error(str(e))
    network_name, network_type = _resolve_network(args.network, cfg, member)
    project = _cfg_or_env(cfg, "PROJECT_NAME")
    securelock = args.securelock or (
        member.securelock_name(project) if (member is not None and project) else project)
    trustedzone = (args.trustedzone or _trustedzone_for(member, cfg)
                   or _cfg_or_env(cfg, "TRUSTED_ZONE_IMAGE"))

    if not securelock:
        parser.error("no securelock enclave: set PROJECT_NAME in .config.json "
                     "(run ecld-init/ecld-publish) or pass --securelock.")
    if not trustedzone:
        # Fall back to run()'s own default trustedzone (etny-pynithy-testnet).
        # Never guess it from the securelock name -- that resolves a wrong image.
        trustedzone = None

    try:
        run_execution = _build_execution(args, cfg, os.environ)
    except execution.ExecutionError as e:
        parser.error(str(e))
    relays_per_hour = _relays_per_hour(args, run_execution, cfg)

    try:
        private_key = _resolve_private_key(cfg)
    except RuntimeError as e:
        print(f"ecld-run: {e}", file=sys.stderr)
        return 1

    print(f"network   : {network_name}_{network_type}")
    print(f"securelock: {securelock}  (protocol {SECURELOCK_PROTOCOL_VERSION})")
    print(f"trustedzone: {trustedzone if trustedzone else '(runner default)'}")
    print(f"payload   : {code!r}")
    print(f"input     : {'<empty>' if input_data is None else repr(input_data[:80])}")
    print(f"execution : {json.dumps(run_execution)}")
    print(f"relays/h  : {relays_per_hour}")

    # ---- drive the runner ----
    try:
        from ethernity_cloud_runner_py.runner import EthernityCloudRunner
    except Exception as e:
        print(f"ecld-run: the runner package is not installed "
              f"(pip install ethernity-cloud-runner-py): {e}", file=sys.stderr)
        return 1

    # The bootnode's payload intake serves the networks the bootnode's agent
    # runs (runner ipfs.INTAKE_NETWORKS); on another network the artefacts go
    # through a Kubo RPC API named by --ipfs, decided here, before the order.
    if args.ipfs == INTAKE_KEYWORD:
        try:
            from ethernity_cloud_runner_py.ipfs import INTAKE_NETWORKS
        except Exception:
            INTAKE_NETWORKS = ()
        network_key = f"{network_name.lower()}_{network_type.lower()}"
        if INTAKE_NETWORKS and network_key not in INTAKE_NETWORKS:
            parser.error(f"the bootnode's payload intake serves {', '.join(INTAKE_NETWORKS)}, not "
                         f"{network_key}: pass --ipfs <Kubo RPC API URL> (your own node, or "
                         f"https://ipfs.ethernity.cloud with --ipfs-token / ECLD_IPFS_TOKEN set to a writer token)")

    try:
        runner = EthernityCloudRunner(network_name, network_type)
        try:
            runner.set_log_level(args.log_level)
        except Exception:
            pass
        runner.set_private_key(private_key)
        if args.ipfs == INTAKE_KEYWORD:
            runner.set_public_intake()
        else:
            runner.set_storage_ipfs(_ipfs_api_url(args.ipfs), ipfs_token)
        runner.connect()

        resources = _build_resources(args, run_execution, relays_per_hour)
        print(f"resources : {resources}")
        print("submitting order... (this places an on-chain request and costs gas)")

        runner.run(resources, securelock, SECURELOCK_PROTOCOL_VERSION, code, args.node,
                   trustedzone_enclave=trustedzone, input_data=input_data)

        state = _print_progress(runner, args.timeout)
    except KeyboardInterrupt:
        print("\necld-run: interrupted; the order may still be processing on-chain.",
              file=sys.stderr)
        return 130
    except Exception as e:
        print(f"ecld-run: run failed: {e}", file=sys.stderr)
        return 1

    status = state.get("status")
    result = runner.get_result()
    if isinstance(result, dict):
        # The order this result came from, so the run can be followed on
        # chain: the CAS validators' verdict is keyed by order id. A run that
        # ends in ERROR with a result is a task the enclave reported with a
        # non-zero task code; the result's value is its error report.
        result["order_id"] = runner.order_id
        result["do_request_id"] = runner.do_request_id
        if args.json:
            print(json.dumps(result, indent=2, default=str))
        else:
            task_code = result.get("result_task_code_int")
            if task_code not in (None, 0):
                print(f"task code : {task_code} ({result.get('result_task_code')})")
            print(f"order     : {runner.order_id} (DO request {runner.do_request_id})")
            print("result    :")
            print(result.get("value"))
        if status == "SUCCESS":
            return 0
        print(f"error     : {state.get('last_error') or 'unknown error'}", file=sys.stderr)
        return 1

    # ERROR / timeout without a result
    err = state.get("last_error") or "unknown error"
    print(f"status    : {status}", file=sys.stderr)
    print(f"error     : {err}", file=sys.stderr)
    proc = state.get("processed_events")
    rem = state.get("remaining_events")
    if proc or rem:
        print(f"processed : {proc}  remaining: {rem}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
