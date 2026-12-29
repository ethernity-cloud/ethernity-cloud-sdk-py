"""ecld-run -- submit a payload to the Ethernity Cloud network and print the
result, or run a session: open one, give it inputs and end it, or take one
up again.

The network-side sibling of `ecld-test`: same payload flags (a code string,
--file, --input/--input-text), but instead of executing locally it drives the
runner (ethernity_cloud_runner_py.EthernityCloudRunner) end to end: encrypt
the payload, add the request on chain, hand its files to the IPFS API --ipfs
names, wait for a node to process it, download and decrypt the result.

Where the securelock is the project's own (no --securelock, or the name
ecld-run takes without it), the payload is held to the form of the
securelock's payload_form with the names the text of
src/serverless/backend.py gives: a task's is one call of a function of the
backend, or of the SDK's result and read calls, with literal values; a
session's is the one assignment of its input handler, ecld.on_input =
handler. A payload outside it ends ecld-run with status 2 before a key is
asked for and before anything is read from the chain or sent (NOT_ONE_CALL,
SESSION_FORM). The backend is not loaded. On a project whose .config.json
keeps no saved state, run on a network whose securelock signs its own
certificate (BlockchainNetworks.runs_scripts), and with --securelock of
another dApp, the payload is sent as given.

Where ecld-test answers "does my CALL work?", ecld-run answers "does it work on
the network, on the enclave I published?" -- it costs gas and needs a funded
key.

Network and enclave come from the project's .config.json (falling back to
.env), as `ecld-publish` wired them:

    BLOCKCHAIN_NETWORK   e.g. "BLOXBERG_TESTNET" -> network name + type
    PROJECT_NAME         the securelock enclave to run
    TRUSTED_ZONE_IMAGE   the trustedzone enclave

The signing key pays for the request:

    1. ECLD_PRIVATE_KEY            -- a plaintext 0x-prefixed key
    2. ENC_PRIVATE_KEY (.config/.env) -- encrypted; decrypted with ECLD_KEY_PASSWORD
                                     or an interactive prompt

A request's files go to an IPFS API the caller names: --ipfs, a Kubo RPC API
URL, with --ipfs-token / ECLD_IPFS_TOKEN sent verbatim as its Authorization
header. Without --ipfs a run ends before anything is sent; --sessions needs
none.

The execution object (commands/execution.py, pox-smart-contract-litvm
spec/execution-spec.json) comes from .config.json's EXECUTION block, the
EXEC_* variables of the environment over it, and the flags over both:
--mode, --duration-hours (or --duration), --parallelism, --max-gflops,
--headroom, --expected-inputs, --keep-open, --renew, --max-renewals,
--expected-commits, --expected-new-keys. It is validated before the runner
is constructed and passed nested as resources["execution"]. A request of
mode task is sent through the runner's run(). A name of no network of this
release and a network whose row holds no PoX end ecld-run with status 1
before a key is asked for (_network_refusal).

A session (_SessionRun): a run of mode session sends its request through
the runner's run_session(), after a session's quote; its handle is given
the inputs --send gives, one each, each after the answer to the one before,
every output printed once in its row's order. --attach <order id> takes a
session order of this wallet up through attach_session() in the place of
opening one, and reads the session's inputs so far, its outputs and its
state before its sends; it asks for no payload and no securelock. A run of
--attach given --send asks attach_session() to approve the order where it
still waits for its approval (approve=True), and every other run of
--attach, one given --close or --terminate among them, to approve nothing
(approve=False). --sessions prints the runner's list_sessions() and needs no
--ipfs. The end of every run of a session (_SessionRun.end_of): --terminate
a termination (terminate(wait=True)), --close the close row
(close(wait=True)) whatever session.keepOpen says, a keepOpen of the
execution no end; with none of them a run that opened the session makes the
close row, and a run of --attach makes it where a send of it answered a
handle and no end where none did. A run that makes no end prints the line of
a session left as it stands (SESSION_LEFT), and makes the close row after an
error whose reason says the session takes no input (NO_INPUT_REASONS).
Before a key is asked for a session's run is refused with two of --close,
--terminate and --keep-open, with --input or --input-text, without --send
where it is to end its session, with more inputs than the schema gives
session.expectedInputs at the most, with more input rows than the request
buys (relays/h x durationHours, one kept for the close row), and outside a
session's form of payload_form where the payload is held to it. The
runner's lines of INFO and above are printed as a session's run goes
(_RunnerLines); what an end bills is the runner's to say. Once the handle
is made the order's line names the order, and the note of a run of mode
session what takes it up; a run of mode session that ends before the
runner answered a handle names the request or the order the runner read
(_left_before_the_handle), an error of attach_session() ends a run of
--attach over the runner's message alone, and a handle of another order
than the one --attach names ends it with no call of that handle
(OTHER_ORDER).

Before a key is asked for, the runner this command loaded is held to the
calls of the run (_held_runner): on a task's run to those it makes
(RUNNER_TASK_CALLS; quote_task only without --bid-wei), on each road of a
session to those its constants name (RUNNER_SESSION_CALLS,
RUNNER_ATTACH_CALLS or RUNNER_SESSIONS_CALLS, and HANDLE_CALLS or
ATTACH_HANDLE_CALLS of the session's class). A runner that lacks one of them
ends the run with status 2 (RUNNER_LACKS), one that does not import with
status 1 (NO_RUNNER).

The resources are the flat cpu, memory, storage and bandwidth, the execution
and the runner's settings (ethernity-cloud-runner-py request_terms.SETTINGS)
each flag of SETTING_FLAGS gives, under the runner's names. Without --bid-wei
ecld-run asks the runner's quote_task for the bid (the quote's price and
headroomPercent of it), prints the price, the bid and the escrow, and sends
that bid as max_price_per_cu_hour_wei.

With --json the standard output holds the result's JSON alone, as the
runner gives it; of a session's run one document of its order_id,
do_request_id, inputs, outputs, summary (null where the run made no end)
and status; of --sessions the runner's entries; every other line goes to
the error output. Each line is written as it is printed, so a run whose
output is a pipe or a file and that ends on a signal leaves the lines printed
before it. On a task --timeout ends ecld-run's own wait by the machine's
clock; without it ecld-run waits until the runner's run ends. In a session
each answer is waited for to the order's end by the chain's time, --timeout
seconds of it sooner; --timeout bounds neither the wait for a node, nor the
wait for the session's start, nor the end's wait for the summary, and every
wait of a session's run counts the chain's time. An interrupt, end or
hang-up signal ends the run as Ctrl+C does (exit_on_interrupt), with status
130; a session's run makes no end then and names what it leaves.

Usage, from the project root (where .config.json lives):

    ecld-run --ipfs http://127.0.0.1:5001 'hello("World")'
    ecld-run --ipfs http://127.0.0.1:5001 --file payload.py
    ecld-run --ipfs http://127.0.0.1:5001 --input data.json 'process(___etny_data_set___)'
    ecld-run --ipfs http://127.0.0.1:5001 --bid-wei 1200000000000000000 'hello("World")'
    ecld-run --ipfs http://127.0.0.1:5001 --json 'hello("World")'
    ecld-run --ipfs http://127.0.0.1:5001 --mode session --send first --send second 'ecld.on_input = handler'
    ecld-run --ipfs http://127.0.0.1:5001 --attach 1234

A node whose offer is above a request's ceiling (--max-gflops) does not
take the request; with no ceiling the escrow is counted for the pricing's
default, and the part of it the order does not use comes back at the
settlement.

Exit code 0 on a SUCCESS task result, and on a session's run whose inputs
were each answered by an output of status ok with its object opened and,
where the run made an end, whose summary was read (with success true after
a close row), 1 otherwise, 2 for a usage error and for a payload outside its
form, inputs the request does not take and a loaded runner that lacks a call
the run asks of it, 130 at an interrupt.
"""

import argparse
import contextlib
import importlib
import inspect
import json
import logging
import os
import re
import sys
import time
from urllib.parse import urlparse

from ethernity_cloud_sdk_py.commands import execution
from ethernity_cloud_sdk_py.commands.pynithy.local_kubo import exit_on_interrupt


# The protocol version run() takes, the key the image registry records an
# image's latest version under (getLatestImageVersionPublicKey(name, "v3")),
# not the project's VERSION.
SECURELOCK_PROTOCOL_VERSION = "v3"

# The lines of a session's run, each written as `ecld-run: <text>` on the
# error output. A session's payload outside the form where the payload is
# held to it; inputs the rows the request buys do not take, the close row's
# place kept among them; more inputs than a session takes.
SESSION_FORM = ("this dApp takes a payload of one form: a session's payload names its input handler, a function "
                "of src/serverless/backend.py: ecld.on_input = handler. Nothing was sent.")
ROWS_BOUGHT = ("the inputs given and the place kept for the close row need more input rows than this request buys: "
               "{k} + 1 against {r} x {h} = {n} in each direction. Raise --relays-per-hour or, where it is not "
               "given, --expected-inputs. Nothing was sent.")
MESSAGES_MOST = "a session takes {m} inputs at the most, and {k} were given. Nothing was sent."
# The line of a call, or of the session's class, the loaded runner lacks: of
# a task's run and of each road of a session.
RUNNER_LACKS = ("the runner this command loaded holds no {call}(): ecld-run needs a newer ethernity-cloud-runner-py. "
                "Nothing was sent.")
# The line of a loaded runner whose own table names another PoX for the
# run's network than this release's row, or none; the line of a network the
# run names by the environment that is no row's.
RUNNER_POX = ("the runner this command loaded names {runner} for {network}, and this release the PoX {row}: "
              "ecld-run sends through a runner of this release's table. Nothing was sent.")
NOT_A_ROW = "{network} is the network of no row of this release. Nothing was sent."
# A wait for an answer that ended without one.
NO_ANSWER = "input {i} (row {p}) has no answer after {t} s of chain time: no further input is sent."
# What a run of --attach does (ATTACH_DOES) and the ways on of a session
# (WAYS_ON): every text that names --attach holds the first, the order's
# note and the line of a session left as it stands hold both.
ATTACH_DOES = ("ecld-run --attach {o} reads the session and sends it no input and no close row; without --send it "
               "approves no order, and of an order that still waits for its approval --close and --terminate send "
               "nothing. With --send it approves the order where it still waits for its approval, which then runs and "
               "is paid by its hours, or rejects it where its end lies too near to run, and the runner says what "
               "became of its request.")
WAYS_ON = ("While the session takes inputs, --attach {o} --send <text> gives it inputs and the run then ends it by "
           "its close row, unless --keep-open or the execution's session.keepOpen has the run leave it open; "
           "--attach {o} --close ends it by its close row; --attach {o} --terminate by a termination. Of a session "
           "whose inputs are closed, --attach {o} --close prints the summary and sends no close row.")
# The note under the order's line once run_session() has answered its
# handle; what a run that leaves the session as it stands prints of it.
ORDER_NOTE = ("session order {o} is open, and while it runs it is paid by its hours. " + ATTACH_DOES + " "
              + WAYS_ON)
SESSION_LEFT = ("this run leaves order {o} as it stands, and a session that runs is paid by its hours. "
                + ATTACH_DOES + " " + WAYS_ON)
# What a run that ends before the runner answered a handle names: the
# request of the run where the runner read its id, with the order a node
# placed on it where the runner read that.
REQUEST_LEFT = ("where request {id} of this run still stands on the chain it holds its escrow, which the runner's "
                "cancel_request({id}) returns while the request has no running order; the runner's list_requests() "
                "names the order a node placed on it. " + ATTACH_DOES.replace("{o}", "<order id>"))
ORDER_LEFT = ("the runner read order {o} as placed on request {id} of this run, and no handle of it was made; where "
              "the request still stands on the chain it holds its escrow, which the runner's cancel_request({id}) "
              "returns while the request has no running order. " + ATTACH_DOES)
# The line before attach_session() is called: of a run given no --send, and
# of a run given one; the line where the handle it answered is of order `h`
# and the run named order `o`.
READING = "reading order {o}: the runner's attach_session is asked to approve nothing."
TAKING_UP = ("taking up order {o}: the runner's attach_session approves the order where it still waits for its "
             "approval, which then runs and is paid by its hours, or rejects it where its end lies too near to run.")
OTHER_ORDER = ("the runner gave a handle of order {h} where this run named order {o}: this run sends that order "
               "nothing and makes no end of it.")
# The interrupt of a session's run before the runner read a request's id;
# the clause before the line of what an interrupt leaves.
INTERRUPTED_SESSION = ("if this run had handed over its request, it may be on the chain with its escrow: the "
                       "runner's list_requests() names this wallet's requests, and its cancel_request(<id>) "
                       "returns the escrow of one that has no running order.")
HANDED_OVER = "if this run had handed over a transaction, it may still be mined; "
# The usage errors of a session's flags.
DATASET_FLAGS = "--input and --input-text give a task's input dataset: a session takes its inputs with --send"
NO_SEND = ("a run of mode session that ends its session gives one --send at least; with --keep-open and no --send "
           "it opens the session and leaves it open")
SESSION_FLAGS = "--send, --close and --terminate belong to a session: a run of mode session, or --attach"
TWO_ENDS = ("--close, --terminate and --keep-open each say how the run leaves the session: give one of them at the "
            "most")
ATTACH_PAYLOAD = "--attach takes up a session order: it takes no payload and no --file"
ATTACH_IPFS = ("--attach sends a session's inputs to an IPFS API you name and reads its outputs through it: pass "
               "--ipfs <Kubo RPC API URL>, e.g. http://127.0.0.1:5001")
SESSIONS_ALONE = ("--sessions lists this wallet's session requests: it takes no payload and none of --send, "
                  "--attach, --close and --terminate")
# The description of the parser's group of a session's flags, and the help
# of the flags of a session's end and of --attach.
SESSION_GROUP = ("a session's run: its inputs and its end. What an end bills is the runner's to say: its lines are "
                 "printed as the run goes")
CLOSE_HELP = ("end the session by its close row after the inputs --send gives, whatever session.keepOpen says: the "
              "session takes no further input, the inputs sent before it are served and the summary, which names "
              "the input rows no output answered, is printed. No close row is sent to a session whose inputs are "
              "closed; where the rows bought leave no place for it the runner terminates the order in its place and "
              "says so")
TERMINATE_HELP = ("end the session by a termination after the inputs --send gives: the session stops at once, an "
                  "input not answered yet gets no answer, and the summary is printed")
KEEP_OPEN_HELP = ("session.keepOpen: where neither --close nor --terminate is given a run of a session leaves the "
                  "session as it stands at its end, and a run of mode session with no --send opens the session and "
                  "leaves it open; --no-keep-open turns a keepOpen of .config.json or of EXEC_SESSION_KEEP_OPEN off "
                  "for the run")
ATTACH_HELP = ("take up session order ORDER_ID of this wallet in the place of opening one, with no payload and no "
               "securelock; the run prints the order, the session's outputs and its state. "
               + ATTACH_DOES.replace("{o}", "ORDER_ID") + " The runner terminates an order whose program ended before "
               "its session opened, at the read that gives its notice")

# The calls of the runner's class a task's run makes, in their order, asked
# of that class before a key is asked for, quote_task only of a run given no
# --bid-wei. set_log_level, whose failure the run passes over, is not among
# them.
RUNNER_TASK_CALLS = ("set_private_key", "set_storage_ipfs", "connect", "quote_task", "run", "is_running", "get_state",
                     "get_result")
# The class of the runner's session module, and the calls each road of a
# session asks of the runner's class and of that class before a key is
# asked for.
SESSION_CLASS = "EthernityCloudSession"
RUNNER_SESSION_CALLS = ("quote_task", "run_session")
RUNNER_ATTACH_CALLS = ("attach_session",)
RUNNER_SESSIONS_CALLS = ("list_sessions",)
HANDLE_CALLS = ("send_input", "wait_output", "poll_outputs", "remaining_seconds", "get_status", "close",
                "terminate")
ATTACH_HANDLE_CALLS = HANDLE_CALLS + ("handles",)
# The reasons of an error after which a session takes no input: a run that
# makes no end makes close(wait=True) after one.
NO_INPUT_REASONS = ("terminated", "closed", "program-ended")

# The end of a run whose payload is held to the form (payload_form) and is
# outside it.
NOT_ONE_CALL = ("this dApp takes a payload of one form: one call of a function of src/serverless/backend.py, "
                "or of the SDK's result and read calls, with literal values, as in hello(\"World\"). "
                "Nothing was sent.")
# The backend whose text gives the names a payload may call.
BACKEND_FILE = os.path.join("src", "serverless", "backend.py")

# The end of a run whose runner's package does not import, before the error.
NO_RUNNER = "the runner package is not installed (pip install ethernity-cloud-runner-py)"

# The refusal of a run that names no IPFS API.
NO_IPFS = ("a request's files go to an IPFS API you name: pass --ipfs <Kubo RPC API URL>, e.g. "
           "http://127.0.0.1:5001 (with --ipfs-token / ECLD_IPFS_TOKEN where it takes writes with a token). "
           "Nothing was sent.")


def _load_config():
    """A Config over ./.config.json, or None where there is none or it
    cannot be read. What Config.load prints goes to the error output."""
    if not os.path.isfile(".config.json"):
        return None
    try:
        from ethernity_cloud_sdk_py.commands.config import Config
        cfg = Config(".config.json")
        with contextlib.redirect_stdout(sys.stderr):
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


def _network_looked_for(explicit, cfg, unsafe=False):
    """The member name --network, else BLOCKCHAIN_NETWORK, gives, stripped
    and in upper case, "" where neither names one. With `unsafe`, its -unsafe
    variant's (<NAME>_UNSAFE); a network without one raises ValueError."""
    from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
    raw = (explicit or _cfg_or_env(cfg, "BLOCKCHAIN_NETWORK") or "").strip().upper()
    if unsafe and raw and not raw.endswith("_UNSAFE"):
        raw = f"{raw}_UNSAFE"
        if raw not in BlockchainNetworks.__members__:
            raise ValueError(f"{raw[:-len('_UNSAFE')]} has no -unsafe variant")
    return raw


def _member_named(name):
    """The BlockchainNetworks member `name`, None for "" and for a name this
    release holds no member of."""
    from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
    return BlockchainNetworks.member_of(name or None)


def _network_member(explicit, cfg, unsafe=False):
    """The member of the name _network_looked_for gives, or None where it
    names none of this release or no name is given."""
    return _member_named(_network_looked_for(explicit, cfg, unsafe))


def _network_refusal(looked_for, member):
    """Why a run ends before a key is asked for on the network named
    `looked_for` (_network_looked_for) whose member is `member`: a name of no
    network of this release (pox_check.unknown_network), or a member whose
    row holds no PoX (pox_check.no_contract). None otherwise, and where no
    name is given."""
    if looked_for and member is None:
        from ethernity_cloud_sdk_py.commands import pox_check
        return pox_check.unknown_network(looked_for)
    if member is not None and not member.protocol_contract_address:
        from ethernity_cloud_sdk_py.commands import pox_check
        return pox_check.no_contract(member)
    return None


def _trustedzone_for(member, cfg):
    """The trustedzone image of `member` for the project's dApp type, or None."""
    if member is None:
        return None
    template = member.template_image.get(_cfg_or_env(cfg, "DAPP_TYPE") or "Pynithy")
    return template.trusted_zone_image if template else None


def _own_securelock(given, member, project):
    """Whether the securelock a run sends to is the project's own: no
    --securelock is `given`, or it is the name ecld-run takes without one."""
    own = member.securelock_name(project) if (member is not None and project) else project
    return not given or (bool(own) and given == own)


def _outside_the_form(code, session=False):
    """Whether `code` is outside the form of the securelock's payload_form,
    a plain task's or with `session` a session's, with the names the text of
    BACKEND_FILE gives (none where it cannot be read)."""
    from ethernity_cloud_sdk_py.commands.test import load_payload_form
    form = load_payload_form()
    return form.held(code, dict.fromkeys(form.backend_file_names(BACKEND_FILE)), session=session) is None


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
    name = os.environ.get("NETWORK_NAME")
    ntype = os.environ.get("NETWORK_TYPE")
    if name and ntype:
        return name.upper(), ntype.upper()
    return "BLOXBERG", "TESTNET"


def _resolve_private_key(cfg):
    """A real, funded signing key (it pays for the request). Resolution:

      1. ECLD_PRIVATE_KEY -- a plaintext 0x key.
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
            "run `ecld-publish` with ECLD_KEY_PASSWORD set so ENC_PRIVATE_KEY is stored, then set "
            "ECLD_KEY_PASSWORD (or enter it when prompted)."
        )

    pwd = os.environ.get("ECLD_KEY_PASSWORD")
    if pwd is None:
        try:
            import getpass
            pwd = getpass.getpass("Private key password (to sign the request): ")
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
    ("expected_new_keys", "esr.expectedNewKeys"),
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


# The PoX's bounds of an add (pox-smart-contract-litvm EthernityState20.sol
# MAX_PRICE, MAX_ESCROW, MAX_GAS_LEVEL, MAX_RESOURCE; runner-terms.json):
# a bid per CU-hour of 1 to 2^88 - 1 wei, an escrow of at most 2^96 - 1 wei,
# a gas level of 1e18 to 2^128 - 1, a required GFLOPS figure of at most
# 65,535 where no ceiling is given, an EPC figure of 1 to 4,194,240 MiB
# (65,535 units of 64 MiB, which the runner rounds the figure up to),
# relaysPerHour a uint16, and cpu, memory, storage and bandwidth 1 to 255.
MAX_PRICE = 2**88 - 1
MAX_ESCROW = 2**96 - 1
MAX_GAS_LEVEL = 2**128 - 1
GAS_LEVEL_MIN = 10**18
REQUIRED_GFLOPS_MAX = 65_535
EPC_MIB_MAX = 65_535 * 64
RELAYS_PER_HOUR_MAX = 65_535
MAX_RESOURCE = 255

# (flag, dest, the runner's resources key, lowest, highest) of each flag
# that gives a setting of the runner.
SETTING_FLAGS = (
    ("--bid-wei", "bid_wei", "max_price_per_cu_hour_wei", 1, MAX_PRICE),
    ("--escrow-wei", "escrow_wei", "escrow_wei", 1, MAX_ESCROW),
    ("--required-gflops", "required_gflops", "required_gflops", 0, REQUIRED_GFLOPS_MAX),
    ("--gas-level", "gas_level", "gas_level", GAS_LEVEL_MIN, MAX_GAS_LEVEL),
    ("--epc-mib", "epc_mib", "epc_mib", 1, EPC_MIB_MAX),
    ("--relays-per-hour", "relays_per_hour", "relays_per_hour", 0, RELAYS_PER_HOUR_MAX),
)
# (flag, dest, the runner's resources key) of each flag that sets a
# boolean setting of the runner.
SWITCH_FLAGS = (
    ("--allow-marked-image", "allow_marked_image", "allow_marked_image"),
    ("--allow-large-files", "allow_large_files", "allow_large_files"),
)
# The flat resources: (flag, dest, default).
RESOURCE_FLAGS = (
    ("--cpu", "cpu", 1),
    ("--memory", "memory", 1),
    ("--storage", "storage", 10),
    ("--bandwidth", "bandwidth", 1),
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


def _build_resources(args, run_execution):
    """The resources run() takes: the flat resources, the validated
    execution nested, and the runner's setting of each setting flag given."""
    resources = {dest: getattr(args, dest) for _, dest, _ in RESOURCE_FLAGS}
    resources["execution"] = run_execution
    for _, dest, key, _, _ in SETTING_FLAGS:
        value = getattr(args, dest)
        if value is not None:
            resources[key] = value
    for _, dest, key in SWITCH_FLAGS:
        if getattr(args, dest):
            resources[key] = True
    return resources


def _relays_per_hour(args, run_execution):
    """--relays-per-hour when given, else addDORequestV2's relaysPerHour of
    the execution (execution.relays_per_hour)."""
    if args.relays_per_hour is not None:
        return args.relays_per_hour
    return execution.relays_per_hour(run_execution)


def ipfs_api_url(url):
    """The Kubo RPC API URL for runner.set_storage_ipfs(), which posts to
    <url>/add and <url>/cat: a node's base URL (http://127.0.0.1:5001) gets
    /api/v0 appended, a URL already ending in /api/v0 is kept. The
    template's task (templates/src/ethernity_task.py) calls it too."""
    url = url.strip().rstrip("/")
    if not urlparse(url).path.endswith("/api/v0"):
        url = f"{url}/api/v0"
    return url


def _print_progress(runner, timeout, out):
    """Poll the runner, printing each new progress phase to `out`, until it
    stops or, with a `timeout`, that many seconds pass. Returns the final
    state dict."""
    seen = None
    started = time.monotonic()
    while runner.is_running():
        state = runner.get_state()
        phase = state.get("progress")
        if phase != seen:
            seen = phase
            print(f"[{phase}] {state.get('status')}", file=out, flush=True)
        if timeout is not None and (time.monotonic() - started) > timeout:
            print(f"[timeout] no result after {timeout}s; the order may still "
                  f"process on-chain. Check later with the runner.", file=sys.stderr, flush=True)
            break
        time.sleep(0.5)
    return runner.get_state()


def quoted_bid(runner, resources, securelock, trustedzone, out):
    """The bid of the runner's quote_task for `resources`, after the price,
    the bid and the escrow are printed to `out`. Raises RuntimeError where
    the quote fails or its bid is outside the PoX's bounds. The template's
    task (templates/src/ethernity_task.py) calls it too."""
    try:
        quote = runner.quote_task(resources, securelock, trustedzone)
    except Exception as e:
        raise RuntimeError(f"the quote failed: {e}")
    bid = quote["bid_wei"]
    print(f"price     : {quote['price_per_cu_hour_wei']} wei per CU-hour", file=out, flush=True)
    print(f"bid       : {bid} wei per CU-hour (the price and headroomPercent of it)", file=out, flush=True)
    print(f"escrow    : {quote['escrow_wei']} wei", file=out, flush=True)
    if not 1 <= bid <= MAX_PRICE:
        raise RuntimeError(f"the quoted bid {bid} is outside the PoX's bounds, 1 to {MAX_PRICE}")
    return bid


# The sentence a refusal ends in where nothing of the run was sent.
NOTHING_SENT = "Nothing was sent."


def nothing_sent(text):
    """`text` (an error or a string) where it ends in NOTHING_SENT, else
    `text` without a period at its end, followed by ". " and NOTHING_SENT. The
    template's task (templates/src/ethernity_task.py) prints through it too."""
    text = str(text)
    if text.endswith(NOTHING_SENT):
        return text
    return f"{text[:-1] if text.endswith('.') else text}. {NOTHING_SENT}"


def _most_inputs():
    """The most inputs a session takes: the maximum the schema gives
    session.expectedInputs (execution.SCHEMA)."""
    return next(row["max"] for row in execution.SCHEMA if row["key"] == "session.expectedInputs")


def _rows_refusal(count, relays_per_hour, hours):
    """The line of `count` inputs a session's request of `relays_per_hour`
    x `hours` rows in each direction does not take, None where it takes
    them: more inputs than a session takes (MESSAGES_MOST), else more input
    rows than the request buys, the close row's place kept (ROWS_BOUGHT)."""
    most = _most_inputs()
    if count > most:
        return MESSAGES_MOST.format(m=most, k=count)
    if count + 1 > relays_per_hour * hours:
        return ROWS_BOUGHT.format(k=count, r=relays_per_hour, h=hours, n=relays_per_hour * hours)
    return None


def _loaded_runner(runner_calls, handle_calls=None):
    """(EthernityCloudRunner of the runner this command loaded, None) where
    that class holds each call of `runner_calls` and, on a road of a session,
    the class SESSION_CLASS of the runner's session module each call of
    `handle_calls`; else (None, the RUNNER_LACKS line of the first call, or
    of the class, it lacks). With no `handle_calls`, a task's run, the
    session module is not imported. Raises the error of a module of the
    runner that does not import."""
    from ethernity_cloud_runner_py.runner import EthernityCloudRunner
    handle_module = None if handle_calls is None else importlib.import_module("ethernity_cloud_runner_py.session")
    for call in runner_calls:
        if not callable(getattr(EthernityCloudRunner, call, None)):
            return None, RUNNER_LACKS.format(call=call)
    if handle_calls is None:
        return EthernityCloudRunner, None
    handle_class = getattr(handle_module, SESSION_CLASS, None)
    if not inspect.isclass(handle_class):
        return None, RUNNER_LACKS.format(call=SESSION_CLASS)
    for call in handle_calls:
        if not callable(getattr(handle_class, call, None)):
            return None, RUNNER_LACKS.format(call=call)
    return EthernityCloudRunner, None


class _RunnerLines(logging.Handler):
    """The handler a session's run puts on the runner's logger: the message
    of each record of its level and above as one line on `stream`, each line
    written as it is printed."""

    def __init__(self, stream, level):
        super().__init__(level)
        self.stream = stream

    def emit(self, record):
        try:
            print(record.getMessage(), file=self.stream, flush=True)
        except Exception:
            self.handleError(record)


def _runner_lines(runner, log_level, out):
    """Puts a _RunnerLines of `out` on the runner's logger, of INFO and
    above, of DEBUG and above where `log_level` is DEBUG, then gives the
    runner's set_log_level the word INFO, or DEBUG; answers the handler."""
    debug = (log_level or "").strip().upper() == "DEBUG"
    handler = _RunnerLines(out, logging.DEBUG if debug else logging.INFO)
    runner.logger.addHandler(handler)
    try:
        runner.set_log_level("DEBUG" if debug else "INFO")
    except Exception:
        pass
    return handler


def _id_read(runner, name):
    """The runner's attribute `name` (order_id, do_request_id) where it is a
    whole number of 0 or more, else None."""
    try:
        value = getattr(runner, name, None)
    except Exception:
        return None
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _left_before_the_handle(runner):
    """What a run that ends before the runner answered a handle names of
    what it left: ORDER_LEFT where the runner read the order of the run's
    request, else REQUEST_LEFT where it read the request's id, else None."""
    order_id, request_id = _id_read(runner, "order_id"), _id_read(runner, "do_request_id")
    if order_id is not None:
        return ORDER_LEFT.format(o=order_id, id=request_id)
    if request_id is not None:
        return REQUEST_LEFT.format(id=request_id)
    return None


class _SessionRun:
    """A session's run from the handle the runner answered: the inputs
    --send gives, each after the answer to the one before, every output
    printed once, the end, and what the run answers."""

    def __init__(self, args, out, session):
        self.args = args
        self.out = out
        self.session = session
        # The handles of the session's inputs, the outputs printed in their
        # order and their rows.
        self.inputs = []
        self.outputs = []
        self.printed = set()
        # The inputs given that an output of status ok with no why answered,
        # and whether a send_input of the run answered a handle.
        self.answered = 0
        self.sent = False
        # Whether an error line or the no-answer line was printed, and the
        # reason the error that stopped the sends carries.
        self.failed = False
        self.reason = None
        # The summary the end answered, whether the end answered, and the
        # last answer of get_status() read.
        self.summary = None
        self.ended = False
        self.status = None

    def say(self, line):
        print(line, file=self.out, flush=True)

    def error(self, e):
        print(f"ecld-run: {e}", file=sys.stderr, flush=True)
        self.failed = True
        if self.reason is None:
            self.reason = getattr(e, "reason", None)

    def left(self):
        print(f"ecld-run: {SESSION_LEFT.format(o=self.session.order_id)}", file=sys.stderr, flush=True)

    def show(self, fresh):
        """Prints each output of `fresh` not printed yet, in its row's order."""
        for output in sorted(fresh, key=lambda given: given["position"]):
            position = output["position"]
            if position in self.printed:
                continue
            ack = output.get("ack")
            line = f"output    : row {position}, " + (
                "answering no input" if ack == -1 else f"answering input row {ack}") + f", status {output.get('status')}"
            if output.get("status") == "error":
                line += f", code {output.get('code')} ({output.get('name')})"
            if output.get("why") is not None:
                line += f", why {output.get('why')}"
            self.say(line)
            if output.get("data") is not None:
                self.say(output["data"])
            self.printed.add(position)
            self.outputs.append(output)

    def send(self, texts):
        """Sends each of `texts`, each after the answer to the one before; an
        input that gets no answer ends the sends."""
        session, total = self.session, len(texts)
        for number, text in enumerate(texts, 1):
            self.say(f"sending   : input {number} of {total}; the runner sends it once the session has started, and "
                     "waits for the start to the order's start deadline")
            handle = session.send_input(text)
            self.sent = True
            self.inputs.append(handle)
            position = handle["position"]
            self.say(f"input     : {number} of {total} is input row {position}")
            left = session.remaining_seconds()
            seconds = left if self.args.timeout is None else min(left, self.args.timeout)
            answer = session.wait_output(handle, timeout=seconds)
            if answer is None:
                print(f"ecld-run: {NO_ANSWER.format(i=number, p=position, t=seconds)}", file=sys.stderr, flush=True)
                self.failed = True
                return
            if answer.get("status") == "ok" and answer.get("why") is None:
                self.answered += 1
            self.show(session.poll_outputs())

    def end(self, terminate):
        """The run's end: terminate(wait=True) with `terminate`, else
        close(wait=True); then the outputs one poll gives, the count's line
        and the summary."""
        session = self.session
        if terminate:
            self.say("ending    : terminate(); once this run's sends have ended the runner terminates the order where "
                     "it runs, then waits for the order's end and reads the summary")
        else:
            self.say("ending    : close(); once this run's sends have ended the runner sends the close row to a "
                     "session that takes inputs, waiting until the order's start deadline for a session that has not "
                     "started yet, then waits for the order's end and reads the summary")
        try:
            self.summary = session.terminate(wait=True) if terminate else session.close(wait=True)
        except Exception as e:
            self.error(e)
            self.left()
            return
        self.ended = True
        try:
            self.show(session.poll_outputs())
            self.status = session.get_status()
            self.say(f"rows      : {self.status.get('outputs')} output rows of the session on the chain; this run "
                     f"printed {len(self.outputs)} outputs")
        except Exception as e:
            self.error(e)
        try:
            self.show_summary()
        except Exception as e:
            self.error(e)

    def show_summary(self):
        summary = self.summary
        if summary is None:
            return
        code = summary.get("result_task_code_int")
        if code not in (None, 0):
            self.say(f"task code : {code} ({summary.get('result_task_code')})")
        self.say("result    :")
        self.say(summary.get("value"))
        rows = [handle["position"] if isinstance(handle, dict) else handle
                for handle in summary.get("unanswered") or []]
        if rows:
            self.say(f"unanswered: input rows {', '.join(str(row) for row in rows)}, which no output answers")

    def end_of(self, opened, keep_open):
        """The end the run makes after its sends, None for none: with
        --terminate a termination, with --close the close row; with neither,
        none where `keep_open`, else the close row where the run `opened` the
        session or a send_input of it answered a handle. A run that makes no
        end makes the close row after an error whose reason says the
        session takes no input (NO_INPUT_REASONS)."""
        if self.args.terminate:
            return "terminate"
        if self.args.close:
            return "close"
        if not keep_open and (opened or self.sent):
            return "close"
        return "close" if self.reason in NO_INPUT_REASONS else None

    def finish(self, texts, end):
        """The end `end` made (or, for None, the line of a session left as
        it stands), the JSON document with --json; answers the exit status."""
        session = self.session
        if end is None:
            self.left()
        else:
            self.end(end == "terminate")
        if self.args.json:
            print(json.dumps({"order_id": session.order_id, "do_request_id": session.request_id,
                              "inputs": self.inputs, "outputs": self.outputs, "summary": self.summary,
                              "status": self.status}, indent=2, default=str), flush=True)
        read = end is None or (self.ended and self.summary is not None
                               and (end == "terminate" or self.summary.get("success") is True))
        return 0 if not self.failed and self.answered == len(texts) and read else 1

    def through(self, texts, keep_open):
        """The run of a session it opened, from the handle on: the order's
        line and its note, the inputs, the end; answers the exit status."""
        session = self.session
        try:
            self.say(f"order     : {session.order_id} (DO request {session.request_id})")
            print(f"ecld-run: {ORDER_NOTE.format(o=session.order_id)}", file=sys.stderr, flush=True)
            self.send(texts)
        except Exception as e:
            self.error(e)
        return self.finish(texts, self.end_of(True, keep_open))

    def taken_up(self, texts, keep_open):
        """The run of a session attach_session() took up, from the handle
        on: the order's line, the session's inputs so far (handles()), its
        outputs, its state, the inputs, the end; answers the exit status."""
        session = self.session
        try:
            self.say(f"order     : {session.order_id} (DO request {session.request_id})")
            self.say(f"reading   : the session of order {session.order_id}; the runner waits for a read that holds "
                     "every row of it")
            self.inputs = list(session.handles())
            self.show(session.poll_outputs())
            self.status = session.get_status()
            status = self.status
            self.say(f"state     : running {status.get('running')}, session_status {status.get('session_status')}, "
                     f"terminated {status.get('terminated')}, remaining_seconds {status.get('remaining_seconds')}, "
                     f"input rows {status.get('inputs')}, output rows {status.get('outputs')}, unanswered input "
                     f"rows {status.get('unanswered')}; this run printed {len(self.outputs)} outputs")
            self.send(texts)
        except Exception as e:
            self.error(e)
        return self.finish(texts, self.end_of(False, keep_open))


def _open_session(args, out, runner_class, network, securelock, trustedzone, code, run_execution, private_key,
                  ipfs_token):
    """A session's run: the runner constructed with its lines shown, its
    key, its storage, connect(), the quote without --bid-wei, run_session()
    and the road of its handle (_SessionRun); answers the exit status."""
    runner = handler = run = None
    try:
        runner = runner_class(*network)
        handler = _runner_lines(runner, args.log_level, out)
        runner.set_private_key(private_key)
        runner.set_storage_ipfs(ipfs_api_url(args.ipfs), ipfs_token)
        runner.connect()
        resources = _build_resources(args, run_execution)
        if args.bid_wei is None:
            try:
                resources["max_price_per_cu_hour_wei"] = quoted_bid(runner, resources, securelock, trustedzone, out)
            except RuntimeError as e:
                print(f"ecld-run: {nothing_sent(e)}", file=sys.stderr)
                return 1
        print(f"resources : {resources}", file=out, flush=True)
        print("submitting the request... (it is added on chain and costs gas)", file=out, flush=True)
        try:
            session = runner.run_session(resources, securelock, SECURELOCK_PROTOCOL_VERSION, code, args.node,
                                         trustedzone_enclave=trustedzone)
        except Exception as e:
            print(f"ecld-run: run failed: {e}", file=sys.stderr, flush=True)
            left = _left_before_the_handle(runner)
            if left is not None:
                print(f"ecld-run: {left}", file=sys.stderr, flush=True)
            return 1
        run = _SessionRun(args, out, session)
        return run.through(args.send or [], run_execution["session"]["keepOpen"])
    except KeyboardInterrupt:
        if run is not None:
            text = HANDED_OVER + SESSION_LEFT.format(o=run.session.order_id)
        else:
            left = None if runner is None else _left_before_the_handle(runner)
            text = INTERRUPTED_SESSION if left is None else HANDED_OVER + left
        print(f"\necld-run: interrupted; {text}", file=sys.stderr, flush=True)
        return 130
    except Exception as e:
        print(f"ecld-run: run failed: {e}", file=sys.stderr, flush=True)
        return 1
    finally:
        if handler is not None:
            runner.logger.removeHandler(handler)


def _take_up(args, out, runner_class, network, keep_open, private_key, ipfs_token):
    """A run of --attach: the runner constructed with its lines shown, its
    key, its storage, connect(), the attach's line, attach_session() of the
    order --attach names, asked to approve it where the run was given --send
    and to approve nothing otherwise, the handle held to that order, and the
    road of the handle (_SessionRun.taken_up). An error of attach_session()
    and the line of a handle of another order (OTHER_ORDER) are printed with
    no line after them. Answers the exit status."""
    runner = handler = run = None
    try:
        runner = runner_class(*network)
        handler = _runner_lines(runner, args.log_level, out)
        runner.set_private_key(private_key)
        runner.set_storage_ipfs(ipfs_api_url(args.ipfs), ipfs_token)
        runner.connect()
        approve = bool(args.send)
        print(f"ecld-run: {(TAKING_UP if approve else READING).format(o=args.attach)}", file=sys.stderr, flush=True)
        try:
            session = runner.attach_session(args.attach, approve=approve)
        except Exception as e:
            print(f"ecld-run: {e}", file=sys.stderr, flush=True)
            return 1
        if session.order_id != args.attach:
            print(f"ecld-run: {OTHER_ORDER.format(h=session.order_id, o=args.attach)}", file=sys.stderr, flush=True)
            return 1
        run = _SessionRun(args, out, session)
        return run.taken_up(args.send or [], keep_open)
    except KeyboardInterrupt:
        order_id = args.attach if run is None else run.session.order_id
        print(f"\necld-run: interrupted; {HANDED_OVER}{SESSION_LEFT.format(o=order_id)}", file=sys.stderr,
              flush=True)
        return 130
    except Exception as e:
        print(f"ecld-run: {e}", file=sys.stderr, flush=True)
        return 1
    finally:
        if handler is not None:
            runner.logger.removeHandler(handler)


def _list_sessions(args, out, runner_class, network, private_key):
    """A run of --sessions: the runner constructed with its lines shown, its
    key, connect() and list_sessions(), a line for each entry, or with
    --json the entries as the runner gives them; answers the exit status."""
    runner = handler = None
    try:
        runner = runner_class(*network)
        handler = _runner_lines(runner, args.log_level, out)
        runner.set_private_key(private_key)
        runner.connect()
        entries = runner.list_sessions()
        if args.json:
            print(json.dumps(entries, indent=2, default=str), flush=True)
            return 0
        if not entries:
            print("sessions  : no session request of this wallet with a running order among the requests the RPC "
                  "answered for the hours list_sessions reads", file=out, flush=True)
        for entry in entries:
            keys = "held" if entry.get("keys_held") else "not held"
            print(f"session   : order {entry.get('order_id')} of DO request {entry.get('do_request_id')}, escrow "
                  f"{entry.get('escrow_wei')} wei, its keys {keys} in the runner's key store", file=out, flush=True)
        return 0
    except KeyboardInterrupt:
        print("\necld-run: interrupted; nothing was sent: --sessions reads the chain alone.", file=sys.stderr,
              flush=True)
        return 130
    except Exception as e:
        print(f"ecld-run: {e}", file=sys.stderr, flush=True)
        return 1
    finally:
        if handler is not None:
            runner.logger.removeHandler(handler)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ecld-run",
        description="Submit a payload to the Ethernity Cloud network and print the result, open a session and "
                    "give it inputs (--mode session), take a session order of this wallet up again (--attach), "
                    "or list the session requests of this wallet whose order is processing (--sessions). A "
                    "request costs gas and needs a funded key. Local sibling: ecld-test.",
    )
    parser.add_argument("code", nargs="*", help="payload, e.g. 'hello(\"World\")': one call of a backend function "
                        "with literal values (a script on a project of an unsafe network without saved state)")
    parser.add_argument("--file", "-f", help="read the payload from a file instead")
    parser.add_argument("--input", "-i", dest="input_file",
                        help="file whose content becomes a task's input dataset, ___etny_data_set___ (a session "
                             "takes its inputs with --send)")
    parser.add_argument("--input-text", dest="input_text",
                        help="literal string for a task's input dataset, ___etny_data_set___")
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
    parser.add_argument("--ipfs",
                        help="the Kubo RPC API a request's files and a session's inputs go to and a session's "
                             "outputs are read through, e.g. http://127.0.0.1:5001 (/api/v0 is appended when the "
                             "URL does not end in it); every run but --sessions needs it")
    parser.add_argument("--ipfs-token", dest="ipfs_token", default=None,
                        help="sent verbatim as the Authorization header to the API --ipfs names, "
                             "when it requires one (default: ECLD_IPFS_TOKEN)")
    parser.add_argument("--timeout", type=_whole_in("--timeout", 1, 2**63 - 1), default=None,
                        help="seconds ecld-run waits for a task's result, by the machine's clock (default: until "
                             "the runner's run ends); in a session the seconds of chain time it waits for each "
                             "answer at the most, which is waited for to the order's end without it. It bounds "
                             "neither the wait for a node, nor the wait for the session's start, nor the end's "
                             "wait for the summary")
    parser.add_argument("--log-level", default="WARNING",
                        help="the runner's log level on a task: ERROR|WARNING|INFO|DEBUG (default: WARNING); the "
                             "run of a session, one opened or one taken up, and --sessions print the runner's "
                             "lines of INFO and above, of DEBUG and above with DEBUG")
    parser.add_argument("--json", action="store_true",
                        help="print the result's JSON alone on the standard output, every other line "
                             "on the error output; the run of a session, one opened or one taken up, prints one "
                             "JSON document of its order_id, do_request_id, inputs, outputs, summary (null where "
                             "the run made no end) and status, and --sessions the runner's entries")
    # The flat resources of run()'s resources object.
    for flag, dest, default in RESOURCE_FLAGS:
        parser.add_argument(flag, dest=dest, type=_whole_in(flag, 1, MAX_RESOURCE), default=default,
                            metavar="N", help=f"1 to {MAX_RESOURCE} (default: {default})")
    # Execution flags (resources["execution"]): each overrides the EXEC_*
    # variable and the .config.json EXECUTION key of the same name; values are
    # parsed as EXEC_* strings are (the two boolean flags take no value) and
    # checked against the schema.
    ex = parser.add_argument_group("execution",
                                   "override .config.json's EXECUTION block and the EXEC_* variables")
    ex.add_argument("--mode", choices=("task", "session"), help="execution.mode; a task is sent through the "
                    "runner's run(), a session through its run_session(): the session is given the inputs --send "
                    "gives, then --close ends it by its close row and --terminate by a termination, --keep-open "
                    "or the execution's session.keepOpen leaves it as it stands, and with none of them the run "
                    "ends it by its close row")
    ex.add_argument("--duration-hours", "--duration", dest="duration_hours", metavar="HOURS",
                    help="the order duration, 1-65535")
    ex.add_argument("--parallelism", metavar="N", help="orders opened at once, each its own enclave")
    ex.add_argument("--max-gflops", dest="max_gflops", metavar="GFLOPS",
                    help="the largest node paid for, in GFLOPS (one CU is 100 GFLOPS); 0 = any node, "
                         "the escrow then counted for the network's gflopsMaxDefault")
    ex.add_argument("--headroom", metavar="PERCENT",
                    help="without --bid-wei, the per cent over the quoted price the bid takes, 0-100")
    ex.add_argument("--expected-inputs", dest="expected_inputs", metavar="N",
                    help="inputs the dApp expects to send per session, 1-256")
    ex.add_argument("--keep-open", dest="keep_open", action=argparse.BooleanOptionalAction, default=None,
                    help=KEEP_OPEN_HELP)
    ex.add_argument("--renew", action=argparse.BooleanOptionalAction, default=None,
                    help="open a new order on another node when the session expires with inputs pending")
    ex.add_argument("--max-renewals", dest="max_renewals", metavar="N", help="renewals allowed")
    ex.add_argument("--expected-commits", dest="expected_commits", metavar="N",
                    help="state commits the dApp makes per order, 0-256")
    ex.add_argument("--expected-new-keys", dest="expected_new_keys", metavar="N",
                    help="of those commits, the first commits of a state key, 0 to the commits")
    # The runner's settings (request_terms.SETTINGS), each passed when given.
    st = parser.add_argument_group("settings", "the runner's settings of the request, passed when given")
    helps = {
        "--bid-wei": "the bid per CU-hour, in wei of the network token, 1 to 2^88 - 1 (default: the "
                     "runner's quote_task: the quote's price and headroomPercent of it)",
        "--escrow-wei": "the most the request's add takes, in wei, 1 to 2^96 - 1",
        "--required-gflops": "the GFLOPS the request requires, 0 to 65535 (0: one CU)",
        "--gas-level": "the chain fee's gas level, 1e18 to 2^128 - 1 (default 1e18)",
        "--epc-mib": "the EPC the task needs, in MiB; the runner states it in units of 64 MiB",
        "--relays-per-hour": "addDORequestV2's relaysPerHour, 0 to 65535 (default: the execution's, "
                             "execution-spec.json relays.rule)",
    }
    for flag, dest, _, low, high in SETTING_FLAGS:
        st.add_argument(flag, dest=dest, type=_whole_in(flag, low, high), metavar="N", help=helps[flag])
    st.add_argument("--allow-marked-image", dest="allow_marked_image", action="store_true",
                    help="send the request when the image is marked likely broken")
    st.add_argument("--allow-large-files", dest="allow_large_files", action="store_true",
                    help="send a file above the network's file bound, whose checksum is not checked "
                         "against the file the operator delivers")
    se = parser.add_argument_group("session", SESSION_GROUP)
    se.add_argument("--send", action="append", metavar="TEXT",
                    help="one input of the session, repeated for each input: they are sent in the order given, "
                         "each after the answer to the one before, and each output is printed as its row gives "
                         "it; then the run ends the session as --close, --terminate and --keep-open say, and "
                         "with none of them by its close row. A text that begins with a dash is given as "
                         "--send=<text>")
    se.add_argument("--close", action="store_true", help=CLOSE_HELP)
    se.add_argument("--terminate", action="store_true", help=TERMINATE_HELP)
    se.add_argument("--attach", type=_whole_in("--attach", 0, 2**256 - 1), default=None, metavar="ORDER_ID",
                    help=ATTACH_HELP)
    se.add_argument("--sessions", action="store_true",
                    help="list the session requests of this wallet whose order is processing, as the runner's "
                         "list_sessions() reads them: each with its order, its DO request, its escrow and whether "
                         "this machine holds its keys. It needs no --ipfs, no payload and no securelock, and "
                         "sends nothing")
    return parser


def _run_network(args, parser, cfg):
    """(member, (network name, network type)) of the run, or None once the
    line of a network ecld-run refuses (_network_refusal) is printed; a name
    --unsafe finds no -unsafe variant of is a usage error."""
    try:
        looked_for = _network_looked_for(args.network, cfg, unsafe=args.unsafe)
    except ValueError as e:
        parser.error(str(e))
    member = _member_named(looked_for)
    refused = _network_refusal(looked_for, member)
    if refused is not None:
        print(f"ecld-run: {refused}", file=sys.stderr, flush=True)
        return None
    return member, _resolve_network(args.network, cfg, member)


def _runner_pox(network):
    """The PoX the loaded runner's own table names for `network`, the
    runner's (name, type): network_entry of ethernity_cloud_runner_py.runner,
    which the runner takes from its package's enums, and the entry's
    PROTOCOL_ADDRESS; None where the runner gives no table to read it from,
    its table holds no such network or the entry records no PoX."""
    runner_module = importlib.import_module("ethernity_cloud_runner_py.runner")
    entry_of = getattr(runner_module, "network_entry", None)
    if not callable(entry_of):
        return None
    try:
        return getattr(entry_of(*network), "PROTOCOL_ADDRESS", None) or None
    except ValueError:
        return None


def _pox_refusal(network):
    """Why a run on `network`, the runner's (name, type), ends before a key
    is asked for and a runner built: no member of this release's table is
    that network (NOT_A_ROW, status 2); the member's row holds no PoX
    (pox_check.no_contract, status 1); or the loaded runner's table names
    another PoX for it than the row, or none (RUNNER_POX, status 2). None
    where the two name one PoX, the letters' case apart."""
    from ethernity_cloud_sdk_py.commands import pox_check
    from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
    member = next((m for m in BlockchainNetworks if m.runner_network == tuple(network)), None)
    if member is None:
        return NOT_A_ROW.format(network=" ".join(network)), 2
    if not member.protocol_contract_address:
        return pox_check.no_contract(member), 1
    runner = _runner_pox(network)
    if (runner or "").lower() != member.protocol_contract_address.lower():
        named = f"the PoX {runner}" if runner else "no PoX"
        return RUNNER_POX.format(network=" ".join(network), runner=named, row=member.protocol_contract_address), 2
    return None


def _held_runner(network, runner_calls, handle_calls=None):
    """(EthernityCloudRunner of the loaded runner, None) where it holds the
    calls of the run (_loaded_runner), a task's with no `handle_calls` or a
    road of a session's, and its table names the PoX of the row of
    `network`, the runner's (name, type) (_pox_refusal); else (None, the
    exit status) once the line of the runner's module that does not import
    (status 1), of the call it lacks (status 2) or of the PoX (_pox_refusal)
    is printed."""
    try:
        runner_class, lacks = _loaded_runner(runner_calls, handle_calls)
    except Exception as e:
        print(f"ecld-run: {NO_RUNNER}: {e}", file=sys.stderr)
        return None, 1
    if lacks is not None:
        print(f"ecld-run: {lacks}", file=sys.stderr, flush=True)
        return None, 2
    refused = _pox_refusal(network)
    if refused is not None:
        print(f"ecld-run: {refused[0]}", file=sys.stderr, flush=True)
        return None, refused[1]
    return runner_class, None


def _attach_main(args, parser, out, ipfs_token):
    """ecld-run --attach: the network, the execution built for its
    session.keepOpen, the runner loaded and held to the calls of a run of
    --attach, the key, the network's line and the run (_take_up)."""
    cfg = _load_config()
    found = _run_network(args, parser, cfg)
    if found is None:
        return 1
    _, network = found
    try:
        run_execution = _build_execution(args, cfg, os.environ)
    except execution.ExecutionError as e:
        parser.error(str(e))
    runner_class, status = _held_runner(network, RUNNER_ATTACH_CALLS, ATTACH_HANDLE_CALLS)
    if runner_class is None:
        return status
    try:
        private_key = _resolve_private_key(cfg)
    except RuntimeError as e:
        print(f"ecld-run: {e}", file=sys.stderr)
        return 1
    print(f"network   : {network[0]}_{network[1]}", file=out, flush=True)
    return _take_up(args, out, runner_class, network, run_execution["session"]["keepOpen"], private_key,
                    ipfs_token)


def _sessions_main(args, parser, out):
    """ecld-run --sessions: the network, the runner loaded and held to
    list_sessions and the handle's calls, the key, the network's line and
    the list (_list_sessions)."""
    cfg = _load_config()
    found = _run_network(args, parser, cfg)
    if found is None:
        return 1
    _, network = found
    runner_class, status = _held_runner(network, RUNNER_SESSIONS_CALLS, HANDLE_CALLS)
    if runner_class is None:
        return status
    try:
        private_key = _resolve_private_key(cfg)
    except RuntimeError as e:
        print(f"ecld-run: {e}", file=sys.stderr)
        return 1
    print(f"network   : {network[0]}_{network[1]}", file=out, flush=True)
    return _list_sessions(args, out, runner_class, network, private_key)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if [args.close, args.terminate, args.keep_open is True].count(True) > 1:
        parser.error(TWO_ENDS)
    ipfs_given = bool((args.ipfs or "").strip())
    if args.sessions:
        if args.code or args.file or args.send or args.attach is not None or args.close or args.terminate:
            parser.error(SESSIONS_ALONE)
    elif args.attach is not None:
        if args.code or args.file:
            parser.error(ATTACH_PAYLOAD)
        if args.input_file is not None or args.input_text is not None:
            parser.error(DATASET_FLAGS)
        if not ipfs_given:
            parser.error(ATTACH_IPFS)
    elif not ipfs_given:
        parser.error(NO_IPFS)
    # An interrupt, end or hang-up signal raises KeyboardInterrupt, a run
    # started in the background with the interrupt ignored included.
    exit_on_interrupt()
    # With --json the standard output holds the result's JSON alone.
    out = sys.stderr if args.json else sys.stdout

    # dotenv, if present, so ENC_PRIVATE_KEY / NETWORK_* are available.
    try:
        from dotenv import load_dotenv
        load_dotenv(override=False)
    except Exception:
        pass

    env = os.environ.get
    ipfs_token = args.ipfs_token if args.ipfs_token is not None else env("ECLD_IPFS_TOKEN", "")
    if args.sessions:
        return _sessions_main(args, parser, out)
    if args.attach is not None:
        return _attach_main(args, parser, out, ipfs_token)

    # ---- payload ----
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
    found = _run_network(args, parser, cfg)
    if found is None:
        return 1
    member, (network_name, network_type) = found
    project = _cfg_or_env(cfg, "PROJECT_NAME")
    securelock = args.securelock or (
        member.securelock_name(project) if (member is not None and project) else project)
    # None where neither names one: run() then takes the network's default
    # trustedzone. It is never guessed from the securelock's name.
    trustedzone = (args.trustedzone or _trustedzone_for(member, cfg)
                   or _cfg_or_env(cfg, "TRUSTED_ZONE_IMAGE") or None)

    if not securelock:
        parser.error("no securelock enclave: set PROJECT_NAME in .config.json "
                     "(run ecld-init/ecld-publish) or pass --securelock.")

    try:
        run_execution = _build_execution(args, cfg, os.environ)
    except execution.ExecutionError as e:
        parser.error(str(e))
    sends = args.send or []
    session = run_execution["mode"] == "session"
    if not session and (sends or args.close or args.terminate):
        parser.error(SESSION_FLAGS)
    if session and (args.input_file is not None or args.input_text is not None):
        parser.error(DATASET_FLAGS)
    # Without --send a run of mode session opens the session alone where it
    # is to leave it open: keepOpen, and neither --close nor --terminate.
    if session and not sends and (args.close or args.terminate or not run_execution["session"]["keepOpen"]):
        parser.error(NO_SEND)
    # The payload of the project's own securelock is held to the form but on
    # a project that runs scripts on the run's network (runs_scripts).
    own_form = _own_securelock(args.securelock, member, project) and not (
        cfg is not None and member is not None and member.runs_scripts(cfg.saved_state()))
    relays_per_hour = _relays_per_hour(args, run_execution)
    if session:
        refused = _rows_refusal(len(sends), relays_per_hour, run_execution["durationHours"])
        if refused is None and own_form and _outside_the_form(code, session=True):
            refused = SESSION_FORM
        if refused is not None:
            print(f"ecld-run: {refused}", file=sys.stderr, flush=True)
            return 2
        runner_class, status = _held_runner((network_name, network_type), RUNNER_SESSION_CALLS, HANDLE_CALLS)
    else:
        if own_form and _outside_the_form(code):
            print(f"ecld-run: {NOT_ONE_CALL}", file=sys.stderr, flush=True)
            return 2
        # A run given --bid-wei asks no quote.
        calls = [call for call in RUNNER_TASK_CALLS if call != "quote_task" or args.bid_wei is None]
        runner_class, status = _held_runner((network_name, network_type), calls)
    if runner_class is None:
        return status

    try:
        private_key = _resolve_private_key(cfg)
    except RuntimeError as e:
        print(f"ecld-run: {e}", file=sys.stderr)
        return 1

    print(f"network   : {network_name}_{network_type}", file=out, flush=True)
    print(f"securelock: {securelock}  (protocol {SECURELOCK_PROTOCOL_VERSION})", file=out, flush=True)
    print(f"trustedzone: {trustedzone if trustedzone else '(runner default)'}", file=out, flush=True)
    print(f"payload   : {code!r}", file=out, flush=True)
    if session:
        print(f"inputs    : {len(sends)}", file=out, flush=True)
    else:
        print(f"input     : {'<empty>' if input_data is None else repr(input_data[:80])}", file=out, flush=True)
    print(f"execution : {json.dumps(run_execution)}", file=out, flush=True)
    print(f"relays/h  : {relays_per_hour}", file=out, flush=True)

    if session:
        return _open_session(args, out, runner_class, (network_name, network_type), securelock, trustedzone, code,
                             run_execution, private_key, ipfs_token)

    # ---- drive the runner ----
    try:
        runner = runner_class(network_name, network_type)
        try:
            runner.set_log_level(args.log_level)
        except Exception:
            pass
        runner.set_private_key(private_key)
        runner.set_storage_ipfs(ipfs_api_url(args.ipfs), ipfs_token)
        runner.connect()

        resources = _build_resources(args, run_execution)
        if args.bid_wei is None:
            try:
                resources["max_price_per_cu_hour_wei"] = quoted_bid(runner, resources, securelock, trustedzone, out)
            except RuntimeError as e:
                print(f"ecld-run: {nothing_sent(e)}", file=sys.stderr)
                return 1
        print(f"resources : {resources}", file=out, flush=True)
        print("submitting the request... (it is added on chain and costs gas)", file=out, flush=True)

        runner.run(resources, securelock, SECURELOCK_PROTOCOL_VERSION, code, args.node,
                   trustedzone_enclave=trustedzone, input_data=input_data)

        state = _print_progress(runner, args.timeout, out)
    except KeyboardInterrupt:
        print("\necld-run: interrupted; the order may still be processing on-chain.",
              file=sys.stderr)
        return 130
    except Exception as e:
        print(f"ecld-run: run failed: {e}", file=sys.stderr)
        return 1

    status = state.get("status")
    result = runner.get_result()
    if args.json:
        print(json.dumps(result, indent=2, default=str), flush=True)
    if isinstance(result, dict):
        # The order this result came from, so the run can be followed on
        # chain: the CAS validators' verdict is keyed by order id. A run that
        # ends in ERROR with a result is a task the enclave reported with a
        # non-zero task code; the result's value is its error report.
        print(f"order     : {runner.order_id} (DO request {runner.do_request_id})", file=out, flush=True)
        if not args.json:
            task_code = result.get("result_task_code_int")
            if task_code not in (None, 0):
                print(f"task code : {task_code} ({result.get('result_task_code')})", flush=True)
            print("result    :", flush=True)
            print(result.get("value"), flush=True)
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
