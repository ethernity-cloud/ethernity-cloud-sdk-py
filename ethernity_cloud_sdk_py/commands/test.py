"""ecld-test — run a payload locally, without SGX, exactly as the enclave would.

Executes the code string against the project's src/serverless/backend.py using
the SAME vendored executor (etny_exec.py) that ecld-build bakes into the
securelock enclave, with the same TaskStatus codes, and runs a plain task
alone. The payload is held to the form the securelock holds it to: one call
of a function of the backend, or of the SDK's result and read calls, with
literal values (payload_form); a payload outside it ends with task code 5.
On a project of a network whose securelock signs its own certificate that
keeps no saved state (BlockchainNetworks.runs_scripts) ecld-test tells the
executor that a script runs, as that securelock does, and the payload runs as
a script, with the ___etny_result___ / ___etny_data_set___ globals. Where the
project keeps saved state (.config.json ESR.enabled) ecld-test names the
local emulation's state registry in ESR_CONTRACT_ADDRESS for its own process
where the environment holds none.

This validates the CALL — function names, arguments, result wiring — before a
single on-chain request is paid for. It does not validate SGX attestation,
checksums, or encryption; those need a real (testnet) run.

Usage, from the project root (where .config.json lives):

    ecld-test 'hello("World")'                 # one-shot, in-process
    ecld-test --file payload.py
    ecld-test --input data.json 'process(___etny_data_set___)'
    ecld-test --input-text '{"x": 1}' 'process(___etny_data_set___)'

    ecld-test serve [--port 8745]              # local API for runner LOCAL mode

`serve` starts the local test API (commands/local/local_api.py, beside the
securelock's sources and outside its image) so a dApp can exercise its real
runner integration end to end: point the runner at LOCAL mode and every
runner.run() executes against this API instead of the blockchain.

Exit code 0 on TaskStatus SUCCESS, 1 otherwise.
"""

import argparse
import importlib.util
import json
import os
import sys

# The names of the task codes a securelock's result carries, the sixteen the
# trustedzones adopt of a securelock (their SECURELOCK_CODES); ecld-test and
# the local test API name a code by this table.
TASK_STATUS_NAMES = {
    0: "SUCCESS",
    1: "SYSTEM_ERROR",
    2: "KEY_ERROR",
    3: "SYNTAX_WARNING",
    4: "BASE_EXCEPTION",
    5: "PAYLOAD_NOT_DEFINED",
    6: "PAYLOAD_CHECKSUM_ERROR",
    7: "INPUT_CHECKSUM_ERROR",
    20: "SIGNATURE_ERROR",
    28: "IMPORT_ERROR",
    32: "CONFIG_ERROR",
    34: "ESR_GAS_LIMIT_EXCEEDED",
    35: "SECURITY_VIOLATION",
    36: "ESR_NONCE_VIOLATION",
    38: "ESR_COMMIT_LIMIT_EXCEEDED",
    61: "CONTENT_TOO_LARGE",
}

VENDORED_EXEC = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "commands", "pynithy", "build", "securelock", "src", "etny_exec.py",
)
# The securelock's form of a payload, beside the executor; ecld-run and
# ecld-build load it by this path.
PAYLOAD_FORM = os.path.join(os.path.dirname(VENDORED_EXEC), "payload_form.py")
# The local emulation, beside the securelock's sources: esr_local and
# local_api, imported by name with those sources.
LOCAL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "local")
# The variable that names a start's state registry (etny_exec
# named_state_registry).
STATE_REGISTRY_VARIABLE = "ESR_CONTRACT_ADDRESS"


def load_payload_form():
    """The securelock's payload_form, loaded by its file path; it imports
    the standard library alone."""
    spec = importlib.util.spec_from_file_location("ecld_payload_form", PAYLOAD_FORM)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _saved_state_on():
    """Whether the project of the current directory keeps saved state
    (Config.saved_state); False where the directory holds no .config.json or
    it does not load."""
    if not os.path.isfile(".config.json"):
        return False
    try:
        from ethernity_cloud_sdk_py.commands.config import Config
        cfg = Config(".config.json")
        cfg.load()
        return cfg.saved_state()
    except Exception:
        return False


def _scripts_run():
    """Whether the project of the current directory runs its payload as a
    script (BlockchainNetworks.runs_scripts): its .config.json names a
    network of this release (BLOCKCHAIN_NETWORK) whose securelock signs its
    own certificate, and saved state is off; False where the directory
    holds no .config.json, it does not load or it names no network of this
    release."""
    if not os.path.isfile(".config.json"):
        return False
    try:
        from ethernity_cloud_sdk_py.commands.config import Config
        from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
        cfg = Config(".config.json")
        cfg.load()
        member = BlockchainNetworks.member_of(cfg.read("BLOCKCHAIN_NETWORK"))
        return member is not None and member.runs_scripts(cfg.saved_state())
    except Exception:
        return False


def _name_local_registry():
    """On a project that keeps saved state, where the process's environment
    holds no ESR_CONTRACT_ADDRESS, sets it to the registry the local
    emulation configures the state module with (esr_local.LOCAL_REGISTRY),
    so that the executor's start names a state registry
    (etny_exec.named_state_registry) as the start of the project's
    securelock does. The environment is changed in no other way: a value
    the shell set, an empty one among them, stands."""
    if not _saved_state_on() or STATE_REGISTRY_VARIABLE in os.environ:
        return
    if LOCAL_DIR not in sys.path:
        sys.path.insert(0, LOCAL_DIR)
    vendored_dir = os.path.dirname(os.path.normpath(VENDORED_EXEC))
    if vendored_dir not in sys.path:
        sys.path.insert(0, vendored_dir)
    import esr_local
    os.environ[STATE_REGISTRY_VARIABLE] = esr_local.LOCAL_REGISTRY


def _load_enclave_executor(project_src):
    """Import the vendored etny_exec with the project's backend on sys.path.

    The vendored module does `import serverless.backend` at import time, so the
    project's src/ directory must be first on sys.path before loading it. A
    serverless module imported before is dropped, so that the executor loads
    the backend of `project_src`.
    """
    for mod in ("serverless", "serverless.backend"):
        sys.modules.pop(mod, None)

    if project_src and os.path.isdir(project_src):
        sys.path.insert(0, project_src)

    # The vendored securelock src dir must be importable BY NAME so the backend's
    # `from ecld_state import StateRegistry` resolves exactly as it does inside
    # the enclave, and the local ESR emulator (esr_local) beside it.
    vendored_dir = os.path.dirname(os.path.normpath(VENDORED_EXEC))
    for directory in (LOCAL_DIR, vendored_dir):
        if directory not in sys.path:
            sys.path.insert(0, directory)

    path = os.path.normpath(VENDORED_EXEC)
    if not os.path.isfile(path):
        raise RuntimeError(f"vendored enclave executor not found at {path}")
    spec = importlib.util.spec_from_file_location("_ecld_local_etny_exec", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# A well-known dev/test Ethereum address used when nothing else is configured
# (the first Hardhat/Anvil account -- recognizable and clearly not real funds).
DEFAULT_TEST_CALLER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"


def _resolve_caller(explicit=None):
    """The task caller for local runs -- the DEVELOPER'S address, mirroring the
    trustedzone-attested DO owner the real securelock receives (available to any
    payload via task_caller(), and used by the ESR ACL). Resolution order:

      1. --caller / ECLD_TEST_CALLER (explicit override).
      (a) WALLET_ADDRESS stored in plain text in .config.json (written at
          publish time) -- used directly.
      (b) A plaintext private key in ECLD_PRIVATE_KEY -> derive the address.
      (c) An ENCRYPTED private key (ENC_PRIVATE_KEY in .config.json) -> derive,
          asking for the password (ECLD_KEY_PASSWORD, else an interactive prompt).
      Otherwise -> DEFAULT_TEST_CALLER (a well-known dev address).

    Also persists a resolved address to WALLET_ADDRESS so later runs skip the
    key handling entirely.
    """
    explicit = explicit or os.environ.get("ECLD_TEST_CALLER")
    if explicit:
        return explicit.strip()

    try:
        from ethernity_cloud_sdk_py.commands.config import Config
        cfg = Config(".config.json")
        cfg.load()
    except Exception:
        cfg = None

    # (a) plaintext address already stored
    if cfg is not None:
        addr = cfg.read("WALLET_ADDRESS")
        if addr:
            return str(addr).strip()

    try:
        from ethernity_cloud_sdk_py.commands.private_key import PrivateKeyManager
        priv = os.environ.get("ECLD_PRIVATE_KEY", "").strip()  # (b)
        if not priv and cfg is not None:                        # (c)
            enc = cfg.read("ENC_PRIVATE_KEY")
            if enc:
                pwd = os.environ.get("ECLD_KEY_PASSWORD")
                if pwd is None:
                    try:
                        import getpass
                        pwd = getpass.getpass(
                            "Private key password (to derive your developer "
                            "address; blank to use the default test address): ")
                    except Exception:
                        pwd = ""
                if pwd:
                    priv = PrivateKeyManager(pwd).decrypt_private_key(enc)
        if priv:
            addr = PrivateKeyManager("").extract_address_from_private_key(priv)
            # Persist so later runs are password-free (dev-address setup).
            if cfg is not None:
                try:
                    cfg.write("WALLET_ADDRESS", addr)
                except Exception:
                    pass
            return addr
    except Exception:
        pass

    # Nothing configured -> a stable default so local tests still have a caller.
    print(f"[ecld-test] no developer address configured; using default test "
          f"caller {DEFAULT_TEST_CALLER} (set ECLD_TEST_CALLER or WALLET_ADDRESS)")
    return DEFAULT_TEST_CALLER


def _serve(project_src, host, port, caller=None):
    """Start the local test API (commands/local/local_api.py) with the project backend."""
    for mod in ("serverless", "serverless.backend", "etny_exec", "local_api"):
        sys.modules.pop(mod, None)
    vendored_dir = os.path.dirname(os.path.normpath(VENDORED_EXEC))
    if project_src and os.path.isdir(project_src):
        sys.path.insert(0, project_src)
    sys.path.insert(0, LOCAL_DIR)
    sys.path.insert(0, vendored_dir)
    _name_local_registry()
    import local_api  # noqa: E402  (resolved from commands/local)
    if _scripts_run():
        local_api.etny_exec.let_scripts_run()

    backend_path = os.path.join(project_src, "serverless", "backend.py")
    if os.path.isfile(backend_path):
        print(f"backend : {backend_path}")
    else:
        print("backend : none found — serving with bare globals, like a stock enclave")
    try:
        local_api.serve(host=host, port=port, caller=caller, esr=True)
    except KeyboardInterrupt:
        print("\n[local-api] stopped")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="ecld-test",
        description="Run a payload locally with the enclave's own executor (no SGX, no gas).",
    )
    parser.add_argument("code", nargs="*", help="payload, e.g. 'hello(\"World\")': one call of a backend function "
                        "with literal values (a script on a project of an unsafe network without saved state) — or "
                        "the subcommand 'serve'")
    parser.add_argument("--file", "-f", help="read the payload from a file instead")
    parser.add_argument("--input", "-i", dest="input_file", help="file whose content becomes ___etny_data_set___")
    parser.add_argument("--input-text", dest="input_text", help="literal string for ___etny_data_set___")
    parser.add_argument("--expect", help="expected result: the value the task returned (the envelope's data), "
                                         "or the full result string; exit non-zero on mismatch (ECLD_TEST_EXPECT)")
    parser.add_argument("--src", default="src", help="project source dir containing serverless/backend.py (default: src)")
    parser.add_argument("--host", default="127.0.0.1", help="serve: bind address (default 127.0.0.1); on any "
                        "address the server answers requests from this machine's loopback alone")
    parser.add_argument("--port", type=int, default=8745, help="serve: port (default 8745)")
    parser.add_argument("--caller", help="task caller address (default: your developer address; ECLD_TEST_CALLER)")
    args = parser.parse_args(argv)

    caller = _resolve_caller(args.caller)

    if args.code and args.code[0] == "serve":
        return _serve(os.path.abspath(args.src), args.host, args.port, caller=caller)

    # The flags' variables of the environment: flag -> env -> error/prompt-free default.
    env = os.environ.get
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            payload = fh.read()
    elif args.code:
        payload = " ".join(args.code)
    elif env("ECLD_TEST_CODE", "").strip():
        payload = env("ECLD_TEST_CODE").strip()
    else:
        parser.error("provide a payload string, --file, or ECLD_TEST_CODE")

    input_data = None
    if args.input_file is not None and args.input_text is not None:
        parser.error("--input and --input-text are mutually exclusive")
    if args.input_file is not None:
        with open(args.input_file, encoding="utf-8") as fh:
            input_data = fh.read()
    elif args.input_text is not None:
        input_data = args.input_text
    elif env("ECLD_TEST_INPUT") is not None:
        input_data = env("ECLD_TEST_INPUT")

    expected = args.expect if args.expect is not None else env("ECLD_TEST_EXPECT")

    project_src = os.path.abspath(args.src)
    backend_path = os.path.join(project_src, "serverless", "backend.py")
    if os.path.isfile(backend_path):
        print(f"backend : {backend_path}")
    else:
        # Same situation as targeting a stock enclave (e.g. etny-pynithy-testnet):
        # only ___etny_result___ / ___etny_data_set___ are in scope.
        print("backend : none found — running with bare globals, like a stock enclave")

    _name_local_registry()
    executor = _load_enclave_executor(project_src)
    if _scripts_run():
        executor.let_scripts_run()

    # ESR emulation ON by default so a state-using backend runs locally exactly
    # as it would in an ESR-enabled enclave (no chain, node, or SGX): the task
    # is a run of the state module of its own (esr_local.install: the counts,
    # the turns, the caller, the registry open) over the store and the
    # registry the project's .ecld-esr-local.*.json hold, finished before its
    # result. The caller (default: your developer address) is the run's, so
    # task_caller() and the state ACL behave as they do on-chain.
    state = None
    try:
        import ecld_state
        import esr_local
        esr_local.install(ecld_state, caller=caller, file_prefix=".ecld-esr-local")
        state = ecld_state
        print(f"esr     : local emulation ON   caller {caller or '(none)'}")
    except Exception as e:
        print(f"esr     : emulation unavailable ({e})")

    print(f"payload : {payload!r}")
    print(f"input   : {'<empty>' if input_data is None else repr(input_data[:80])}")
    print("--- enclave executor ---")
    code, result = executor.execute_task_v3(payload, input_data)
    if state is not None and state.finish():
        code, result = executor.TaskStatus.SECURITY_VIOLATION, state.FORGED_RUN_TEXT
    print("--- end ---")

    name = TASK_STATUS_NAMES.get(code, f"UNKNOWN_{code}")
    print(f"task code: {code} ({name})")
    print(f"result   : {result!r}")
    if code != 0:
        print(
            "\nThis is the code the network would record for the task: an order whose"
            "\nprogram fails is paid as run. Fix locally, then submit."
        )
        return 1
    if expected is not None:
        actual = result if isinstance(result, str) else repr(result)
        if actual != expected and _envelope_data(actual) != expected:
            print(f"\nEXPECT MISMATCH:\n  expected: {expected!r}\n  actual  : {actual!r}")
            return 1
        print("expect   : matched")
    return 0


def _envelope_data(result):
    """The value the task returned, as a string, when `result` is an ecld
    result envelope ({"ecld": 1, "type": ..., "data": ...}); None otherwise.
    text and base64 data are the string as encoded, json data is compact JSON.
    """
    try:
        envelope = json.loads(result)
    except (TypeError, ValueError):
        return None
    if not isinstance(envelope, dict) or envelope.get("ecld") != 1:
        return None
    data = envelope.get("data")
    if envelope.get("type") == "json":
        return json.dumps(data, separators=(",", ":"))
    return data if isinstance(data, str) else str(data)


if __name__ == "__main__":
    sys.exit(main())
