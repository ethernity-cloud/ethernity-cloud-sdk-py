"""The run of a program in the securelock and its end.

A payload is held to the form of payload_form and the executor makes its
one call itself (form_held); on a start that keeps no saved state of a
securelock that told the executor that a script runs (let_scripts_run) a
payload runs as a script (Exec). program_end
turns the end of a run, a task's, a session's first run and a step's, into a
code and a text. A result is what ecld_result makes alone (ProgramResult);
every other exit and error is the program's failure under the code of its
class, with its own text. text_bytes writes a text as it leaves the
securelock."""
import os.path
import ast
import asyncio
import json
import logging
import math
import threading
import traceback

import payload_form
from log_text import error_class

# If the serverless backend fails to import, remember WHY. Previously any
# import failure was silently swallowed (backend = None), so every task then
# died later with a misleading "name 'X' is not defined" — a missing module in
# requirements.txt or a top-level-style import inside backend.py (the enclave
# loads it as the package `serverless.backend`) took many builds to diagnose.
# Only a genuinely absent backend (no serverless module at all) stays silent:
# that is the stock-enclave configuration, where payloads are self-contained.
_backend_import_error = None
try:
    import serverless.backend as backend
except ModuleNotFoundError as e:
    backend = None
    if e.name not in ("serverless", "serverless.backend"):
        _backend_import_error = f"{type(e).__name__}: {e}"
except BaseException as e:  # SyntaxError, ValueError at import time, etc.
    backend = None
    _backend_import_error = f"{type(e).__name__}: {e}"

sdkFunctions = {}
if backend is not None:
    for func in backend.__dict__.keys():
        if func not in backend.__builtins__.keys() and func not in [
            "__file__",
            "__cached__",
            "__builtins__",
        ]:
            sdkFunctions.update({func: backend.__dict__[func]})


def _encode_result_data(data):
    """Automatic encoding for task results (single code path for all results).

    Returns (type, encoded): JSON-serializable values ride as JSON, strings as
    text, bytes-like as base64. Anything else is JSON-dumped with a stringify
    fallback -- a task result never fails on encoding.
    """
    import base64 as _b64
    if isinstance(data, (bytes, bytearray, memoryview)):
        return "base64", _b64.b64encode(bytes(data)).decode("ascii")
    if isinstance(data, str):
        return "text", data
    try:
        json.dumps(data)
        return "json", data
    except (TypeError, ValueError):
        try:
            return "json", json.loads(json.dumps(data, default=str))
        except Exception:
            return "text", str(data)


def finite(value):
    """`value` with every float in it that is NaN or an infinity, at any
    depth of its dicts, lists and tuples, as None: JSON (RFC 8259) has no
    such number, and a text that holds one is no JSON text."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {key: finite(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [finite(item) for item in value]
    return value


class ProgramResult(BaseException):
    """The end of a program that ecld_result makes, the one end that is a
    result: `text` the result's text, `value` the data it was made of. A
    class of its own, neither an Exception nor a SystemExit, which the
    program's handlers of those do not take."""

    def __init__(self, text, value):
        super().__init__(text)
        self.text = text
        self.value = value


def _result(data, esr):
    """Ends the program with the result of `data` and the `esr` attachment:
    the envelope {"ecld": 1, "type": ..., "data": ..., "esr": ...} as JSON,
    NaN and the infinities null (finite)."""
    rtype, rdata = _encode_result_data(data)
    envelope = finite({"ecld": 1, "type": rtype, "data": rdata, "esr": esr})
    raise ProgramResult(json.dumps(envelope, default=str, allow_nan=False), data)


def ecld_result(data=None, *, state=True, keys=None):
    """Return a task result (THE way to end a task).

    Builds the structured result envelope and terminates execution with it
    (ProgramResult):

        {"ecld": 1, "type": "json"|"text"|"base64", "data": ..., "esr": ...}

    - `data` is encoded automatically (see _encode_result_data).
    - `state=True` (default) attaches the ESR state of every key this task
      touched; `state="meta"` attaches {key, version, cid} without the state
      payload; `state=False` attaches nothing.
    - `keys=[...]` restricts the attachment to those keys, force-reading any
      the task did not touch.

    ESR attachment is best-effort: an ESR-disabled build (or any attachment
    error) yields `esr: null`, never a failed task. In a session's input
    handler ecld.result(x) answers what `return x` answers.
    """
    esr = None
    if state or keys:
        try:
            import ecld_state
            esr = ecld_state.ledger_snapshot(include_state=(state is True), keys=keys)
        except Exception:
            esr = None
    _result(data, esr)


def ___etny_result___(data):
    """Legacy alias: same builder, ESR attachment off -- today's behavior."""
    return ecld_result(data, state=False)


def esr_fetch(*keys):
    """Standard state-fetch task body: no computation, just attach state.

    The runner's cache-gated read submits this on a cache miss, so dApps never
    write their own read function: `esr_fetch("profile-7")`. The state is
    read here, not as ecld_result's best-effort attachment: what a read
    raises (a key the caller may not read, a read of the chain or of the
    store that fails) is raised, the program's failure.
    """
    import ecld_state
    _result(None, ecld_state.ledger_snapshot(include_state=True, keys=list(keys) or None))


# The SDK's calls of a payload held to the form that this module holds, by
# the name payload_form gives them; the read calls are ecld_state's.
_OWN_CALLS = {"___etny_result___": ___etny_result___, "ecld_result": ecld_result, "esr_fetch": esr_fetch}


class TaskStatus:
    SUCCESS = 0
    SYSTEM_ERROR = 1
    KEY_ERROR = 2
    SYNTAX_WARNING = 3
    BASE_EXCEPTION = 4
    PAYLOAD_NOT_DEFINED = 5
    PAYLOAD_CHECKSUM_ERROR = 6
    INPUT_CHECKSUM_ERROR = 7
    # An object of the hand-over that does not open under its direction's
    # key (spec handover.json securelock: code 20 at the securelock), as the
    # trustedzone's SIGNATURE_ERROR.
    SIGNATURE_ERROR = 20
    # Extended diagnostics (match the trustedzone's extended enum): the
    # serverless backend failed to import inside the enclave, so none of its
    # functions exist. Reported eagerly with the original import error instead
    # of letting every call die as "name 'X' is not defined".
    IMPORT_ERROR = 28
    # A required enclave config value is present but EMPTY (e.g. an ESR
    # address that was never baked into the sealed image). Reported eagerly
    # with the variable named, instead of a confusing downstream crash.
    CONFIG_ERROR = 32
    # More state commits, or first commits of a state key, than the request
    # declared (pox-smart-contract-litvm spec/gas-table.json rules.declared).
    ESR_GAS_LIMIT_EXCEEDED = 34
    # A state commit was authorized under a caller other than the task's
    # submitter (the in-enclave ownership check was bypassed). Set by the
    # securelock when it detects a forged commit caller, and independently by
    # the trustedzone re-adjudication.
    SECURITY_VIOLATION = 35
    # A save under an idempotency number that is not the next one: state
    # unchanged (StateNonceError, spec session-commits.json idempotency).
    ESR_NONCE_VIOLATION = 36
    # The 257th save of a run (StateLimitError; MAX_COMMITS_PER_TASK of
    # ecld_state.py).
    ESR_COMMIT_LIMIT_EXCEEDED = 38
    # A save that would bring its envelope past the bound the trustedzone
    # takes (StateBoundError, spec handover.json texts.tooLarge).
    CONTENT_TOO_LARGE = 61


# The answer of named_state_registry once asked, None before the first ask,
# and the lock it is taken under.
_named_state_registry = None
_named_state_registry_lock = threading.Lock()


def named_state_registry():
    """The state registry this start names: the value of ESR_CONTRACT_ADDRESS
    in the process's environment, stripped, the empty text where it holds
    none. Read at the first ask; every later ask of the process answers the
    same text, whatever the environment holds then. A start keeps saved state
    where the answer is not empty: the state module is configured with it,
    the identity key is kept past the start's first lines and a payload is
    held to the form of payload_form (form_held)."""
    global _named_state_registry
    with _named_state_registry_lock:
        if _named_state_registry is None:
            _named_state_registry = os.environ.get("ESR_CONTRACT_ADDRESS", "").strip()
        return _named_state_registry


# Whether the securelock's own code told the executor that a payload of a
# start that keeps no saved state runs as a script (let_scripts_run), the
# answer of form_held, None before its first ask, and the lock both are
# taken under.
_scripts_run = False
_form_held = None
_form_lock = threading.Lock()


def let_scripts_run():
    """Tells the executor that a payload of a start that keeps no saved
    state runs as a script. The securelock's main block tells it once,
    before the program's first run, where its build signs its own
    certificate (build_road); an executor that was not told holds every
    payload to the form, and a word given once form_held was first asked
    changes nothing."""
    global _scripts_run
    with _form_lock:
        _scripts_run = True


def form_held():
    """Whether a payload is held to the form of payload_form: on a start
    that keeps saved state (named_state_registry), and on a start whose
    executor was not told that a script runs (let_scripts_run). Answered at
    the first ask; every later ask of the process answers the same."""
    global _form_held
    with _form_lock:
        if _form_held is None:
            _form_held = bool(named_state_registry()) or not _scripts_run
        return _form_held


def _empty_required_config():
    """Names of *_ADDRESS-style enclave config vars that are set but empty.

    The enclave is sealed: env can only come from the image, so a present-but-
    empty required value is always a build/render defect, never a runtime
    choice. ESR_* vars only exist when the project enabled ESR at build time.
    """
    required = ("ESR_CONTRACT_ADDRESS",)
    return [name for name in required
            if name in os.environ and not os.environ[name].strip()]


def execute_task_v3(payload_data, input_data, globals=None):
    """(code, text) of a run of the payload, a task's or, where `globals`
    is the session's exec globals, a session's first. A required config
    value that is empty ends it under CONFIG_ERROR, and a backend that did
    not import under IMPORT_ERROR, before the payload is looked at. Where
    form_held the payload is held to the form of payload_form (_formed_run);
    elsewhere it runs as a script (Exec) in `globals`, or in a task's own
    (session_base_globals) where None."""
    missing = _empty_required_config()
    if missing:
        return (
            TaskStatus.CONFIG_ERROR,
            "ENCLAVE CONFIG ERROR: required value(s) empty inside the enclave: "
            + ", ".join(missing)
            + " | The enclave is sealed, so this value had to be baked at build"
            + " time and was not. Re-run ecld-build (it validates ESR config)"
            + " and republish.",
        )
    if _backend_import_error is not None:
        return (
            TaskStatus.IMPORT_ERROR,
            "BACKEND IMPORT ERROR: " + _backend_import_error
            + " | The serverless backend failed to import inside the enclave, so"
            + " none of its functions are available. Common causes: a module"
            + " missing from src/serverless/requirements.txt, or a top-level"
            + " import inside backend.py (the enclave loads it as the package"
            + " 'serverless.backend' - use relative imports for sibling modules).",
        )
    if form_held():
        return _formed_run(payload_data, input_data, globals)
    return Exec(payload_data, input_data, globals=session_base_globals() if globals is None else globals)


# The backend's table (payload_form.backend_table), computed at the first
# payload held to the form and held; the lock it is computed under.
_table = None
_table_lock = threading.Lock()


def _backend_table():
    global _table
    with _table_lock:
        if _table is None:
            _table = payload_form.backend_table(backend)
        return _table


def completed(value):
    """`value`; where it is a coroutine (an async def's), the value it ends
    with, run to its end on the calling thread (asyncio.run)."""
    return asyncio.run(value) if asyncio.iscoroutine(value) else value


def completing(function):
    """The function that calls `function` and answers completed() of its
    value."""
    return lambda *args, **kwargs: completed(function(*args, **kwargs))


def _called(call):
    """The value of a payload's call (payload_form.Call), completed: a
    function of the backend's table, or the SDK's function its name names
    (_OWN_CALLS, else the read call of ecld_state); the value of its inner
    call first, as its first positional argument."""
    if call.kind == "backend":
        function = call.callee
    elif call.callee in _OWN_CALLS:
        function = _OWN_CALLS[call.callee]
    else:
        import ecld_state
        function = getattr(ecld_state, call.callee)
    args = call.args if call.inner is None else (_called(call.inner),) + call.args
    return completed(function(*args, **call.kwargs))


def _run_call(call):
    """Makes the payload's one call: a result function ends the program with
    its result; any other value is the result ___etny_result___ makes of it,
    a str as it stands, None as the empty text, any other value its JSON."""
    value = _called(call)
    ___etny_result___(value if isinstance(value, str) else "" if value is None else json.dumps(value, default=str))


def _formed_run(payload_data, input_data, globals):
    """(code, text) of a run of a payload held to the form (form_held).
    The payload is held to the form of payload_form, a session's where
    `globals` is the session's exec globals, with the backend's table and
    `input_data` as the input's value. A payload outside the form ends under
    PAYLOAD_NOT_DEFINED over PAYLOAD_REFUSED_TEXT, the log naming nothing of
    it. A session's assignment sets the slot it names in `globals` to the
    table's function and ends as the run of an assignment ends; a call is
    made by the executor (_run_call), its end that of program_end."""
    held = payload_form.held(payload_data, _backend_table(), input_data, session=globals is not None)
    if held is None:
        logging.error("payload refused: it is not of the form this securelock takes")
        return TaskStatus.PAYLOAD_NOT_DEFINED, payload_form.PAYLOAD_REFUSED_TEXT
    if isinstance(held, payload_form.Slot):
        if held.slot == payload_form.SLOT_NAME:
            globals[payload_form.SLOT_NAME] = held.handler
        else:
            globals[payload_form.HANDLE].on_input = held.handler
        return program_end(lambda: ___etny_result___(""))
    return program_end(lambda: _run_call(held))


class _Ecld:
    """The handle a script's globals hold as `ecld` (session_base_globals),
    a namespace over the names a script reaches beside it:

        ecld.result(value)        # end the task with a result (+ESR state)
        ecld.input                # the request's input (___etny_data_set___)
        ecld.caller               # the data owner's wallet (msg.sender-style)
        ecld.on_input = fn        # session input handler (___etny_on_input___)
        ecld.state.get(k) / .commit(k, v) / .grant(...) / ...   # ESR
        ecld.fetch("k1", "k2")    # standard state-fetch task body

    The names ___etny_result___, ___etny_data_set___, ___etny_on_input___,
    task_caller and esr_* stand beside it. `input` is set per run by the
    executor. A payload held to the form is one call or one assignment
    (payload_form): it names ecld.result and ecld.fetch as callees,
    ecld.input as an argument and ecld.on_input as a session's slot, and the
    executor sets that slot of a session's handle.
    """

    def __init__(self):
        self.result = ecld_result
        self.fetch = esr_fetch
        self.input = None          # set by Exec() when input_data is present
        self.on_input = None       # session handler slot (_resolve_handler)
        self.state = None          # StateRegistry-style handle if ESR present
        self._caller_fn = None     # bound to ecld_state.task_caller if present

    @property
    def caller(self):
        """The verified wallet that submitted this task (msg.sender-style),
        or None in a non-ESR build / local test. Live: reads the attested
        caller at access time, not at scope-build time."""
        fn = self._caller_fn
        try:
            return fn() if callable(fn) else None
        except Exception:
            return None


def session_base_globals():
    """The exec globals of a script's run (Exec). Public so the session
    executor (etny_session_exec) builds ONE persistent dict for a session:
    a script's state lives in it across streamed inputs; where the payload
    is held to the form the executor sets its handler slot alone
    (_formed_run)."""
    ecld = _Ecld()
    base_globals = {
        "___etny_result___": ___etny_result___,   # legacy alias (no ESR)
        "ecld_result": ecld_result,               # the result API (bare)
        "esr_fetch": esr_fetch,                   # standard state-fetch task
        "ecld": ecld,                             # the namespaced handle
        **sdkFunctions,
    }
    # State ownership / ACL API (present only in ESR-enabled builds). Enforced
    # inside ecld_state against the trustedzone-attested caller.
    try:
        import ecld_state as _ecld_state
        base_globals.setdefault("task_caller", _ecld_state.task_caller)
        for _name in ("esr_grant", "esr_revoke", "esr_set_public_read",
                      "esr_transfer", "esr_owner", "esr_acl", "esr_nonce"):
            base_globals.setdefault(_name, getattr(_ecld_state, _name))
        # Mirror the ESR surface onto the namespaced handle. `caller` is a live
        # property that calls task_caller() at access time (see _Ecld.caller).
        ecld._caller_fn = _ecld_state.task_caller
        try:
            ecld.state = _ecld_state.StateRegistry()
        except Exception:
            ecld.state = None
    except Exception:
        pass
    return base_globals

def Exec(payload_data, input_data, globals=None, locals=None):
    """(code, text) of the run of the payload `payload_data` with
    `input_data` in `globals` and `locals` (program_end);
    PAYLOAD_NOT_DEFINED where there is no payload."""
    if globals is None:
        globals = {}
    if locals is None:
        locals = globals

    if payload_data is None:
        return TaskStatus.PAYLOAD_NOT_DEFINED, "Could not find the source file to execute"
    return program_end(lambda: _run_payload(payload_data, input_data, globals, locals))


def _run_payload(payload_data, input_data, globals, locals):
    """Runs the payload's statements, `input_data` as ___etny_data_set___
    and ecld.input; the value of a statement that is an expression, where it
    is not None, is an output. Ends with the result of the outputs joined by
    line ends (___etny_result___), each a str as it stands and any other
    value its JSON, unless the program ended first."""
    if input_data is not None:
        globals["___etny_data_set___"] = input_data   # legacy name
        _ecld = globals.get("ecld")
        if _ecld is not None:
            _ecld.input = input_data                  # ecld.input
    module = ast.parse(payload_data)
    outputs = []
    for node in module.body:
        if isinstance(node, ast.Expr):
            expr_code = compile(ast.Expression(node.value), filename="<ast>", mode="eval")
            outputs.append(eval(expr_code, globals, locals))
        else:
            exec(compile(ast.Module([node], type_ignores=[]), filename="<ast>", mode="exec"), globals, locals)
    rendered = [out if isinstance(out, str) else json.dumps(out, default=str)
                for out in outputs if out is not None]
    ___etny_result___("\n".join(rendered))


def render(value):
    """A step's answer of the value its handler returned or ended with
    (ecld.result): the empty text for None, a str as it stands, any other
    value its JSON, a value JSON has no form for its str(), NaN and the
    infinities null."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return json.dumps(finite(value), default=str, allow_nan=False)


def text_bytes(text):
    """The bytes a text leaves the securelock as (spec output-seal.json
    writer.envelope, a result's bytes): UTF-8, a lone surrogate as a
    backslash, the letter u and four lower-case hex digits; a value that is
    no str as its str()."""
    return (text if isinstance(text, str) else str(text)).encode("utf-8", "backslashreplace")


def program_end(call, step=False):
    """(code, text) of the end of call(), a run of the program: the one
    function of a task's run and of a session's first run (Exec) and of a
    session's step (`step`).

    A result is what ecld_result makes alone (ProgramResult): code 0 and its
    text; a step's text is the answer `render` gives of its value, the
    answer a return of that value gives. A SystemError raised while a
    ProgramResult unwinds (its context or cause) leaves that result: a
    native extension can raise one during the unwind. Every other exit and
    error is the program's failure (_failure)."""
    try:
        try:
            value = call()
            text = None
        except ProgramResult as result:
            value, text = result.value, result.text
        except SystemError as error:
            result = _chained_result(error)
            if result is None:
                raise
            value, text = result.value, result.text
        return TaskStatus.SUCCESS, render(value) if step or text is None else text
    except BaseException as error:
        return _failure(error)


def _chained_result(error):
    """The ProgramResult the SystemError `error` was raised during the
    unwind of (its context or cause), None where there is none. The log
    names the error's class alone."""
    for chained in (error.__context__, error.__cause__):
        if isinstance(chained, ProgramResult):
            logging.warning("SystemError raised during result unwind; recovered task result from the chained "
                            "result. Native error: %s", error_class(error))
            return chained
    return None


def _described(error):
    """repr of `error`, its class where repr raises."""
    try:
        return repr(error)
    except Exception:
        return error_class(error)


def _own_text(error):
    """The text an error carries: its first argument as text, its repr where
    it holds none."""
    if not error.args:
        return _described(error)
    try:
        return str(error.args[0])
    except Exception:
        return _described(error)


# The refusals of a save that end a task or a step over their text whole,
# by the name of their class, and their codes.
_STATE_REFUSALS = {
    "StateNonceError": TaskStatus.ESR_NONCE_VIOLATION,
    "StateDeclaredError": TaskStatus.ESR_GAS_LIMIT_EXCEEDED,
    "StateBoundError": TaskStatus.CONTENT_TOO_LARGE,
}


def _failure(error):
    """(code, text) of the program's failure `error`, an exit or an error
    that is no result, raised in the handler that calls this, under the
    code of its class, the state module's refusals matched by name so that a
    build without the state registry needs no import: StateNonceError
    ESR_NONCE_VIOLATION, StateDeclaredError ESR_GAS_LIMIT_EXCEEDED and
    StateBoundError CONTENT_TOO_LARGE over their texts whole,
    StateLimitError ESR_COMMIT_LIMIT_EXCEEDED over its text after
    "ESR_COMMIT_LIMIT_EXCEEDED: "; SystemExit and SystemError SYSTEM_ERROR,
    KeyError KEY_ERROR over its first argument, SyntaxWarning SYNTAX_WARNING
    over its first argument, every other (StatePermissionError and
    StateNestedError among them) BASE_EXCEPTION, each of the first two and
    the last over its repr and the traceback. The log names the error's
    class alone: its repr, arguments and traceback can quote the payload,
    the input and what they computed."""
    name = error_class(error)
    if name in _STATE_REFUSALS:
        return _STATE_REFUSALS[name], _own_text(error)
    if name == "StateLimitError":
        return TaskStatus.ESR_COMMIT_LIMIT_EXCEEDED, f"ESR_COMMIT_LIMIT_EXCEEDED: {_own_text(error)}"
    if isinstance(error, KeyError):
        return TaskStatus.KEY_ERROR, _own_text(error)
    if isinstance(error, SyntaxWarning):
        return TaskStatus.SYNTAX_WARNING, _own_text(error)
    tb = traceback.format_exc()
    if isinstance(error, (SystemExit, SystemError)):
        logging.error("%s in payload execution: %s", "SystemExit" if isinstance(error, SystemExit) else "SystemError",
                      name)
        return TaskStatus.SYSTEM_ERROR, f"SYSTEM_ERROR: {_described(error)}\n{tb}"
    logging.error("BaseException in payload execution: %s", name)
    return TaskStatus.BASE_EXCEPTION, f"BASE_EXCEPTION: {_described(error)}\n{tb}"

