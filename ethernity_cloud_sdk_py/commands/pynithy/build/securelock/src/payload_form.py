"""The form of a payload on a start that keeps saved state.

A plain task's payload is one call: of a function of the backend's table,
of a result function (___etny_result___, ecld_result, ecld.result), of the
fetch (esr_fetch, ecld.fetch) or of a read call (task_caller, esr_owner,
esr_acl, esr_nonce), with literal arguments. A session's payload is one
assignment of a function of the table to the session's handler slot
(ecld.on_input or ___etny_on_input___). held() parses the payload's text with
ast.parse and builds the values of its arguments from the tree; no text of
the payload is evaluated, executed or compiled to a code object.

The backend's table is built from the source of the backend's entry file
(backend_names) and the module its load gave (backend_table).

The module imports the standard library alone: ecld-build and ecld-run load
it by its path, without the executor."""
import ast
import io
import math
import threading
import tokenize
import types
import warnings

PAYLOAD_REFUSED_TEXT = "PAYLOAD_NOT_DEFINED: the payload is not one call of a backend function with literal arguments"
PAYLOAD_TEXT_MAX_BYTES = 65536
PAYLOAD_NESTING_MAX = 32

# The SDK's calls a payload names: the result functions, the fetch and the
# read calls, by the names the executor calls them under; the attributes of
# the handle `ecld` that name a result function and the fetch.
RESULT_CALLS = ("___etny_result___", "ecld_result")
FETCH_CALLS = ("esr_fetch",)
READ_CALLS = ("task_caller", "esr_owner", "esr_acl", "esr_nonce")
HANDLE = "ecld"
HANDLE_CALLS = {"result": "ecld_result", "fetch": "esr_fetch"}
# The SDK's calls as a payload writes them, in the order ecld-build prints
# them.
SDK_CALL_NAMES = ("___etny_result___", "ecld_result", "ecld.result", "esr_fetch", "ecld.fetch", "task_caller",
                  "esr_owner", "esr_acl", "esr_nonce")
# The names of the input: ___etny_data_set___ and ecld.input.
INPUT_NAME = "___etny_data_set___"
INPUT_ATTRIBUTE = "input"
# The session's handler slots: ecld.on_input and ___etny_on_input___.
SLOT_ATTRIBUTE = "on_input"
SLOT_NAME = "___etny_on_input___"

# held()'s parses and token counts are made one at a time: the warnings
# filter they set is the process's.
_PARSE_LOCK = threading.Lock()


class Call:
    """One call to make: `kind` "backend", "result", "fetch" or "read";
    `callee` the table's entry for a function of the backend, the name the
    SDK's call is called under (RESULT_CALLS, FETCH_CALLS, READ_CALLS) for
    the others; `args` the positional values and `kwargs` the keyword values,
    in the payload's order; `inner`, for a result function, the Call whose
    value is its first positional argument, else None (`args` then holds the
    rest)."""

    __slots__ = ("kind", "callee", "args", "kwargs", "inner")

    def __init__(self, kind, callee, args, kwargs, inner=None):
        self.kind = kind
        self.callee = callee
        self.args = args
        self.kwargs = kwargs
        self.inner = inner


class Slot:
    """A session's assignment: `slot` "ecld.on_input" or
    "___etny_on_input___", `handler` the table's entry it names."""

    __slots__ = ("slot", "handler")

    def __init__(self, slot, handler):
        self.slot = slot
        self.handler = handler


class _Outside(Exception):
    """A part of the tree outside the form."""


def _parsed(text):
    """The tree ast.parse gives of `text`, made with the interpreter's
    warnings off."""
    with _PARSE_LOCK, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(text)


def _within_nesting(text):
    """Whether no more than PAYLOAD_NESTING_MAX brackets, braces and
    parentheses stand open at once in the tokens of `text`; what stands in a
    string or a comment is no token of these. The count stops at the first
    token past the bound."""
    depth = 0
    with _PARSE_LOCK, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type != tokenize.OP:
                continue
            if token.string in ("(", "[", "{"):
                depth += 1
                if depth > PAYLOAD_NESTING_MAX:
                    return False
            elif token.string in (")", "]", "}"):
                depth -= 1
    return True


def _top_bound_names(target):
    """The names an assignment's target binds: a name, and the names inside
    a tuple, a list or a starred target."""
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for element in target.elts for name in _top_bound_names(element)]
    if isinstance(target, ast.Starred):
        return _top_bound_names(target.value)
    return []


def _statement_binds(statement):
    """The names a statement of a module's body binds other than by a def or
    an async def: a class, an assignment (Assign, AnnAssign, AugAssign) and
    an import (an alias's asname, else its name, of a dotted name the first
    part)."""
    if isinstance(statement, ast.ClassDef):
        return [statement.name]
    if isinstance(statement, ast.Assign):
        return [name for target in statement.targets for name in _top_bound_names(target)]
    if isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
        return _top_bound_names(statement.target)
    if isinstance(statement, (ast.Import, ast.ImportFrom)):
        return [alias.asname or alias.name.split(".")[0] for alias in statement.names]
    return []


def backend_names(text):
    """The names a payload may call of the backend whose entry file's source
    is `text`, in the file's order: a name one def or async def of the
    module's body itself gives, that does not begin with "_", and that no
    other statement of the module's body binds (a second def or async def, a
    class, an assignment, an import). [] for a text ast does not parse."""
    try:
        body = _parsed(text).body
    except Exception:
        return []
    defined = [s.name for s in body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))]
    bound = {name for statement in body for name in _statement_binds(statement)}
    return [name for name in defined
            if defined.count(name) == 1 and not name.startswith("_") and name not in bound]


def backend_file_names(path):
    """backend_names of the file `path`, read as Python reads a source file
    (tokenize.open); [] for a file that cannot be read."""
    try:
        with tokenize.open(path) as source:
            text = source.read()
    except Exception:
        return []
    return backend_names(text)


def backend_table(module):
    """The backend's table: {name: function} of each name of
    backend_file_names(module.__file__) that the module binds to a function
    whose __code__.co_filename is that file and whose __qualname__ is the
    name. {} for no module and for an entry file that cannot be read."""
    if module is None:
        return {}
    try:
        path = module.__file__
        names = backend_file_names(path)
        held = vars(module)
    except Exception:
        return {}
    table = {}
    for name in names:
        function = held.get(name)
        if (isinstance(function, types.FunctionType) and function.__code__.co_filename == path
                and function.__qualname__ == name):
            table[name] = function
    return table


def _is_name(node, name):
    return isinstance(node, ast.Name) and node.id == name


def _is_handle_attribute(node, attribute):
    return isinstance(node, ast.Attribute) and _is_name(node.value, HANDLE) and node.attr == attribute


def _literal(node):
    """The value of the literal `node`: a str, an int, a finite float, a bool
    or None; the minus of an int or a finite float that is no bool; a list of
    literals; a dict whose keys are str constants and whose values are
    literals, of two equal keys the last standing."""
    if isinstance(node, ast.Constant):
        value = node.value
        if value is None or type(value) in (str, int, bool):
            return value
        if type(value) is float and math.isfinite(value):
            return value
        raise _Outside
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant):
        value = node.operand.value
        if type(value) is int or (type(value) is float and math.isfinite(value)):
            return -value
        raise _Outside
    if isinstance(node, ast.List):
        return [_literal(element) for element in node.elts]
    if isinstance(node, ast.Dict):
        built = {}
        for key, value in zip(node.keys, node.values):
            if not (isinstance(key, ast.Constant) and type(key.value) is str):
                raise _Outside
            built[key.value] = _literal(value)
        return built
    raise _Outside


def _is_input(node):
    return _is_name(node, INPUT_NAME) or _is_handle_attribute(node, INPUT_ATTRIBUTE)


def _value(node, input_data, with_input):
    """A literal's value, or `input_data` for the input's name where
    `with_input`."""
    if with_input and _is_input(node):
        return input_data
    return _literal(node)


def _callee(node, table):
    """(kind, callee) of a call's func: a name of the table first, then a
    name of the SDK's calls, then ecld.result and ecld.fetch."""
    if isinstance(node, ast.Name):
        if node.id in table:
            return "backend", table[node.id]
        if node.id in RESULT_CALLS:
            return "result", node.id
        if node.id in FETCH_CALLS:
            return "fetch", node.id
        if node.id in READ_CALLS:
            return "read", node.id
        raise _Outside
    if isinstance(node, ast.Attribute) and _is_name(node.value, HANDLE) and node.attr in HANDLE_CALLS:
        name = HANDLE_CALLS[node.attr]
        return ("result" if name in RESULT_CALLS else "fetch"), name
    raise _Outside


def _call(node, table, input_data, nested=False):
    """The Call of the ast.Call `node`; `nested` where it stands as a result
    function's first positional argument, which admits a function of the
    table and a read call alone."""
    if not isinstance(node, ast.Call):
        raise _Outside
    kind, callee = _callee(node.func, table)
    if nested and kind not in ("backend", "read"):
        raise _Outside
    if any(isinstance(arg, ast.Starred) for arg in node.args) or any(k.arg is None for k in node.keywords):
        raise _Outside
    if kind == "fetch":
        if node.keywords or not all(isinstance(a, ast.Constant) and type(a.value) is str for a in node.args):
            raise _Outside
        return Call(kind, callee, tuple(a.value for a in node.args), {})
    with_input = kind != "read"
    positional = list(node.args)
    inner = None
    if kind == "result" and positional and isinstance(positional[0], ast.Call):
        inner = _call(positional.pop(0), table, input_data, nested=True)
    args = tuple(_value(arg, input_data, with_input) for arg in positional)
    kwargs = {keyword.arg: _value(keyword.value, input_data, with_input) for keyword in node.keywords}
    return Call(kind, callee, args, kwargs, inner)


def _slot(statement, table):
    """The Slot of a session's one statement."""
    if not (isinstance(statement, ast.Assign) and len(statement.targets) == 1):
        raise _Outside
    target, value = statement.targets[0], statement.value
    if _is_handle_attribute(target, SLOT_ATTRIBUTE):
        slot = f"{HANDLE}.{SLOT_ATTRIBUTE}"
    elif _is_name(target, SLOT_NAME):
        slot = SLOT_NAME
    else:
        raise _Outside
    if not (isinstance(value, ast.Name) and value.id in table):
        raise _Outside
    return Slot(slot, table[value.id])


def held(payload, table, input_data=None, session=False):
    """What to call for `payload` on a start that keeps saved state, None
    where the payload is outside the form. `table` maps each name of the
    backend a payload may call to what is called under it; `input_data` is
    the value of the input's name; `session` where the run is a session's.

    A payload that is no text, of more than PAYLOAD_TEXT_MAX_BYTES bytes of
    UTF-8, or with more than PAYLOAD_NESTING_MAX brackets open at once is
    refused before a tree is built. The text is parsed once as it stands;
    its module's body holds one statement: for a plain task an expression
    whose value is a call (a Call), for a session an assignment to a slot (a
    Slot). Any error raised while the text is counted, parsed or checked is
    a refusal."""
    try:
        if type(payload) is not str or len(payload.encode("utf-8")) > PAYLOAD_TEXT_MAX_BYTES:
            return None
        if not _within_nesting(payload):
            return None
        body = _parsed(payload).body
        if len(body) != 1:
            return None
        if session:
            return _slot(body[0], table)
        if not isinstance(body[0], ast.Expr):
            return None
        return _call(body[0].value, table, input_data)
    except Exception:
        return None
