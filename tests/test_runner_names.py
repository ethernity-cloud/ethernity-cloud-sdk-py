"""ecld-run's calls of the runner, held to the runner's source at
RUNNER_COMMIT (tests/runner_checkout.py): ethernity_cloud_runner_py/runner.py
and ethernity_cloud_runner_py/session.py at that commit are read as text and
parsed, and nothing of them is imported. The class EthernityCloudRunner, and
for a session the handle's class EthernityCloudSession, defines each call
the command makes of it, each takes the arguments the command gives it, by
position and by name, and the attributes and the keys of the answers the
command reads stand in it. The stand-in runner and the stand-in handle of
tests/test_run_task.py define no call the runner's classes do not define,
and take no more positional arguments than theirs. Each test that reads the
runner skips where no checkout holds the commit."""
import ast
import inspect
import math

import pytest

from ethernity_cloud_sdk_py.commands import run
from tests.runner_checkout import not_held, runner_file
from tests.test_run_task import _Runner, _Session

RUNNER = "ethernity_cloud_runner_py/runner.py"

# (name, positional arguments, keyword arguments) of each call ecld-run makes
# of the runner's class on a task, in the order it makes them.
TASK_CALLS = (
    ("__init__", 2, ()),
    ("set_log_level", 1, ()),
    ("set_private_key", 1, ()),
    ("set_storage_ipfs", 2, ()),
    ("connect", 0, ()),
    ("quote_task", 3, ()),
    ("run", 5, ("trustedzone_enclave", "input_data")),
    ("is_running", 0, ()),
    ("get_state", 0, ()),
    ("get_result", 0, ()),
)
# The keys of get_state(), of quote_task() and of a task's result the command
# reads.
STATE_KEYS = ("status", "progress", "last_error", "processed_events", "remaining_events")
QUOTE_KEYS = ("price_per_cu_hour_wei", "bid_wei", "escrow_wei")
RESULT_KEYS = ("result_task_code_int", "result_task_code", "value")

SESSION = "ethernity_cloud_runner_py/session.py"
# The calls a session's run makes of the runner's class and of the handle's,
# EthernityCloudSession of the runner's session module, as TASK_CALLS.
RUNNER_SESSION_CALLS = (
    ("run_session", 5, ("trustedzone_enclave",)),
    ("attach_session", 1, ("approve",)),
    ("list_sessions", 0, ()),
)
HANDLE_CALLS = (
    ("send_input", 1, ()),
    ("remaining_seconds", 0, ()),
    ("wait_output", 1, ("timeout",)),
    ("poll_outputs", 0, ()),
    ("get_status", 0, ()),
    ("close", 0, ("wait",)),
    ("terminate", 0, ("wait",)),
    ("handles", 0, ()),
)
# The keys of an output, of get_status(), of the summary and of an entry of
# list_sessions() a session's run reads: the summary is the result's dict
# (_order_result) with the session's members (_summarize), an entry
# list_requests()' (_request_entry).
OUTPUT_KEYS = ("position", "ack", "status", "code", "name", "why", "data")
STATUS_KEYS = ("running", "session_status", "terminated", "remaining_seconds", "inputs", "outputs", "unanswered")
SUMMARY_KEYS = ("success", "result_task_code_int", "result_task_code", "value")
SUMMARY_SESSION_KEYS = ("unanswered",)
ENTRY_KEYS = ("order_id", "do_request_id", "escrow_wei", "keys_held")


def source_tree(path):
    """The parsed file `path` of the runner at RUNNER_COMMIT; the calling
    test skips where no checkout holds the commit."""
    source = runner_file(path)
    if source is None:
        pytest.skip(not_held())
    return ast.parse(source.decode("utf-8"))


def class_of(tree, name):
    """The class `name` of the module `tree`."""
    found = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == name]
    assert found, f"the runner's file defines no class {name}"
    return found[0]


def methods_of(cls):
    """{name: function} of the functions the class `cls` defines."""
    return {node.name: node for node in cls.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}


def binds(function, positional, names):
    """Whether a call of the method `function` with `positional` positional
    arguments after the instance and the keyword arguments `names` binds to
    its parameters."""
    args = function.args
    ordered = [a.arg for a in args.posonlyargs + args.args]
    params = ordered[1:]
    posonly = {a.arg for a in args.posonlyargs}
    defaulted = set(ordered[len(ordered) - len(args.defaults):]) if args.defaults else set()
    kwonly = {a.arg: default for a, default in zip(args.kwonlyargs, args.kw_defaults)}
    if positional > len(params) and args.vararg is None:
        return False
    taken = set(params[:positional])
    for name in names:
        if name in taken or name in posonly:
            return False
        if name not in params and name not in kwonly and args.kwarg is None:
            return False
    given = taken | set(names)
    required = [p for p in params if p not in defaulted] + [k for k, default in kwonly.items() if default is None]
    return all(p in given for p in required)


def positional_of(function):
    """The positional arguments after the instance the method `function`
    takes at the most (math.inf with *args)."""
    args = function.args
    return math.inf if args.vararg is not None else len(args.posonlyargs + args.args) - 1


def stand_in_positional(function):
    """The positional arguments after the instance the stand-in's method
    `function` takes at the most (math.inf with *args)."""
    params = list(inspect.signature(function).parameters.values())[1:]
    if any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in params):
        return math.inf
    return len([p for p in params if p.kind in (inspect.Parameter.POSITIONAL_ONLY,
                                                inspect.Parameter.POSITIONAL_OR_KEYWORD)])


def targets_of(target):
    """The names a target of an assignment binds, a tuple's elements each."""
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for element in target.elts for name in targets_of(element)]
    if isinstance(target, ast.Starred):
        return targets_of(target.value)
    return [target]


def set_on_self(cls):
    """{attribute: [the methods of `cls` that assign it on the instance]}."""
    found = {}
    for method in methods_of(cls).values():
        for node in ast.walk(method):
            if isinstance(node, ast.Assign):
                targets = node.targets
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
                targets = [node.target]
            else:
                continue
            for target in (t for each in targets for t in targets_of(each)):
                if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) \
                        and target.value.id == "self":
                    found.setdefault(target.attr, []).append(method.name)
    return found


def keys_of(function):
    """The keys the function `function` gives the dicts it makes: the text
    keys of its dict literals, the names of its dict() calls and the texts of
    the tuples it gives dict.fromkeys()."""
    keys = set()
    for node in ast.walk(function):
        if isinstance(node, ast.Dict):
            keys |= {k.value for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)}
        elif isinstance(node, ast.Call):
            called = node.func
            if isinstance(called, ast.Name) and called.id == "dict":
                keys |= {keyword.arg for keyword in node.keywords if keyword.arg}
            elif isinstance(called, ast.Attribute) and called.attr == "fromkeys" and node.args \
                    and isinstance(node.args[0], (ast.Tuple, ast.List)):
                keys |= {e.value for e in node.args[0].elts
                         if isinstance(e, ast.Constant) and isinstance(e.value, str)}
    return keys


def stand_in_calls(cls):
    """{name: function} of the calls the stand-in class `cls` defines: its
    functions but its own helpers, whose names begin with an underscore."""
    return {name: value for name, value in vars(cls).items()
            if inspect.isfunction(value) and (name == "__init__" or not name.startswith("_"))}


def held_to(stand_in, methods):
    """Asserts that each call of the stand-in class is one `methods` holds,
    taking no more positional arguments."""
    calls = stand_in_calls(stand_in)
    assert calls
    for name, function in calls.items():
        assert name in methods, f"the stand-in {stand_in.__name__} defines {name}, which the runner's class does not"
        assert stand_in_positional(function) <= positional_of(methods[name]), name


@pytest.fixture
def runner_class():
    return class_of(source_tree(RUNNER), "EthernityCloudRunner")


@pytest.fixture
def handle_class():
    return class_of(source_tree(SESSION), "EthernityCloudSession")


@pytest.mark.parametrize("name, positional, names", TASK_CALLS, ids=[call[0] for call in TASK_CALLS])
def test_the_runner_s_class_defines_each_call_of_a_task_and_takes_its_arguments(runner_class, name, positional,
                                                                               names):
    methods = methods_of(runner_class)
    assert name in methods, f"EthernityCloudRunner defines no {name}"
    assert binds(methods[name], positional, names), \
        f"EthernityCloudRunner.{name} does not take {positional} positional arguments and {names}"


def test_do_request_id_is_a_property_and_order_id_an_attribute_a_method_sets(runner_class):
    prop = methods_of(runner_class).get("do_request_id")
    assert prop is not None and any(isinstance(d, ast.Name) and d.id == "property" for d in prop.decorator_list)
    assert "reset" in set_on_self(runner_class).get("order_id", [])


def test_get_state_quote_task_and_a_task_s_result_answer_the_keys_the_command_reads(runner_class):
    methods = methods_of(runner_class)
    assert set(STATE_KEYS) <= keys_of(methods["get_state"])
    assert set(QUOTE_KEYS) <= keys_of(methods["quote_task"])
    assert set(RESULT_KEYS) <= keys_of(methods["_order_result"])


def test_the_stand_in_runner_defines_only_the_runner_s_calls_and_takes_no_more_positional_arguments(runner_class):
    held_to(_Runner, methods_of(runner_class))


# ------------------------------------------------------------------ a session

@pytest.mark.parametrize("name, positional, names", RUNNER_SESSION_CALLS, ids=[c[0] for c in RUNNER_SESSION_CALLS])
def test_the_runner_s_class_defines_each_call_of_a_session_and_takes_its_arguments(runner_class, name, positional,
                                                                                  names):
    methods = methods_of(runner_class)
    assert name in methods, f"EthernityCloudRunner defines no {name}"
    assert binds(methods[name], positional, names)


@pytest.mark.parametrize("name, positional, names", HANDLE_CALLS, ids=[call[0] for call in HANDLE_CALLS])
def test_the_handle_s_class_defines_each_call_of_a_session_and_takes_its_arguments(handle_class, name, positional,
                                                                                  names):
    methods = methods_of(handle_class)
    assert name in methods, f"EthernityCloudSession defines no {name}"
    assert binds(methods[name], positional, names)


def test_the_command_s_names_of_the_calls_a_task_and_a_session_ask_are_the_held_ones():
    unasked = ("__init__", "set_log_level")
    assert run.RUNNER_TASK_CALLS == tuple(name for name, _, _ in TASK_CALLS if name not in unasked)
    held = {name for name, _, _ in TASK_CALLS + RUNNER_SESSION_CALLS}
    for asked in (run.RUNNER_SESSION_CALLS, run.RUNNER_ATTACH_CALLS, run.RUNNER_SESSIONS_CALLS):
        assert set(asked) <= held
    assert set(run.ATTACH_HANDLE_CALLS) == {name for name, _, _ in HANDLE_CALLS}
    assert set(run.HANDLE_CALLS) == set(run.ATTACH_HANDLE_CALLS) - {"handles"}


def test_list_sessions_takes_the_hours_it_reads(runner_class):
    function = methods_of(runner_class)["list_sessions"]
    assert [a.arg for a in function.args.args][1:] == ["hours"] and binds(function, 1, ())


def test_the_logger_the_order_id_and_the_request_id_are_attributes_the_constructors_set(runner_class, handle_class):
    assert "__init__" in set_on_self(runner_class).get("logger", [])
    handle = set_on_self(handle_class)
    assert "__init__" in handle.get("order_id", []) and "__init__" in handle.get("request_id", [])


def test_an_output_the_status_and_the_summary_hold_the_keys_the_command_reads(runner_class, handle_class):
    handle = methods_of(handle_class)
    assert set(OUTPUT_KEYS) <= keys_of(handle["_give"])
    assert set(STATUS_KEYS) <= keys_of(handle["get_status"])
    assert set(SUMMARY_KEYS) <= keys_of(methods_of(runner_class)["_order_result"])
    assert set(SUMMARY_SESSION_KEYS) <= keys_of(handle["_summarize"])
    assert set(ENTRY_KEYS) <= keys_of(methods_of(runner_class)["_request_entry"])


def test_the_stand_in_handle_defines_only_the_handle_s_calls_and_takes_no_more_positional_arguments(handle_class):
    held_to(_Session, methods_of(handle_class))


def test_the_names_of_the_runner_s_table_the_command_reads_stand_in_the_runner():
    """ecld-run reads the PoX of a network as
    ethernity_cloud_runner_py.runner.network_entry(name, type)
    .PROTOCOL_ADDRESS (run._runner_pox): runner.py takes network_entry from
    its package's enums, which defines it, and the entries of ECNetwork
    there hold PROTOCOL_ADDRESS."""
    runner_source, enums_source = runner_file(RUNNER), runner_file("ethernity_cloud_runner_py/enums.py")
    if runner_source is None or enums_source is None:
        pytest.skip(not_held())
    imported = [alias.name for node in ast.parse(runner_source).body
                if isinstance(node, ast.ImportFrom) and node.module == "enums" and node.level == 1
                for alias in node.names]
    assert "network_entry" in imported
    enums = ast.parse(enums_source)
    assert any(isinstance(node, ast.FunctionDef) and node.name == "network_entry" for node in enums.body)
    network = next(node for node in enums.body if isinstance(node, ast.ClassDef) and node.name == "ECNetwork")
    assigned = {target.id for node in ast.walk(network) if isinstance(node, ast.Assign)
                for target in node.targets if isinstance(target, ast.Name)}
    assert "PROTOCOL_ADDRESS" in assigned
    assert "network_entry" in inspect.getsource(run._runner_pox) and "PROTOCOL_ADDRESS" in inspect.getsource(
        run._runner_pox)
