"""The form of a payload on a start that keeps saved state
(src/payload_form.py), the module alone: a plain task's payload is one call
of a function of the backend's table or of the SDK's result, fetch and read
calls, with literal arguments or the input's name; a session's payload is
one assignment of a function of the table to a handler slot; every other
payload, a text over the two bounds among them, is refused, and the values a
call receives are built from the tree. The backend's table is built from
its entry file's text and the module its load gave. Each list of payloads
below is a table of its test, each entry named in a failure by its text."""
import ast
import importlib
import importlib.util
import sys

import pytest

from tests.f_session_support import SRC
from tests.litvm_checkout import suite2_spec

ROOT = SRC.parents[5]
FORM_FILE = SRC / "payload_form.py"
INPUT = "the order's input"
GRANTEE = "0x" + "ab" * 20


def _load_form():
    spec = importlib.util.spec_from_file_location("payload_form_under_test", FORM_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


form = _load_form()
# The table the payloads are read on: what is called under each name.
TABLE = {"hello": "hello()", "esr_increment": "esr_increment()", "handler": "handler()"}


def _described(call):
    """A plain description of a Call, its values by repr so that True and
    1, 1000 and 1000.0 differ."""
    if call is None:
        return None
    return (call.kind, call.callee, repr(call.args), repr(call.kwargs), _described(call.inner))


def _plain(payload, table=TABLE, input_data=INPUT):
    return _described(form.held(payload, table, input_data))


def _backend(name, *args, **kwargs):
    return ("backend", TABLE[name], repr(args), repr(kwargs), None)


def _sdk(kind, name, *args, inner=None, **kwargs):
    return (kind, name, repr(args), repr(kwargs), inner)


INSIDE = {
    # a call, and one semicolon after it
    'hello("World")': _backend("hello", "World"),
    'hello("World");': _backend("hello", "World"),
    # a result function over one call
    '___etny_result___(hello("World"))': _sdk("result", "___etny_result___", inner=_backend("hello", "World")),
    # the handle's result function, with an option
    'ecld.result("done")': _sdk("result", "ecld_result", "done"),
    'ecld.result("done", keys=["p"])': _sdk("result", "ecld_result", "done", keys=["p"]),
    # the fetch under both names
    "esr_fetch('profile')": _sdk("fetch", "esr_fetch", "profile"),
    "ecld.fetch('a', 'b')": _sdk("fetch", "esr_fetch", "a", "b"),
    # the read calls
    "task_caller()": _sdk("read", "task_caller"),
    "esr_owner('k')": _sdk("read", "esr_owner", "k"),
    "esr_acl('k')": _sdk("read", "esr_acl", "k"),
    "esr_nonce('k')": _sdk("read", "esr_nonce", "k"),
    # escapes in strings
    'hello("a\\"b")': _backend("hello", 'a"b'),
    "hello('a\\'b')": _backend("hello", "a'b"),
    'hello("a\\nb")': _backend("hello", "a\nb"),
    # adjacent, raw and triple-quoted strings
    "hello('a' 'b')": _backend("hello", "ab"),
    "hello(r'a')": _backend("hello", "a"),
    "hello('''a''')": _backend("hello", "a"),
    # the numbers' spellings
    "hello(1)": _backend("hello", 1),
    "hello(1.5)": _backend("hello", 1.5),
    "hello(1e3)": _backend("hello", 1000.0),
    "hello(0x1F)": _backend("hello", 31),
    "hello(0o17)": _backend("hello", 15),
    "hello(0b11)": _backend("hello", 3),
    "hello(1_000)": _backend("hello", 1000),
    # one minus
    "hello(-1)": _backend("hello", -1),
    "hello(-0x10)": _backend("hello", -16),
    # the constants
    "hello(True)": _backend("hello", True),
    "hello(False)": _backend("hello", False),
    "hello(None)": _backend("hello", None),
    # lists and dicts, of two equal keys the last
    'hello([1, [2, "a"]])': _backend("hello", [1, [2, "a"]]),
    'hello({"a": 1, "b": [2]})': _backend("hello", {"a": 1, "b": [2]}),
    'hello({"__proto__": 1})': _backend("hello", {"__proto__": 1}),
    'hello({"a": 1, "a": 2})': _backend("hello", {"a": 2}),
    # a keyword with a name
    'hello(msg="x")': _backend("hello", msg="x"),
    # the input's two names
    "hello(___etny_data_set___)": _backend("hello", INPUT),
    "hello(ecld.input)": _backend("hello", INPUT),
    # a result function over the input
    "___etny_result___(___etny_data_set___)": _sdk("result", "___etny_result___", INPUT),
    # a result function over a read call
    'ecld.result(esr_owner("k"))': _sdk("result", "ecld_result", inner=_sdk("read", "esr_owner", "k")),
    # parentheses around the call and around an argument
    '(hello("x"))': _backend("hello", "x"),
    'hello(("x"))': _backend("hello", "x"),
    # comments, empty lines, no argument, the quotes
    'hello("x")  # c': _backend("hello", "x"),
    '# first\n\nhello("x")\n\n# last\n': _backend("hello", "x"),
    "hello()": _backend("hello"),
    "hello('x')": _backend("hello", "x"),
    'hello("""x""")': _backend("hello", "x"),
}


@pytest.mark.parametrize("payload", list(INSIDE))
def test_each_form_inside_the_grammar_gives_its_call_and_its_values(payload):
    assert _plain(payload) == INSIDE[payload]


SDK_CALLS = {
    "___etny_result___('ok')": _sdk("result", "___etny_result___", "ok"),
    "ecld_result('ok')": _sdk("result", "ecld_result", "ok"),
    "ecld.result('ok')": _sdk("result", "ecld_result", "ok"),
    "ecld.result('done', keys=['profile'])": _sdk("result", "ecld_result", "done", keys=["profile"]),
    "ecld_result('done', state=False)": _sdk("result", "ecld_result", "done", state=False),
    "ecld.result('done', state='meta')": _sdk("result", "ecld_result", "done", state="meta"),
    "esr_fetch()": _sdk("fetch", "esr_fetch"),
    "ecld.fetch()": _sdk("fetch", "esr_fetch"),
    "esr_fetch('k1')": _sdk("fetch", "esr_fetch", "k1"),
    "ecld.fetch('k1')": _sdk("fetch", "esr_fetch", "k1"),
    "esr_fetch('k1', 'k2')": _sdk("fetch", "esr_fetch", "k1", "k2"),
    "ecld.fetch('k1', 'k2')": _sdk("fetch", "esr_fetch", "k1", "k2"),
    "task_caller()": _sdk("read", "task_caller"),
    "esr_owner('k')": _sdk("read", "esr_owner", "k"),
    "esr_acl('k')": _sdk("read", "esr_acl", "k"),
    "esr_nonce('k')": _sdk("read", "esr_nonce", "k"),
}


@pytest.mark.parametrize("payload", list(SDK_CALLS))
def test_the_sdk_s_calls(payload):
    assert _plain(payload) == SDK_CALLS[payload]


OVER_ONE_CALL = {
    '___etny_result___(hello("World"))': _sdk("result", "___etny_result___", inner=_backend("hello", "World")),
    "ecld.result(esr_increment())": _sdk("result", "ecld_result", inner=_backend("esr_increment")),
    'ecld.result(esr_owner("k"))': _sdk("result", "ecld_result", inner=_sdk("read", "esr_owner", "k")),
    "___etny_result___(___etny_data_set___)": _sdk("result", "___etny_result___", INPUT),
    "ecld_result(hello(ecld.input), keys=['k'])": _sdk("result", "ecld_result", inner=_backend("hello", INPUT),
                                                       keys=["k"]),
}


@pytest.mark.parametrize("payload", list(OVER_ONE_CALL))
def test_a_result_function_over_one_call(payload):
    assert _plain(payload) == OVER_ONE_CALL[payload]


OUTSIDE = [
    # the fetch's arguments: str constants, positional
    "esr_fetch(1)", "esr_fetch(key='a')", "ecld.fetch(ecld.input)",
    # a line end inside a one-quote string
    'hello("a\nb")',
    # an f-string, bytes, a template string (the parser's refusal where it
    # has none)
    'hello(f"a")', 'hello(f"{x}")', 'hello(b"a")', 'hello(t"a")',
    # an old octal, an infinite float, a complex number, minus an infinity
    "hello(017)", "hello(1e999)", "hello(1j)", "hello(-1e999)",
    # one minus, of an int or a float
    "hello(- -1)", "hello(+1)", "hello(~1)", "hello(-True)",
    # an integer past the parser's own bound
    "hello(" + "7" * 5000 + ")",
    # names that are no literal
    "hello(true)", "hello(false)", "hello(null)",
    "hello(undefined)", "hello(NaN)", "hello(Infinity)", "hello(-Infinity)",
    # an empty item, a starred item
    "hello([1, , 2])", "hello([*a])",
    # a dict key that is no str constant, dict unpacking, a set
    'hello({1: "a"})', "hello({a: 1})", "hello({**a})", "hello({a})", "hello({...a})",
    # a tuple, a set, Ellipsis, a starred argument, a keyword without a name,
    # the input inside a list or a dict
    "hello((1, 2))", "hello({1, 2})", "hello(...)", 'hello(*["a"])', 'hello(**{"m": 1})',
    "hello([ecld.input])", 'hello({"a": ecld.input})',
    # a call in a place other than a result function's first argument
    'ecld.result("x", hello())', 'ecld.result(esr_fetch("k"))', 'ecld_result(ecld_result("x"))',
    'hello(hello("x"))', "ecld.result(data=hello())",
    # callees that are no admitted name
    "a.b()", 'hello.__call__("x")', 'ecld.state.get("k")', 'ecld["result"]("x")', "a()()", 'hello("x").upper()',
    # statements that are no call
    "import os", "from os import path", "await hello()",
    # more than one statement
    'hello("a"); hello("b")', 'hello("a")\nhello("b")', 'hello("x");;', ';hello("x")',
    # no statement
    "", "   \n\t ", "# a comment alone",
    # white space before the first line
    ' hello("x")',
    # an assignment as a plain task
    "ecld.on_input = handler",
    # a def, a class, a lambda, an expression, a name, a named expression
    "def f():\n    return 1\n", "class K:\n    pass\n", "hello(lambda: 1)", 'hello("a" + "b")', "hello(key)",
    '(x := hello("x"))',
]
# Payloads that are no text.
NO_TEXT = [None, b'hello("x")', 7]


@pytest.mark.parametrize("payload", OUTSIDE + NO_TEXT, ids=repr)
def test_each_form_outside_the_grammar_is_refused(payload):
    assert form.held(payload, TABLE, INPUT) is None


MANAGEMENT = ["esr_grant('k', '%s')" % GRANTEE, "esr_revoke('k', '%s')" % GRANTEE, "esr_set_public_read('k', True)",
              "esr_transfer('k', '%s')" % GRANTEE]


@pytest.mark.parametrize("payload", MANAGEMENT)
def test_the_management_calls_are_refused_in_a_payload(payload):
    assert form.held(payload, TABLE, INPUT) is None


def test_a_function_of_the_table_that_bears_a_management_or_an_sdk_name_is_the_backend_s():
    table = dict(TABLE, esr_grant="esr_grant()", esr_fetch="esr_fetch()", ecld_result="ecld_result()")
    assert _plain(f"esr_grant('k', '{GRANTEE}')", table) == ("backend", "esr_grant()", repr(("k", GRANTEE)), "{}",
                                                             None)
    assert _plain("esr_fetch(ecld.input)", table) == ("backend", "esr_fetch()", repr((INPUT,)), "{}", None)
    assert form.held('ecld_result(hello("x"))', table) is None, "a function of the table takes no inner call"
    assert _plain('ecld.result(hello("x"))', table)[1] == "ecld_result", "ecld.result is the SDK's"


def test_a_function_of_the_backend_that_makes_a_management_call_is_called(tmp_path):
    _, table = _loaded(tmp_path, "from ecld_state_stand_in import esr_grant as _grant\n\n"
                                 "def share(key, address):\n    return _grant(key, address)\n",
                       stand_in="def esr_grant(key, address):\n    return (key, address)\n")
    held = form.held(f"share('k', '{GRANTEE}')", table)
    assert held.kind == "backend" and held.callee is table["share"]
    assert held.callee(*held.args) == ("k", GRANTEE)


# ------------------------------------------------------------------ bounds

def _sized(size):
    """hello("...") of `size` bytes of UTF-8, most of its text of two-byte
    characters."""
    fill = size - len('hello("")')
    return 'hello("' + "é" * (fill // 2) + "a" * (fill % 2) + '")'


def test_the_bounds_are_held_before_a_tree_is_built(monkeypatch):
    parsed = []
    real_parse = ast.parse
    monkeypatch.setattr(ast, "parse", lambda text, *a, **k: parsed.append(text) or real_parse(text, *a, **k))
    inside, over = _sized(65536), _sized(65537)
    assert len(inside.encode("utf-8")) == 65536 and len(over.encode("utf-8")) == 65537
    assert form.held(inside, TABLE) is not None and parsed == [inside]
    assert form.held(over, TABLE) is None and parsed == [inside], "no tree is built over the byte bound"
    open32 = "hello(" + "[" * 31 + "1" + "]" * 31 + ")"
    open33 = "hello(" + "[" * 32 + "1" + "]" * 32 + ")"
    assert _described(form.held(open32, TABLE))[0] == "backend"
    assert form.held(open33, TABLE) is None and parsed[-1] == open32, "no tree is built over the nesting bound"
    for payload in ('hello("' + "(" * 40 + '")', 'hello("x")  # ' + "(" * 40):
        assert form.held(payload, TABLE) is not None, payload


@pytest.mark.parametrize("error", [RecursionError, MemoryError, ValueError])
def test_an_error_raised_in_the_module_is_a_refusal(monkeypatch, error):
    def raising(*args, **kwargs):
        raise error("raised in the parse")
    monkeypatch.setattr(ast, "parse", raising)
    assert form.held('hello("x")', TABLE) is None


def test_an_escape_python_does_not_know_raises_no_warning(recwarn):
    assert _plain("hello('\\d')") == _backend("hello", "\\d")
    assert [str(w.message) for w in recwarn] == []


def test_the_bounds_are_the_module_s_three_constants_each_on_one_line():
    lines = FORM_FILE.read_text(encoding="utf-8").splitlines()
    assert ('PAYLOAD_REFUSED_TEXT = "PAYLOAD_NOT_DEFINED: the payload is not one call of a backend function with '
            'literal arguments"') in lines
    assert "PAYLOAD_TEXT_MAX_BYTES = 65536" in lines
    assert "PAYLOAD_NESTING_MAX = 32" in lines
    assert (form.PAYLOAD_TEXT_MAX_BYTES, form.PAYLOAD_NESTING_MAX) == (65536, 32)


def test_the_refusal_s_text_and_the_two_bounds_are_the_rules_members():
    handover = suite2_spec("handover.json")
    assert (handover["texts"]["payloadNotCall"]["code"], handover["texts"]["payloadNotCall"]["text"]) == (
        5, form.PAYLOAD_REFUSED_TEXT)
    rule = handover["securelock"][6]
    assert f"more than {form.PAYLOAD_TEXT_MAX_BYTES:,} bytes of UTF-8" in rule
    assert f"more than {form.PAYLOAD_NESTING_MAX} brackets, braces and parentheses open at once" in rule


def test_the_module_imports_no_module_of_the_securelock():
    tree = ast.parse(FORM_FILE.read_text(encoding="utf-8"))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                for alias in node.names}
    own = {path.stem for path in SRC.iterdir() if path.suffix in (".py", ".tmpl")}
    assert imported and not imported & own
    assert all(name in sys.stdlib_module_names for name in imported)


# ------------------------------------------------------------------ a session

SESSION = {
    "___etny_on_input___ = handler": "___etny_on_input___",
    "ecld.on_input = handler": "ecld.on_input",
    "ecld.on_input = handler  # the handler\n": "ecld.on_input",
}
SESSION_OUTSIDE = [
    "ecld.onInput = handler", "ecld.on_input = lambda d: d", "def handler(d):\n    return d\necld.on_input = handler",
    "ecld.on_input = esr_fetch", "ecld.on_input = _private", "ecld.on_input = join",
    "a = ecld.on_input = handler", "ecld.on_input += handler", "ecld.on_input: object = handler", "(x := handler)",
    "x = 1", "x = handler", 'ecld.input = "a"', "ecld.result = hello", 'hello("x")',
]


@pytest.mark.parametrize("payload", list(SESSION))
def test_a_session_s_payload_names_its_slot_and_a_function_of_the_table(payload):
    held = form.held(payload, TABLE, session=True)
    assert (type(held).__name__, held.slot, held.handler) == ("Slot", SESSION[payload], "handler()")


@pytest.mark.parametrize("payload", SESSION_OUTSIDE)
def test_a_session_s_payload_outside_its_form_is_refused(payload):
    assert form.held(payload, dict(TABLE), session=True) is None


# ------------------------------------------------------------------ the table

def _loaded(tmp_path, source, stand_in=None, helpers=None):
    """(module, backend_table(module)) of a package under tmp_path whose
    backend.py is `source`, imported as a package's module; `stand_in` the
    source of a module ecld_state_stand_in beside it, `helpers` of the
    package's helpers.py."""
    package = "formtable_" + "".join(c for c in tmp_path.name if c.isalnum())
    root = tmp_path / package
    root.mkdir()
    (root / "__init__.py").write_text("", encoding="utf-8")
    (root / "backend.py").write_text(source, encoding="utf-8")
    if helpers is not None:
        (root / "helpers.py").write_text(helpers, encoding="utf-8")
    if stand_in is not None:
        (tmp_path / "ecld_state_stand_in.py").write_text(stand_in, encoding="utf-8")
    sys.path.insert(0, str(tmp_path))
    try:
        module = importlib.import_module(f"{package}.backend")
        return module, form.backend_table(module)
    finally:
        sys.path.remove(str(tmp_path))
        for name in [name for name in sys.modules if name.split(".")[0] in (package, "ecld_state_stand_in")]:
            del sys.modules[name]


HELLO = "def hello(msg='World'):\n    return msg\n"
# (what the staged backend holds, the payloads that name what is outside its
# table)
NOT_IN_THE_TABLE = [
    ("def _private():\n    return 1\n", ["_private()"]),
    (HELLO, ['___etny_on_input___("x")']),
    ("from os.path import join\nimport json\n", ['join("a")', 'json("x")']),
    ("def twice():\n    return 1\n\ndef twice():\n    return 2\n", ["twice()"]),
    ("def hello():\n    return 1\n\ndef again():\n    return 2\n\nagain = hello\n", ["again()"]),
    ("def path():\n    return 1\n\nfrom os import path\n", ["path()"]),
    ("class Klass:\n    pass\n\nlam = lambda: 1\n", ["Klass()", "lam()"]),
    (HELLO, ["constructor()", "toString()", 'hasOwnProperty("a")', "__proto__()", "valueOf()"]),
    (HELLO, ["__class__()", '__import__("os")', 'eval("1")', 'exec("1")', 'open("f")']),
    ("if True:\n    def inner():\n        return 1\n", ["inner()"]),
    ("from .helpers import util\n", ["util()"]),
]


@pytest.mark.parametrize("source, payloads", NOT_IN_THE_TABLE, ids=[repr(p) for _, p in NOT_IN_THE_TABLE])
def test_a_name_outside_the_table_is_not_called(tmp_path, source, payloads):
    _, table = _loaded(tmp_path, source, helpers="def util():\n    return 1\n")
    for payload in payloads:
        assert form.held(payload, table) is None, payload


def test_a_defined_name_bound_again_at_load_by_another_statement_is_in_the_text_s_names_and_not_in_the_table(
        tmp_path):
    source = "import os\n\ndef moved():\n    return 1\n\nfor moved in [os.path.join]:\n    pass\n"
    module, table = _loaded(tmp_path, source)
    assert form.backend_names(source) == ["moved"]
    assert "moved" not in table and form.held("moved()", table) is None
    assert module.moved is not None


def test_what_condition_three_names_binds_a_name_again():
    source = ("def a():\n    pass\n\ndef b():\n    pass\n\ndef c():\n    pass\n\ndef d():\n    pass\n\n"
              "def e():\n    pass\n\ndef f():\n    pass\n\ndef g():\n    pass\n\ndef h():\n    pass\n\n"
              "x, (b, *c) = 1, (2, 3, 4)\n[d] = [1]\ne: int = 1\nf += 1\nimport g\nfrom m import n as h\n"
              "import a.sub\nasync def i():\n    pass\n")
    assert form.backend_names(source) == ["i"]


def test_the_template_s_and_the_esr_example_s_tables_are_their_functions(monkeypatch):
    # The two backends are loaded without a bytecode cache beside them: the
    # template's folder is copied whole into a new project.
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    template = ROOT / "ethernity_cloud_sdk_py" / "templates" / "src" / "serverless" / "backend.py"
    example = ROOT / "examples" / "esr-counter" / "src" / "serverless" / "backend.py"
    assert form.backend_file_names(template) == ["hello"]
    assert form.backend_file_names(example) == ["esr_address", "esr_increment", "esr_read", "esr_selftest"]
    for path, names in ((template, ["hello"]), (example, ["esr_address", "esr_increment", "esr_read", "esr_selftest"])):
        spec = importlib.util.spec_from_file_location("form_table_backend", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        table = form.backend_table(module)
        assert list(table) == names and all(table[name] is getattr(module, name) for name in names)


def test_a_file_ast_refuses_or_none_gives_an_empty_table(tmp_path):
    assert form.backend_names("def hello(:\n") == []
    assert form.backend_file_names(tmp_path / "absent.py") == []
    assert form.backend_table(None) == {}
    broken = tmp_path / "broken.py"
    broken.write_text("def hello():\n    return 1\n", encoding="utf-8")
    spec = importlib.util.spec_from_file_location("form_broken_backend", broken)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    broken.write_text("def hello(:\n", encoding="utf-8")
    assert form.backend_table(module) == {}
