"""The commands asked for their help, and the signals: --help and -h of
ecld-init, ecld-build and ecld-publish print the command's use and end with
status 0 before the command's module is imported (no .config.json loaded or
written, no chain read, VERSION as it stood); ecld-run with its output on a
pipe, ended by a signal after its first lines, leaves them in the pipe; a
publish whose process started with SIGINT ignored ends on SIGINT through
its finally, its harvest's container removed, the registry removed and the
Kubo released (where the platform sends the signal to a process)."""
import json
import os
import queue
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from ethernity_cloud_sdk_py import cli, command_help

REPO = Path(__file__).resolve().parents[1]
COMMANDS = {"ecld-init": ("main_init", "ethernity_cloud_sdk_py.commands.init"),
            "ecld-build": ("main_build", "ethernity_cloud_sdk_py.commands.build"),
            "ecld-publish": ("main_publish", "ethernity_cloud_sdk_py.commands.publish")}


def _help(monkeypatch, command, flag):
    entry, module = COMMANDS[command]
    for name in [m for m in sys.modules if m.startswith("ethernity_cloud_sdk_py.commands")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setattr(sys, "argv", [command, flag])
    with pytest.raises(SystemExit) as ended:
        getattr(cli, entry)()
    return ended.value.code, module in sys.modules


@pytest.mark.parametrize("command", sorted(COMMANDS))
@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_help_prints_the_use_and_ends_before_the_command_s_module_is_imported(monkeypatch, tmp_path, capsys,
                                                                              command, flag):
    monkeypatch.chdir(tmp_path)
    code, imported = _help(monkeypatch, command, flag)
    out = capsys.readouterr().out
    assert code == 0 and not imported
    assert out == "\n".join(command_help.USAGE[command]) + "\n" and out.startswith(f"Usage: {command}\n")
    assert "File not found" not in out and list(tmp_path.iterdir()) == []
    assert not [m for m in sys.modules if m.startswith("ethernity_cloud_sdk_py.commands.")], \
        "no command module, so no chain read and no configuration"


@pytest.mark.parametrize("command", sorted(COMMANDS))
def test_help_in_a_project_leaves_its_configuration_and_version_as_they_stood(monkeypatch, tmp_path, capsys,
                                                                             command):
    stored = json.dumps({"PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "VERSION": 3})
    (tmp_path / ".config.json").write_text(stored, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert _help(monkeypatch, command, "--help") == (0, False)
    assert (tmp_path / ".config.json").read_text(encoding="utf-8") == stored
    assert sorted(p.name for p in tmp_path.iterdir()) == [".config.json"]


def test_the_three_uses_stand_in_one_place_and_name_this_sdk_s_files():
    assert sorted(command_help.USAGE) == sorted(COMMANDS)
    text = "\n".join(line for lines in command_help.USAGE.values() for line in lines)
    assert ".config.json" in text and "build/registry" in text and ".env" not in text.replace("ECLD_", "")


# ------------------------------------------------------------- ecld-run on a pipe

RUN_CHILD = r"""
import sys, types
runner_module = types.ModuleType("ethernity_cloud_runner_py.runner")


class Runner:
    def __init__(self, network_name, network_type):
        pass

    def set_log_level(self, level):
        pass

    def set_private_key(self, key):
        pass

    def set_storage_ipfs(self, url, token=""):
        pass

    def connect(self):
        pass

    def run(self, *args, **kwargs):
        pass

    def is_running(self):
        return True

    def get_state(self):
        return {"progress": "WAITING_FOR_NODE", "status": "RUNNING"}

    def get_result(self):
        return None


runner_module.EthernityCloudRunner = Runner
# The runner's table as this release's row of the network gives it.
runner_module.network_entry = lambda name, kind: types.SimpleNamespace(PROTOCOL_ADDRESS=__import__(
    "ethernity_cloud_sdk_py.commands.enums", fromlist=["BlockchainNetworks"]).BlockchainNetworks.BLOXBERG_TESTNET
    .protocol_contract_address)
package = types.ModuleType("ethernity_cloud_runner_py")
package.runner = runner_module
sys.modules["ethernity_cloud_runner_py"] = package
sys.modules["ethernity_cloud_runner_py.runner"] = runner_module
from ethernity_cloud_sdk_py.commands import run
sys.exit(run.main(["--network", "BLOXBERG_TESTNET", "--securelock", "demo", "--ipfs", "http://127.0.0.1:5001",
                   "--bid-wei", "5", "f()"]))
"""


def _child_env():
    env = {name: value for name, value in os.environ.items() if not name.startswith(("ECLD_", "EXEC_"))}
    env.update(PYTHONPATH=str(REPO), PYTHONIOENCODING="utf-8", ECLD_PRIVATE_KEY="0x" + "44" * 32)
    return env


def _lines_of(stream, until, seconds):
    """The lines `stream` gives until one holds `until` or `seconds` pass."""
    lines = queue.Queue()
    threading.Thread(target=lambda: [lines.put(line) for line in iter(stream.readline, b"")] and None,
                     daemon=True).start()
    taken, deadline = [], time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            line = lines.get(timeout=0.2).decode("utf-8", "replace")
        except queue.Empty:
            continue
        taken.append(line.rstrip("\n").rstrip("\r"))
        if until in line:
            break
    return taken, lines


def test_ecld_run_on_a_pipe_ended_by_a_signal_after_its_first_lines_leaves_them_in_the_pipe(tmp_path):
    child = subprocess.Popen([sys.executable, "-c", RUN_CHILD], cwd=tmp_path, env=_child_env(),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        taken, _ = _lines_of(child.stdout, "[WAITING_FOR_NODE] RUNNING", 60)
    finally:
        if sys.platform == "win32":
            child.terminate()
        else:
            child.send_signal(signal.SIGTERM)
        code = child.wait(30)
    assert taken[0] == "network   : BLOXBERG_TESTNET"
    assert "submitting the request... (it is added on chain and costs gas)" in taken
    assert taken[-1] == "[WAITING_FOR_NODE] RUNNING", taken
    if sys.platform != "win32":
        assert code == 130 and b"ecld-run: interrupted" in child.stderr.read()


# ------------------------------------------------------------- a publish and SIGINT

PUBLISH_CHILD = r"""
import json, sys, threading
events_file = sys.argv[1]
from ethernity_cloud_sdk_py.commands.pynithy import publish
events = []


def record(event):
    events.append(event)
    with open(events_file, "w", encoding="utf-8") as f:
        json.dump(events, f)


class Kubo:
    container, api_url = "ecld-kubo-demo", "http://127.0.0.1:5001"

    def start(self):
        return True

    def release(self):
        record("kubo released")


class Registry:
    tree, host = "tree", "127.0.0.1:49153"

    def start(self):
        return True

    def stop(self):
        record("registry removed")


class Chain:
    image_registry_address = "0x" + "aa" * 20

    def set_private_key(self, key):
        pass

    def seeding_open(self):
        return False


ended = threading.Event()


class Output:
    def readline(self):
        ended.wait(60)
        return b""


class Harvest:
    stdout, returncode = Output(), None

    def poll(self):
        return None

    def terminate(self):
        record("harvest ended")
        ended.set()

    def kill(self):
        ended.set()

    def wait(self, timeout=None):
        return 0


def harvesting(*args, **kwargs):
    record("harvesting")
    publish.run_harvest(["docker-compose", "run"], "ecld-harvest-demo")


publish.LocalKubo = lambda name: Kubo()
publish.LocalRegistry = lambda name, tree: Registry()
publish.image_registry = Chain()
publish._harvest_process = lambda command: Harvest()
publish._remove_container = lambda name: record("container " + name + " removed")
publish.build_dir = "."
publish._publish = harvesting
publish.main("0x" + "11" * 32)
"""


@pytest.mark.skipif(sys.platform == "win32" or not hasattr(signal, "SIGINT"),
                    reason="the platform sends no SIGINT to one process started with it ignored")
def test_a_publish_started_with_sigint_ignored_ends_on_sigint_through_its_finally(tmp_path):
    digest, signed = "sha256:" + "ab" * 32, "81a7f8e8" + "0" * 56
    (tmp_path / ".config.json").write_text(json.dumps({
        "PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "DAPP_TYPE": "Pynithy", "VERSION": 1,
        "SECURELOCK_IMAGE_DIGEST": digest, "MRENCLAVE_SECURELOCK_SIGNED": signed, "TRUSTEDZONE_IMAGE_DIGEST": digest,
        "MRENCLAVE_TRUSTEDZONE_SIGNED": signed, "LAS_IMAGE_DIGEST": digest, "BUILD_NETWORK": "BLOXBERG_TESTNET",
        "BUILD_TEMPLATE": "Pynithy"}), encoding="utf-8")
    events = tmp_path / "events.json"
    child = subprocess.Popen([sys.executable, "-c", PUBLISH_CHILD, str(events)], cwd=tmp_path, env=_child_env(),
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                             preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN))
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and not (events.exists() and "harvesting" in events.read_text()):
        time.sleep(0.1)
    child.send_signal(signal.SIGINT)
    try:
        child.wait(30)
    finally:
        if child.poll() is None:
            child.kill()
    recorded = json.loads(events.read_text(encoding="utf-8"))
    assert recorded == ["harvesting", "harvest ended", "container ecld-harvest-demo removed", "registry removed",
                        "kubo released"], child.stderr.read()
