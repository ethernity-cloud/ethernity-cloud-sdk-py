"""The registration of a securelock by ecld-publish on the attested road,
over the chain stand-in of test_publish_build_gate.py: the certificate on
chain is the PEM block alone; the extraction service's answer is read by its
two members, publicKey and suite2Key; the key set is read back before the
certificate, which is written only once the network's IPFS node holds the
tree and the compose pinned (pin/ls every 30 s for up to 3,600 s); a publish
stopped after any send and run again makes one registration of each and
every later step; a certified image goes on to its reward address, set at
every run, and its link. A member's REST port is the members' rule for every
enclave port. The local harvest is bounded: its output is read as it comes,
the run ended once it holds the certificate and the suite-2 line or 900 s
after it began, and its container removed. No docker, no chain, no IPFS
node."""
import threading
from types import SimpleNamespace

import pytest

from ethernity_cloud_sdk_py.commands.pynithy import cas_resolver, ipfs_client
from ethernity_cloud_sdk_py.commands.spinner import Spinner
from tests.test_publish_build_gate import (CERTIFICATE, COMPOSE_CID, DIGEST, IMAGE_CID, KEY, NETWORK_IPFS, SESSION,
                                           SIGNED, _Chain, _docker, _IPFS, _Kubo, _publish_module, _Registry,
                                           _two_step_publish, measured_certificate, securelock_image)

REWARD = "0x" + "88" * 20


def _run(publish, tmp_path):
    """_publish over the stand-ins in place; the exit code, None for a
    publish that completes."""
    try:
        publish._publish(KEY, Spinner(), _IPFS(), _Kubo("demo"), _Registry("demo", str(tmp_path / "build" / "registry")),
                         (DIGEST, SIGNED), NETWORK_IPFS)
    except SystemExit as exit_:
        return exit_.code
    return None


# ------------------------------------------------------------- the certificate

@pytest.fixture(scope="module")
def unsafe_securelock_image():
    """The -unsafe securelock image of spec/key-set.json's vectors: its
    harvest line and its value at keyVersion 1."""
    from tests.litvm_checkout import suite2_spec
    image = suite2_spec("key-set.json")["vectors"]["images"]["unsafeSecurelock"]
    return SimpleNamespace(line=image["harvestLine"], value=bytes.fromhex(image["value"].removeprefix("0x")))


@pytest.mark.parametrize("suite2_key", [True, False], ids=["with suite2Key", "without suite2Key"])
def test_the_certificate_on_chain_is_the_pem_block_alone_and_the_service_s_answer_is_read_by_its_members(
        monkeypatch, tmp_path, capsys, unsafe_securelock_image, suite2_key):
    """On a twin whose machine has no SGX device, without a local harvest,
    the extraction service's publicKey holds the PEM block among other
    lines and the suite-2 line beside it; the key set is read from
    suite2Key alone, and without that member none is."""
    publish = _publish_module(monkeypatch, tmp_path, BLOCKCHAIN_NETWORK="BLOXBERG_TESTNET_UNSAFE",
                              SECURELOCK_SESSION="demo_SECURELOCK_V3_testnet_unsafe_1")
    monkeypatch.setenv("ECLD_REMOTE_CERT_EXTRACTION", "always")
    monkeypatch.setattr(publish, "SGX_DEVICE", str(tmp_path / "no-sgx-device"))
    pem = measured_certificate(SIGNED)
    answer = {"publicKey": f"PUBLIC_CERT: {pem}\n{unsafe_securelock_image.line}\nlog line"}
    if suite2_key:
        answer["suite2Key"] = unsafe_securelock_image.line
    chain = _Chain()
    _docker(monkeypatch, publish, SIGNED, DIGEST, chain=chain)
    monkeypatch.setattr(publish, "extract_public_key_local", lambda: False)
    monkeypatch.setattr(publish.public_key_service, "main", lambda **kwargs: dict(answer))
    code = _run(publish, tmp_path)
    if suite2_key:
        assert code is None
        assert chain.certs == {IMAGE_CID: pem.strip()}
        assert chain.key_sets[IMAGE_CID] == unsafe_securelock_image.value
    else:
        assert code == 1 and chain.certs == {} and chain.key_sets == {}
        assert "the enclave printed no SUITE2_KEY:0051: line" in capsys.readouterr().out


# ------------------------------------------------------------- the order and the pins

def test_the_key_set_is_read_back_and_both_pins_held_before_the_certificate(monkeypatch, tmp_path,
                                                                           securelock_image):
    publish = _publish_module(monkeypatch, tmp_path)
    chain = _Chain()
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    assert chain.steps == ["register", ("epc", IMAGE_CID, 1), "session", "harvest", ("keyset", IMAGE_CID),
                           "readback", ("pin", IMAGE_CID), ("pin", COMPOSE_CID), "cert", "link"]
    assert chain.sends == ["registerImage", "register", "setImageKeySet", "setImageCert", "linkImage"]


@pytest.mark.parametrize("pinned", [(), (IMAGE_CID,), (COMPOSE_CID,)])
def test_no_certificate_is_sent_while_a_pin_is_missing_and_the_certificate_follows_both(monkeypatch, tmp_path, capsys,
                                                                                       securelock_image, pinned):
    publish = _publish_module(monkeypatch, tmp_path)
    chain = _Chain(pinned=pinned)
    code, kubo = _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)
    assert code == 1 and chain.certs == {} and "cert" not in chain.steps
    missing = next(cid for cid in (IMAGE_CID, COMPOSE_CID) if cid not in pinned)
    out = capsys.readouterr().out
    assert (f"No certificate is written before https://ipfs.example holds the image {IMAGE_CID} and its compose "
            f"{COMPOSE_CID} pinned.") in out
    assert f"https://ipfs.example has not pinned {missing} within 3600 s: no certificate is written" in out
    assert kubo.serving is True
    chain.pinned_cids = {IMAGE_CID, COMPOSE_CID}
    chain.steps.clear()
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    assert chain.sends == ["registerImage", "register", "setImageKeySet", "setImageCert", "linkImage"]
    assert "harvest" in chain.steps and chain.steps.index(("pin", COMPOSE_CID)) < chain.steps.index("cert")


class _Node:
    """An IPFS node whose pin/ls lists the CIDs of `pinned`, a set the test
    changes, each answer counted."""

    api_url = "https://ipfs.example"

    def __init__(self, pinned=()):
        self.pinned_cids = set(pinned)
        self.asked = 0

    def pinned(self, cid):
        self.asked += 1
        return cid in self.pinned_cids


def test_the_wait_for_a_pin_asks_every_30_s_for_up_to_3600_s_and_names_the_node_and_the_cid(capsys):
    clock = SimpleNamespace(t=0.0)
    sleep = lambda seconds: setattr(clock, "t", clock.t + seconds)
    node = _Node()
    assert ipfs_client.wait_until_pinned(node, IMAGE_CID, sleep=sleep, now=lambda: clock.t) is False
    assert clock.t == 3600 and node.asked == 3600 // 30 + 1
    assert (ipfs_client.PIN_POLL_SECONDS, ipfs_client.PIN_WAIT_SECONDS) == (30, 3600)
    assert f"Waiting for https://ipfs.example to pin {IMAGE_CID} (every 30 s, up to 3600 s)" in capsys.readouterr().out
    clock.t = 0.0

    def pinned_at_the_third_ask(cid):
        node.asked += 1
        return node.asked >= 3

    node.asked = 0
    node.pinned = pinned_at_the_third_ask
    assert ipfs_client.wait_until_pinned(node, IMAGE_CID, sleep=sleep, now=lambda: clock.t) is True
    assert clock.t == 60
    assert f"{IMAGE_CID} is pinned on https://ipfs.example" in capsys.readouterr().out


def test_pinned_is_pin_ls_of_a_recursive_pin_under_the_client_s_header(monkeypatch):
    asked = []

    class _Answer:
        def __init__(self, status, body):
            self.status_code, self._body = status, body

        def json(self):
            if isinstance(self._body, Exception):
                raise self._body
            return self._body

    answers = []
    monkeypatch.setattr(ipfs_client.requests, "post",
                        lambda url, headers=None, timeout=None: asked.append((url, headers, timeout)) or answers.pop(0))
    client = ipfs_client.IPFSClient("https://ipfs.example", "token")
    answers.extend([_Answer(200, {"Keys": {IMAGE_CID: {"Type": "recursive"}}}), _Answer(200, {"Keys": {}}),
                    _Answer(500, {"Keys": {IMAGE_CID: {}}}), _Answer(200, ValueError("no JSON")),
                    _Answer(200, ["no object"])])
    assert [client.pinned(IMAGE_CID) for _ in range(5)] == [True, False, False, False, False]
    assert asked[0] == (f"https://ipfs.example/api/v0/pin/ls?arg={IMAGE_CID}&type=recursive",
                        {"Authorization": "token"}, 30)


# ------------------------------------------------------------- a publish run again

SENDS = ["registerImage", "changeImageRewardAddress", "register", "setImageKeySet", "setImageCert", "linkImage"]


@pytest.mark.parametrize("stopped_after", SENDS)
def test_a_publish_stopped_after_a_send_and_run_again_makes_one_registration_and_every_later_step(
        monkeypatch, tmp_path, securelock_image, stopped_after):
    publish = _publish_module(monkeypatch, tmp_path, REWARD_ADDRESS=REWARD)
    chain = _Chain(stop_after=stopped_after)
    code, _ = _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)
    assert code == "stopped" and chain.sends[-1] == stopped_after
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    for once in ("registerImage", "register", "setImageKeySet", "setImageCert", "changeImageRewardAddress"):
        assert chain.sends.count(once) == 1, (once, chain.sends)
    assert chain.sends[-1] == "linkImage" and set(chain.sends) == set(SENDS)
    assert chain.certs == {IMAGE_CID: CERTIFICATE} and chain.rewards == {IMAGE_CID: REWARD}
    assert chain.links == {SESSION: IMAGE_CID}
    # Harvested once more where the run stopped between the harvest and the
    # certificate; a certified image is harvested no more.
    assert chain.steps.count("harvest") == (2 if stopped_after == "setImageKeySet" else 1)
    # The reward address is set with the registration, before the
    # certificate, at every run.
    rewards = [index for index, step in enumerate(chain.steps) if step == "reward"]
    assert rewards and all(chain.steps[index - 1] == "register" for index in rewards)
    assert rewards[0] < chain.steps.index("cert")


def test_a_certified_image_goes_on_to_its_link_its_reward_address_set_with_the_registration(
        monkeypatch, tmp_path, capsys, securelock_image):
    publish = _publish_module(monkeypatch, tmp_path)
    chain = _Chain()
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    chain.steps.clear()
    del chain.sends[:]
    publish.config.write("REWARD_ADDRESS", REWARD)
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    assert f"{IMAGE_CID} is certified: the publish goes on to its link\n" in capsys.readouterr().out
    assert chain.steps == ["register", "reward", ("epc", IMAGE_CID, 1), "session", "link"]
    assert chain.sends == ["changeImageRewardAddress", "linkImage"]
    chain.steps.clear()
    del chain.sends[:]
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    assert chain.steps[:2] == ["register", "reward"] and chain.sends == ["linkImage"]


@pytest.mark.parametrize("reward, refusal", [
    ("0x" + "00" * 20, "REWARD_ADDRESS is the zero address; leave it empty to be paid at the publishing wallet"),
    ("0x1234", "REWARD_ADDRESS 0x1234 is not an address"),
    ("0x" + "gg" * 20, "is not an address"),
])
def test_a_zero_or_malformed_reward_address_is_refused_before_a_send(monkeypatch, tmp_path, capsys,
                                                                     securelock_image, reward, refusal):
    publish = _publish_module(monkeypatch, tmp_path, REWARD_ADDRESS=reward)
    chain = _Chain()
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] == 1
    assert chain.sends == [] and chain.steps == [] and refusal in capsys.readouterr().out


# ------------------------------------------------------------- the members' REST port

@pytest.mark.parametrize("enclave, rest", [(19787, 9103), (19785, 9101), (18765, 8081), (19765, 9081),
                                           (10685, 1), (10684, None), (76219, 65535), (76220, None)])
def test_a_member_s_rest_port_is_the_members_rule_for_every_enclave_port(enclave, rest):
    assert cas_resolver.rest_port_for(enclave) == rest


def test_an_endpoint_without_a_rest_port_is_passed_over(monkeypatch):
    asked = []
    monkeypatch.setattr(cas_resolver, "_registry", lambda rpc, address: (None, None, 1))
    monkeypatch.setattr(cas_resolver, "_endpoints_of", lambda reg, store, index: [("a.example", 9000),
                                                                                  ("b.example", 19787)])
    monkeypatch.setattr(cas_resolver, "identity_answers", lambda host, port, timeout: asked.append((host, port)) or "0x1")
    assert cas_resolver.resolve_cas("http://rpc", "0x" + "11" * 20, start_at=0) == "b.example:19787"
    assert asked == [("b.example", 9103)]


# ------------------------------------------------------------- the bounded harvest

class _Output:
    """A pipe of lines that blocks after the last one until `close`."""

    def __init__(self, lines):
        self.lines = list(lines)
        self.closed = threading.Event()

    def readline(self):
        if self.lines:
            return self.lines.pop(0)
        self.closed.wait(30)
        return b""


class _Process:
    """A harvest's run that prints `lines` and never ends by itself, unless
    `ends` with its status."""

    def __init__(self, lines, ends=None):
        self.stdout = _Output(lines)
        self.ends = ends
        self.returncode = None
        self.terminated = 0
        if ends is not None:
            self.stdout.lines.append(b"")

    def poll(self):
        if self.ends is not None and not self.stdout.lines:
            self.returncode = self.ends
        return self.returncode

    def terminate(self):
        self.terminated += 1
        self.returncode = -15
        self.stdout.closed.set()

    def kill(self):
        self.terminate()

    def wait(self, timeout=None):
        return self.returncode


@pytest.fixture
def harvest(monkeypatch, tmp_path):
    """The publish module with its harvest's run and container removal
    replaced: `start(lines, ends)` makes the next run; answers the module,
    the runs made and the containers removed."""
    publish = _publish_module(monkeypatch, tmp_path)
    monkeypatch.setattr(publish, "build_dir", tmp_path, raising=False)
    runs, removed = [], []
    state = SimpleNamespace(next=None)

    def start(command):
        runs.append((command, state.next))
        return state.next

    monkeypatch.setattr(publish, "_harvest_process", start)
    monkeypatch.setattr(publish, "_remove_container", removed.append)
    yield SimpleNamespace(publish=publish, runs=runs, removed=removed, state=state)
    for _, process in runs:
        process.stdout.closed.set()


def test_a_harvest_that_prints_both_and_never_ends_is_taken_and_its_container_removed(harvest, securelock_image):
    lines = [b"INFO starting\n", f"PUBLIC_CERT: {CERTIFICATE}\n".encode(), f"{securelock_image.line}\n".encode()]
    harvest.state.next = _Process(lines)
    assert harvest.publish.extract_public_key_local() == CERTIFICATE
    command, process = harvest.runs[0]
    assert command == ["docker-compose", "run", "--rm", "--name", "ecld-harvest-demo", "etny-securelock"]
    assert process.terminated == 1
    assert harvest.removed == ["ecld-harvest-demo", "ecld-harvest-demo"]
    assert securelock_image.line in harvest.publish.harvest_output


def test_a_harvest_that_prints_nothing_fails_after_its_bound(harvest, monkeypatch):
    monkeypatch.setattr(harvest.publish, "HARVEST_SECONDS", 0.3)
    harvest.state.next = _Process([])
    assert harvest.publish.extract_public_key_local() is False
    assert harvest.runs[0][1].terminated == 1 and harvest.removed == ["ecld-harvest-demo"] * 2
    assert harvest.publish.harvest_output == "" and harvest.publish.HARVEST_SECONDS == 0.3


def test_the_harvest_s_bound_is_900_s(harvest):
    assert harvest.publish.HARVEST_SECONDS == 900


def test_a_run_that_ended_with_the_certificate_alone_is_a_harvest_and_one_that_failed_is_not(harvest):
    harvest.state.next = _Process([f"PUBLIC_CERT: {CERTIFICATE}\n".encode()], ends=0)
    assert harvest.publish.extract_public_key_local() == CERTIFICATE
    harvest.state.next = _Process([f"PUBLIC_CERT: {CERTIFICATE}\n".encode(), b"CAS refused the quote\n"], ends=1)
    assert harvest.publish.extract_public_key_local() is False
    assert harvest.publish.harvest_output.endswith("CAS refused the quote\n"), "the caller tells its cause and tail"
