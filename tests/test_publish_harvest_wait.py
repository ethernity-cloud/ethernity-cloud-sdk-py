"""ecld-publish before and at the harvest, over the stand-ins of
test_publish_build_gate.py: on a network whose trustedzone attests, the
members' record of the session's key set (`<session>/keyset/2`) waited for
before the harvest, every 5 s for up to 1,800 s with a line every 60 s, a
read that raises no record yet, at every run that harvests; a harvest the
members refuse for a session or service they do not hold yet made again
60 s later inside the same bound; every other failed harvest ending the
publish with status 1 over its last line after its last 15 lines, no line
naming SGX; the extraction service offered only on a twin whose machine has
no SGX device (always, a question at a terminal, ECLD_ASSUME_YES, no
terminal: status 2, a no: status 1); session_registry.wait_visible holding
nothing once the version is visible. The bounds are held through the clock
and the sleep the step is given. No docker, no chain, no SGX."""
import builtins
import functools
from types import SimpleNamespace

import pytest

from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from ethernity_cloud_sdk_py.commands.pynithy import key_set_publish, session_registry
from ethernity_cloud_sdk_py.commands.spinner import Spinner
from tests.test_publish_build_gate import (COMPOSE_CID, IMAGE_CID, SESSION, SIGNED, _Chain, _publish_module,
                                           _two_step_publish, measured_certificate, securelock_image)

NOT_HELD = "Failed to retrieve service attestation configuration: the session or service was not found"
TWIN_SESSION = "demo_SECURELOCK_V3_testnet_unsafe_1"
PEM = measured_certificate(SIGNED).strip()
NONE_RECORDED = (f"the members recorded no key set of the session {SESSION} within 1800 s: they do not hold the "
                 "session yet; publish again later, the publish goes on from there")
NO_TERMINAL = ("the harvest gave no certificate and there is no terminal to ask whether to use the Ethernity Cloud "
               "public certificate extraction service: set ECLD_REMOTE_CERT_EXTRACTION=always to use it.")


class _Clock:
    """The clock and the sleep a step is given: each sleep moves the clock
    and is recorded."""

    def __init__(self):
        self.t = 0.0
        self.sleeps = []

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.t += seconds


class _Members(_Chain):
    """_Chain whose key store answers version 0 while `held_back`, and the
    answers of `before` (a record, or an exception raised) first; each read
    is the step "record", at the clock's time where `clock` is given."""

    def __init__(self, before=(), held_back=False, clock=None, **kwargs):
        super().__init__(**kwargs)
        self.before = list(before)
        self.held_back = held_back
        self.clock = clock
        self.read_at = []

    def members_record(self, validator_registry, name):
        self.steps.append("record")
        self.asked.append((validator_registry, name))
        if self.clock is not None:
            self.read_at.append(self.clock.t)
        if self.before:
            answer = self.before.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer
        return (0, b"") if self.held_back else self.record


def _wait(chain, clock):
    lines = []
    key_set_publish.wait_for_session(lambda name: chain.members_record("0xvr", name), SESSION, sleep=clock.sleep,
                                     now=clock.now, log=lines.append)
    return lines


def _line(seconds):
    return (f"\t   Waiting for the members to hold the session {SESSION} (their record of its key set), "
            f"{seconds} s of 1800 s")


def test_the_record_at_the_first_read_is_taken_with_no_wait(securelock_image):
    chain, clock = _Members(record=securelock_image.record), _Clock()
    assert _wait(chain, clock) == [] and clock.sleeps == []
    assert chain.asked == [("0xvr", f"{SESSION}/keyset/2")]


def test_reads_that_raise_or_answer_version_0_are_no_record_a_read_every_5_s_and_a_line_every_60_s(
        securelock_image):
    clock = _Clock()
    before = [(0, b"")] * 2 + [ConnectionError("no answer")] + [(0, b"")] * 26
    chain = _Members(before=before, record=securelock_image.record)
    assert _wait(chain, clock) == [_line(60), _line(120)]
    assert len(chain.asked) == 30 and set(clock.sleeps) == {5} and clock.t == 145
    assert (key_set_publish.RECORD_POLL_SECONDS, key_set_publish.SESSION_WAIT_SECONDS,
            key_set_publish.SESSION_LINE_SECONDS) == (5, 1800, 60)


def test_no_record_within_1800_s_ends_the_wait_with_its_sentence():
    clock = _Clock()
    with pytest.raises(key_set_publish.KeySetRefusal) as refused:
        _wait(_Members(held_back=True), clock)
    assert str(refused.value) == NONE_RECORDED and clock.t == 1800


def _with_clock(monkeypatch, publish, clock):
    """_publish's harvest step given `clock`'s sleep and time."""
    monkeypatch.setattr(publish, "_extract_certificate",
                        functools.partial(publish._extract_certificate, sleep=clock.sleep, now=clock.now))


def test_a_publish_whose_members_record_nothing_ends_with_status_1_and_run_again_goes_on_waiting_again(
        monkeypatch, tmp_path, capsys, securelock_image):
    publish = _publish_module(monkeypatch, tmp_path)
    clock = _Clock()
    _with_clock(monkeypatch, publish, clock)
    chain = _Members(held_back=True)
    code, _ = _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)
    out = capsys.readouterr().out
    assert code == 1 and f"\t\u2716  {NONE_RECORDED}" in out
    assert "harvest" not in chain.steps and chain.sends == ["registerImage", "register"]
    assert out.count("Waiting for the members to hold the session") == 29, "a line every 60 s before the bound"
    chain.held_back = False
    chain.steps.clear()
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    assert chain.sends == ["registerImage", "register", "setImageKeySet", "setImageCert", "linkImage"]
    assert "Session demo_SECURELOCK_V3_testnet_1 already registered on-chain with this body" in capsys.readouterr().out
    steps = chain.steps
    assert steps.index("session") < steps.index("record") < steps.index("harvest"), \
        "a publish that finds its session registered waits for the record before the harvest too"


def _harvests(monkeypatch, publish, outputs):
    """extract_public_key_local answering each of `outputs` in turn, as
    harvest_output, with the certificate where the output holds one and
    False where not; the outputs taken are recorded."""
    made = []

    def harvest():
        output = outputs[len(made)]
        made.append(output)
        publish.harvest_output = output
        return publish._extract_certificate_pem(output) or False
    monkeypatch.setattr(publish, "extract_public_key_local", harvest)
    return made


def _extract(publish, network, clock):
    """_extract_certificate on `network` with `clock`: (its answer, None), or
    (None, the exit status)."""
    try:
        return publish._extract_certificate(Spinner(), BlockchainNetworks[network], IMAGE_CID, COMPOSE_CID,
                                            sleep=clock.sleep, now=clock.now), None
    except SystemExit as exit_:
        return None, exit_.code


def _attested(monkeypatch, tmp_path, chain, outputs, device=True):
    publish = _publish_module(monkeypatch, tmp_path)
    monkeypatch.setattr(publish, "image_registry", chain)
    monkeypatch.setattr(publish, "SGX_DEVICE", _device(tmp_path, device))
    service = []
    monkeypatch.setattr(publish.public_key_service, "main", lambda **kwargs: service.append(kwargs) or {})
    return publish, _harvests(monkeypatch, publish, outputs), service


def _device(tmp_path, there):
    path = tmp_path / "sgx_enclave"
    if there:
        path.write_text("", encoding="utf-8")
    return str(path)


def test_a_harvest_the_members_refuse_for_a_session_not_held_is_tried_again_after_60_s_then_taken(
        monkeypatch, tmp_path, capsys, securelock_image):
    clock = _Clock()
    chain = _Members(record=securelock_image.record, clock=clock)
    publish, made, service = _attested(monkeypatch, tmp_path, chain,
                                       [f"INFO start\nERROR: {NOT_HELD}\n", f"PUBLIC_CERT: {PEM}\n{securelock_image.line}\n"])
    (certificate, text), code = _extract(publish, "BLOXBERG_TESTNET", clock)
    assert code is None and certificate == PEM and securelock_image.line in text
    assert len(made) == 2 and clock.sleeps == [60] and service == []
    assert (f"\t   The members do not hold the session {SESSION} yet; the harvest is tried again in 60 s"
            in capsys.readouterr().out)


def test_a_harvest_refused_for_a_session_not_held_with_less_than_60_s_left_ends_with_its_last_line(
        monkeypatch, tmp_path, capsys, securelock_image):
    clock = _Clock()
    chain = _Members(before=[(0, b"")] * 348, record=securelock_image.record, clock=clock)
    publish, made, service = _attested(monkeypatch, tmp_path, chain, [f"INFO start\nERROR: {NOT_HELD}\n"])
    assert _extract(publish, "BLOXBERG_TESTNET", clock) == (None, 1)
    assert chain.read_at[-1] == 1740 and len(made) == 1 and service == []
    out = capsys.readouterr().out
    assert "tried again" not in out and f"\t   | ERROR: {NOT_HELD}" in out
    assert f"\t\u2716  the harvest gave no certificate: ERROR: {NOT_HELD}" in out


@pytest.mark.parametrize("device", [True, False], ids=["the device there", "no device"])
def test_any_other_failed_harvest_prints_its_last_15_lines_and_ends_with_status_1_naming_no_sgx(
        monkeypatch, tmp_path, capsys, securelock_image, device):
    clock = _Clock()
    output = "\n".join(f"line {i}" for i in range(20)) + "\nCAS ATTESTATION INVALID: the quote is refused\n\n"
    chain = _Members(record=securelock_image.record)
    publish, made, service = _attested(monkeypatch, tmp_path, chain, [output], device=device)
    assert _extract(publish, "BLOXBERG_TESTNET", clock) == (None, 1)
    out = capsys.readouterr().out
    assert "\t   last 15 line(s) from the enclave:" in out and "\t   | line 6" in out and "| line 5\n" not in out
    assert "\t\u2716  the harvest gave no certificate: CAS ATTESTATION INVALID: the quote is refused" in out
    assert "SGX" not in out and "sgx" not in out and "extraction service" not in out
    assert service == [] and clock.sleeps == [] and len(made) == 1


def test_a_harvest_s_cause_is_the_members_answer_then_the_device_then_the_output(monkeypatch, tmp_path):
    publish = _publish_module(monkeypatch, tmp_path)
    assert publish.SGX_DEVICE == "/dev/sgx_enclave"
    monkeypatch.setattr(publish, "SGX_DEVICE", _device(tmp_path, True))
    assert publish.harvest_cause(f"x\n{NOT_HELD}\n") == "session"
    assert publish.harvest_cause("ERROR: Session or service not found") == "session"
    assert publish.harvest_cause("CAS ATTESTATION INVALID") == "output"
    monkeypatch.setattr(publish, "SGX_DEVICE", str(tmp_path / "absent"))
    assert publish.harvest_cause("could not open the enclave device") == "sgx"
    assert publish.harvest_cause(NOT_HELD.upper()) == "session" and publish.harvest_cause("") == "sgx"


def _twin(monkeypatch, tmp_path, unsafe_line, device=False):
    """The publish module on BLOXBERG_TESTNET_UNSAFE whose harvest fails,
    the service answering the certificate and `unsafe_line`; answers the
    module and the service's calls."""
    publish = _publish_module(monkeypatch, tmp_path, BLOCKCHAIN_NETWORK="BLOXBERG_TESTNET_UNSAFE",
                              SECURELOCK_SESSION=TWIN_SESSION)
    monkeypatch.setattr(publish, "image_registry", _Members())
    monkeypatch.setattr(publish, "SGX_DEVICE", _device(tmp_path, device))
    _harvests(monkeypatch, publish, ["docker: Error response from daemon: no such device\n"])
    service = []
    monkeypatch.setattr(publish.public_key_service, "main",
                        lambda **kwargs: service.append(kwargs) or {"publicKey": PEM, "suite2Key": unsafe_line})
    for name in ("ECLD_REMOTE_CERT_EXTRACTION", "ECLD_ASSUME_YES", "ECLD_NON_INTERACTIVE"):
        monkeypatch.delenv(name, raising=False)
    return publish, service


def _terminal(monkeypatch, there, typed=None):
    """stdin a terminal or not; where `typed`, the input() answers it, each
    question recorded."""
    asked = []
    monkeypatch.setattr("sys.stdin", SimpleNamespace(isatty=lambda: there))
    monkeypatch.setattr(builtins, "input", lambda question="": asked.append(question) or typed)
    return asked


@pytest.fixture(scope="module")
def unsafe_line():
    from tests.litvm_checkout import suite2_spec
    return suite2_spec("key-set.json")["vectors"]["images"]["unsafeSecurelock"]["harvestLine"]


def test_a_twin_with_no_device_and_no_terminal_ends_with_status_2_and_asks_nothing(monkeypatch, tmp_path, capsys,
                                                                                    unsafe_line):
    publish, service = _twin(monkeypatch, tmp_path, unsafe_line)
    asked = _terminal(monkeypatch, False)
    assert _extract(publish, "BLOXBERG_TESTNET_UNSAFE", _Clock()) == (None, 2)
    out = capsys.readouterr().out
    assert f"\t\u2716  {NO_TERMINAL}" in out and service == [] and asked == []
    assert f"This machine has no {publish.SGX_DEVICE}: the securelock's certificate cannot be harvested here." in out
    publish, service = _twin(monkeypatch, tmp_path, unsafe_line)
    monkeypatch.setenv("ECLD_NON_INTERACTIVE", "TRUE")
    asked = _terminal(monkeypatch, True)
    assert _extract(publish, "BLOXBERG_TESTNET_UNSAFE", _Clock()) == (None, 2)
    assert service == [] and asked == []
    publish, service = _twin(monkeypatch, tmp_path, unsafe_line)
    monkeypatch.setenv("ECLD_ASSUME_YES", "yes")
    _terminal(monkeypatch, False)
    assert _extract(publish, "BLOXBERG_TESTNET_UNSAFE", _Clock()) == (None, 2), "no terminal: the question is not asked"


def test_a_twin_with_always_uses_the_service_without_a_question(monkeypatch, tmp_path, unsafe_line):
    publish, service = _twin(monkeypatch, tmp_path, unsafe_line)
    monkeypatch.setenv("ECLD_REMOTE_CERT_EXTRACTION", "always")
    asked = _terminal(monkeypatch, False)
    (certificate, text), code = _extract(publish, "BLOXBERG_TESTNET_UNSAFE", _Clock())
    assert code is None and certificate == PEM and text == unsafe_line and asked == []
    (call,) = service
    assert (call["enclave_name"], call["network"], call["ipfs_hash"], call["docker_composer_hash"]) == (
        "demo-unsafe", "BLOXBERG_TESTNET_UNSAFE", IMAGE_CID, COMPOSE_CID)
    assert publish.config.read("REMOTE_CERT_EXTRACTION") is None


def test_a_twin_at_a_terminal_asks_a_yes_uses_the_service_and_a_no_ends_with_status_1(monkeypatch, tmp_path, capsys,
                                                                                     unsafe_line):
    publish, service = _twin(monkeypatch, tmp_path, unsafe_line)
    asked = _terminal(monkeypatch, True, typed="no")
    assert _extract(publish, "BLOXBERG_TESTNET_UNSAFE", _Clock()) == (None, 1)
    assert len(asked) == 1 and "extraction service" in asked[0] and service == []
    assert ("Exiting: the image is registered without its certificate and takes no order until a publish writes it."
            in capsys.readouterr().out)
    for typed in ("yes", "y"):
        publish, service = _twin(monkeypatch, tmp_path, unsafe_line)
        _terminal(monkeypatch, True, typed=typed)
        assert _extract(publish, "BLOXBERG_TESTNET_UNSAFE", _Clock())[1] is None and len(service) == 1
    publish, service = _twin(monkeypatch, tmp_path, unsafe_line)
    monkeypatch.setenv("ECLD_ASSUME_YES", "True")
    asked = _terminal(monkeypatch, True, typed="no")
    assert _extract(publish, "BLOXBERG_TESTNET_UNSAFE", _Clock())[1] is None and asked == [] and len(service) == 1


def test_a_twin_with_never_ends_with_status_1_and_one_whose_device_is_there_ends_with_the_output(
        monkeypatch, tmp_path, capsys, unsafe_line):
    publish, service = _twin(monkeypatch, tmp_path, unsafe_line)
    monkeypatch.setenv("ECLD_REMOTE_CERT_EXTRACTION", "never")
    _terminal(monkeypatch, True, typed="yes")
    assert _extract(publish, "BLOXBERG_TESTNET_UNSAFE", _Clock()) == (None, 1) and service == []
    assert "Remote extraction disabled by ECLD_REMOTE_CERT_EXTRACTION=never" in capsys.readouterr().out
    publish, service = _twin(monkeypatch, tmp_path, unsafe_line, device=True)
    _terminal(monkeypatch, True, typed="yes")
    assert _extract(publish, "BLOXBERG_TESTNET_UNSAFE", _Clock()) == (None, 1) and service == []
    out = capsys.readouterr().out
    assert "\t\u2716  the harvest gave no certificate: docker: Error response from daemon: no such device" in out


def test_a_row_that_attests_with_no_device_ends_with_the_output_s_last_line_and_never_asks_the_service(
        monkeypatch, tmp_path, capsys, securelock_image):
    clock = _Clock()
    chain = _Members(record=securelock_image.record)
    publish, made, service = _attested(monkeypatch, tmp_path, chain, ["could not start the enclave\n"], device=False)
    monkeypatch.setenv("ECLD_REMOTE_CERT_EXTRACTION", "always")
    asked = _terminal(monkeypatch, True, typed="yes")
    assert _extract(publish, "BLOXBERG_TESTNET", clock) == (None, 1)
    out = capsys.readouterr().out
    assert "\t\u2716  the harvest gave no certificate: could not start the enclave" in out
    assert service == [] and asked == [] and "has no" not in out


def test_the_saved_choice_of_an_older_publish_is_read_no_more(monkeypatch, tmp_path, capsys, unsafe_line):
    publish, service = _twin(monkeypatch, tmp_path, unsafe_line)
    publish.config.write("REMOTE_CERT_EXTRACTION", "always")
    _terminal(monkeypatch, False)
    assert _extract(publish, "BLOXBERG_TESTNET_UNSAFE", _Clock()) == (None, 2) and service == []
    assert publish.config.read("REMOTE_CERT_EXTRACTION") == "always", "the member is left in the file"


def test_wait_visible_reads_the_version_every_5_s_and_holds_nothing_once_it_is_visible(monkeypatch, capsys):
    clock = _Clock()
    monkeypatch.setattr(session_registry, "time", SimpleNamespace(time=clock.now, sleep=clock.sleep))
    monkeypatch.setattr(session_registry, "_web3", lambda url: SimpleNamespace(
        eth=SimpleNamespace(contract=lambda address, abi: None)))
    answers = [None, (1, bytes.fromhex("ab" * 32))]
    monkeypatch.setattr(session_registry, "latest_record", lambda reg, name: answers.pop(0))
    session_registry.wait_visible("http://rpc.invalid", "0x" + "11" * 20, SESSION, "ab" * 32)
    assert clock.sleeps == [5] and answers == []
    out = capsys.readouterr().out
    assert f"session {SESSION} visible on chain at 0x{'ab' * 32}" in out and "holding" not in out
