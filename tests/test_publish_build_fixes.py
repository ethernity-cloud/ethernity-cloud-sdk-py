"""The commands that build, register and publish: a member's CAS endpoint
and ECLD_CAS_ADDR held to the form of an endpoint (cas_resolver endpoint_of,
cas_override), an endpoint that is no UTF-8 text passed over and the
validator's others taken, the compose rendered from an admitted host; ecld-build's
version counted once over both modules' own configuration; a registry
transaction sent once, its receipt waited for within a bound; a certificate
that does not parse refused; the local compose's LAS the project's, with no
port and no restart policy, removed by the publish; a private key held to its
form before a library sees it; debugAllowed false. No chain, no docker."""
import importlib
import json
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from tests.cas_answers import VALIDATORS
from tests.test_publish_build_gate import CAS, HOST, _compose_stand_ins, _publish_module
from tests.validators_rpc import NO_TEXT, ValidatorsRpc

TEMPLATE = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py" / "templates" / "src" / "serverless"


@pytest.fixture
def cas_resolver():
    return importlib.import_module("ethernity_cloud_sdk_py.commands.pynithy.cas_resolver")


OUTSIDE = ["/dns4/cas\nentrypoint: x/tcp/19767", "/dns4/a$'b/tcp/19767", "/dns4/a b/tcp/19767", "/dns4//tcp/19767",
           "/ip4/10.0.0.1/tcp/0", "/ip4/10.0.0.1/tcp/65536", "/ip4/10.0.0.1/tcp/80 ", "/ip4/10.0.0.1/tcp/+80",
           "/ip4/10.0.0.1/tcp/8_0", "/ip6/::1/tcp/19767", "/dns4/" + "a" * 254 + "/tcp/19767"]


@pytest.mark.parametrize("multiaddr", OUTSIDE)
def test_an_endpoint_outside_the_form_is_passed_over_and_the_next_taken(cas_resolver, monkeypatch, multiaddr):
    assert cas_resolver.parse_multiaddr(multiaddr) is None
    monkeypatch.delenv("ECLD_CAS_ADDR", raising=False)
    monkeypatch.setattr(cas_resolver, "_registry", lambda rpc, registry: (None, None, 1))
    monkeypatch.setattr(cas_resolver, "_multiaddrs_of",
                        lambda reg, store, index: [multiaddr, "/dns4/cas-2.example/tcp/19787"])
    assert cas_resolver.published_cas_address("http://rpc", "0x" + "be" * 20) == "cas-2.example:19787"
    assert cas_resolver.parse_multiaddr("/ip4/10.0.0.1/tcp/65535") == ("10.0.0.1", 65535)


def test_the_end_that_names_the_endpoints_found_names_none_outside_the_form(cas_resolver, monkeypatch):
    monkeypatch.delenv("ECLD_CAS_ADDR", raising=False)
    monkeypatch.setattr(cas_resolver, "_registry", lambda rpc, registry: (None, None, 1))
    monkeypatch.setattr(cas_resolver, "_multiaddrs_of", lambda reg, store, index: [
        "/ip6/::1/tcp/19767", "/dns6/cas6.example/tcp/19767", "/onion3/abc:19767"])
    with pytest.raises(SystemExit) as ended:
        cas_resolver.published_cas_address("http://rpc", "0x" + "be" * 20)
    assert str(ended.value).endswith("(found /dns6/cas6.example/tcp/19767)")


@pytest.fixture
def validators(cas_resolver, monkeypatch):
    """The set two active validators make, each with two endpoints that are
    no UTF-8 text before its usable one, read by web3 itself (ValidatorsRpc);
    `dialled` holds the hosts asked for their identity, each answering."""
    monkeypatch.delenv("ECLD_CAS_ADDR", raising=False)
    rpc = ValidatorsRpc([("0x" + "a1" * 20, [*NO_TEXT, b"/dns4/cas.example/tcp/19767"]),
                         ("0x" + "a2" * 20, [*NO_TEXT, b"/ip4/10.0.0.5/tcp/19787"])])
    rpc.dialled = []
    monkeypatch.setattr(cas_resolver.Web3, "HTTPProvider", lambda url, request_kwargs: rpc)
    monkeypatch.setattr(cas_resolver, "identity_answers",
                        lambda host, rest_port, timeout: rpc.dialled.append((host, rest_port)) or "0x" + "a1" * 20)
    return rpc


def test_an_endpoint_that_is_no_utf_8_text_is_passed_over_by_both_walks_the_validator_s_other_taken(cas_resolver,
                                                                                                   validators):
    assert cas_resolver.published_cas_address("http://rpc", VALIDATORS) == "cas.example:19767"
    assert cas_resolver.resolve_cas("http://rpc", VALIDATORS, start_at=0) == "cas.example:19767"
    assert cas_resolver.resolve_cas("http://rpc", VALIDATORS, start_at=1) == "10.0.0.5:19787"
    assert validators.dialled == [("cas.example", 9083), ("10.0.0.5", 9103)]


def test_a_validator_whose_endpoints_are_all_no_utf_8_text_is_passed_over_for_the_next(cas_resolver, validators):
    validators.members[0] = (validators.members[0][0], [*NO_TEXT])
    assert cas_resolver.published_cas_address("http://rpc", VALIDATORS) == "10.0.0.5:19787"
    assert cas_resolver.resolve_cas("http://rpc", VALIDATORS, start_at=0) == "10.0.0.5:19787"
    assert validators.dialled == [("10.0.0.5", 9103)]
    validators.members[1] = (validators.members[1][0], [*NO_TEXT])
    assert cas_resolver.resolve_cas("http://rpc", VALIDATORS) is None
    with pytest.raises(SystemExit, match=r"publishes a /dns4 or /ip4 endpoint \(found none\)$"):
        cas_resolver.published_cas_address("http://rpc", VALIDATORS)


def test_a_read_of_a_validator_s_endpoints_the_rpc_does_not_answer_ends_both_walks(cas_resolver, validators):
    validators.failing["multiaddrsOf"] = ConnectionError("no answer")
    for walk in (cas_resolver.published_cas_address, cas_resolver.resolve_cas):
        with pytest.raises(ConnectionError, match="no answer"):
            walk("http://rpc", VALIDATORS)
    assert validators.dialled == []


@pytest.mark.parametrize("value", ["cas.example:19787\n", "ca$.example:19787", "cas.example", "cas.example:0",
                                   ":19787", "cas.example:19787 "])
def test_ecld_cas_addr_of_another_form_ends_the_command_naming_its_length_alone(cas_resolver, monkeypatch, value):
    monkeypatch.setenv("ECLD_CAS_ADDR", value)
    for call in (cas_resolver.cas_override, lambda: cas_resolver.cas_address_for("http://rpc", "0x1"),
                 lambda: cas_resolver.published_cas_address("http://rpc", "0x1")):
        with pytest.raises(ValueError) as refused:
            call()
        assert str(refused.value) == cas_resolver.CAS_ADDR_REFUSED.format(n=len(value))
        assert "cas" not in str(refused.value).replace("ECLD_CAS_ADDR", "")
    monkeypatch.setenv("ECLD_CAS_ADDR", "cas.example:19787")
    assert cas_resolver.cas_override() == "cas.example:19787"


def _stopped_main(monkeypatch, publish):
    """publish.main's reads before its containers answered by stand-ins;
    the containers' starts recorded."""
    started = []
    monkeypatch.setattr(publish, "exit_on_interrupt", lambda: None)
    monkeypatch.setattr(publish.image_registry, "set_private_key", lambda key: None)
    monkeypatch.setattr(publish.image_registry, "seeding_open", lambda: False)
    monkeypatch.setattr(publish, "LocalKubo", lambda name: started.append("kubo") or SimpleNamespace(
        start=lambda: True, api_url="http://kubo", release=lambda: started.append("released")))
    monkeypatch.setattr(publish, "own_endpoint", lambda endpoint: False)
    monkeypatch.setattr(publish, "IPFSClient", lambda *args: None)
    monkeypatch.setattr(publish, "LocalRegistry", lambda name, tree: SimpleNamespace(
        stop=lambda: started.append("registry stopped")))
    removed = []
    monkeypatch.setattr(publish, "_remove_container", removed.append)
    return started, removed


def test_a_publish_whose_ecld_cas_addr_is_of_another_form_ends_before_anything_starts(monkeypatch, tmp_path, capsys):
    publish = _publish_module(monkeypatch, tmp_path)
    started, removed = _stopped_main(monkeypatch, publish)
    monkeypatch.setenv("ECLD_CAS_ADDR", "cas.example:19787\nentrypoint: x")
    with pytest.raises(SystemExit) as ended:
        publish.main("0x" + "11" * 32)
    assert ended.value.code == 1 and started == [] and removed == []
    out = capsys.readouterr().out
    assert publish.cas_resolver.CAS_ADDR_REFUSED.format(n=31) in out and "entrypoint" not in out


def test_the_local_compose_s_las_is_the_project_s_with_no_port_and_no_restart_and_the_publish_removes_it(
        monkeypatch, tmp_path):
    publish = _publish_module(monkeypatch, tmp_path)
    _compose_stand_ins(monkeypatch, publish)
    dest = tmp_path / "run"
    assert publish.update_docker_compose_files(dest, HOST) is True
    local = yaml.safe_load((dest / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    shipped = yaml.safe_load((dest / "docker-compose-final.yml").read_text(encoding="utf-8"))["services"]
    assert local["las"]["container_name"] == publish.local_las_name("demo") == "ecld-las-demo"
    assert "ports" not in local["las"] and "restart" not in local["las"]
    assert shipped["las"] == {
        "container_name": "las", "privileged": True, "image": "localhost:5000/etny-las", "restart": "unless-stopped",
        "ports": [{"target": 18766, "published": 18766, "protocol": "tcp", "mode": "host"}],
        "healthcheck": {"test": ["CMD", "bash", "-c", "echo > /dev/tcp/127.0.0.1/18766"], "interval": "5s",
                        "timeout": "3s", "retries": 5},
        "entrypoint": "/las_entrypoint.sh",
        "command": "bash -c '/las_entrypoint.sh && /usr/local/bin/las -a 0.0.0.0 | tee /var/log/las.log'",
        "networks": ["ethernity"]}
    for services in (local, shipped):
        assert list(services) == ["las", "etny-securelock", "etny-trustedzone"]
        for name in ("etny-securelock", "etny-trustedzone"):
            assert [item for item in services[name]["environment"] if item.startswith("SCONE_CAS_ADDR=")] == [
                f"SCONE_CAS_ADDR={CAS}"]
    started, removed = _stopped_main(monkeypatch, publish)

    def refused(*args):
        raise RuntimeError("the publish ended")
    monkeypatch.setattr(publish, "_publish", refused)
    with pytest.raises(RuntimeError):
        publish.main("0x" + "11" * 32)
    assert removed == ["ecld-las-demo"] and "registry stopped" in started


class _Eth:
    """The node of a registry send: send_raw_transaction recorded, and the
    waits for the receipt answering `receipts` in turn (an exception raised
    or a status)."""

    def __init__(self, receipts):
        self.sent, self.waits = [], []
        self.receipts = list(receipts)

    def send_raw_transaction(self, raw):
        self.sent.append(raw)
        return bytes.fromhex("ab" * 32)

    def wait_for_transaction_receipt(self, tx_hash, timeout=None):
        self.waits.append(timeout)
        answer = self.receipts.pop(0) if self.receipts else ConnectionError("no answer")
        if isinstance(answer, BaseException):
            raise answer
        return SimpleNamespace(status=answer)


def _sender(receipts):
    registry_module = importlib.import_module("ethernity_cloud_sdk_py.commands.pynithy.run.image_registry")
    registry = registry_module.ImageRegistry.__new__(registry_module.ImageRegistry)
    registry.provider = SimpleNamespace(eth=_Eth(receipts))
    clock = SimpleNamespace(t=0.0)

    def sleep(seconds):
        clock.t += seconds
    return registry_module, registry, clock, sleep


def test_a_registry_transaction_is_sent_once_and_its_receipt_read_again_within_the_bound(capsys):
    module, registry, clock, sleep = _sender([ConnectionError("reset"), ConnectionError("reset"), 1])
    assert registry.process_transaction(SimpleNamespace(raw_transaction=b"raw"), sleep=sleep, now=lambda: clock.t)
    assert registry.provider.eth.sent == [b"raw"] and len(registry.provider.eth.waits) == 3
    assert registry.provider.eth.waits[0] == module.RECEIPT_WAIT_SECONDS == 600
    assert "Unable to register" not in capsys.readouterr().out


def test_a_revert_and_no_receipt_within_the_bound_raise_the_transaction_sent_once():
    from web3.exceptions import TimeExhausted
    _, registry, clock, sleep = _sender([0])
    with pytest.raises(Exception, match="reverted \\(status 0\\)"):
        registry.process_transaction(SimpleNamespace(raw_transaction=b"raw"), sleep=sleep, now=lambda: clock.t)
    assert registry.provider.eth.sent == [b"raw"] and len(registry.provider.eth.waits) == 1
    for receipts in ([TimeExhausted("no receipt")], []):
        _, registry, clock, sleep = _sender(receipts)
        with pytest.raises(TimeoutError, match="has no receipt after 600 s"):
            registry.process_transaction(SimpleNamespace(raw_transaction=b"raw"), sleep=sleep, now=lambda: clock.t)
        assert registry.provider.eth.sent == [b"raw"]


def test_a_certificate_block_that_does_not_parse_is_refused(monkeypatch, tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import NameOID
    import datetime
    publish = _publish_module(monkeypatch, tmp_path)
    junk = "-----BEGIN CERTIFICATE-----\n" + "QUJD" * 40 + "\n-----END CERTIFICATE-----"
    assert publish._is_valid_certificate(junk) is False
    assert publish._is_valid_certificate("log line\n" + junk + "\nanother") is False
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureLock")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
                   .sign(key, hashes.SHA256())).public_bytes(Encoding.PEM).decode("ascii")
    assert publish._is_valid_certificate("PUBLIC_CERT: " + certificate) is True


def test_debug_allowed_is_false_whatever_the_body_tolerates():
    session_registry = importlib.import_module("ethernity_cloud_sdk_py.commands.pynithy.session_registry")
    name, rules = session_registry.parse_name_and_rules(
        'name: demo\n  tolerate: [debug-mode, hyperthreading, outdated-tcb]\n')
    assert name == "demo" and rules[0] == ["debug-mode", "hyperthreading", "outdated-tcb"] and rules[4] is False


@pytest.mark.parametrize("value", ["12", "0x" + "zz" * 32, "0x" + "00" * 32, "0x" + "ff" * 32, " 0x" + "11" * 32,
                                   "0x" + "11" * 32 + "\n"])
def test_a_private_key_outside_its_form_is_refused_by_one_sentence_naming_nothing_of_it(value):
    publish = importlib.import_module("ethernity_cloud_sdk_py.commands.publish")
    refused = publish.key_refusal("ECLD_PRIVATE_KEY", value)
    assert refused == ("ECLD_PRIVATE_KEY is not a private key: 64 hex digits, with or without 0x before them, of a "
                       "secp256k1 scalar from 1 to the group order less 1.")
    assert publish.key_refusal("ECLD_PRIVATE_KEY", "0x" + "11" * 32) is None
    assert publish.key_refusal("ECLD_PRIVATE_KEY", "11" * 32) is None


def test_ecld_build_counts_the_version_once_through_both_modules_own_configuration(monkeypatch, tmp_path, capsys):
    commands_build = importlib.import_module("ethernity_cloud_sdk_py.commands.build")
    pynithy_build = importlib.import_module("ethernity_cloud_sdk_py.commands.pynithy.build")
    shutil.copytree(TEMPLATE, tmp_path / "src" / "serverless")
    monkeypatch.chdir(tmp_path)
    settings = {"PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "DAPP_TYPE": "Pynithy",
                "VERSION": 4, "MEMORY_TO_ALLOCATE": "1G", "IPFS_HASH": "QmBefore",
                **{key: f"the build before's {key}" for key in pynithy_build.BUILD_RECORD}}
    (tmp_path / ".config.json").write_text(json.dumps(settings), encoding="utf-8")
    for module in (commands_build, pynithy_build):
        monkeypatch.setattr(module.config, "file_path", tmp_path / ".config.json")
        monkeypatch.setattr(module.config, "config", {})
        module.config.load()
    monkeypatch.setattr(commands_build.pox_check, "require", lambda network, saved_state: None)
    monkeypatch.setattr(pynithy_build, "get_docker_server_info", lambda: True)
    monkeypatch.setattr(pynithy_build.LocalRegistry, "for_build", classmethod(
        lambda cls, project: SimpleNamespace(start=lambda: True, stop=lambda: None, host=HOST)))

    def docker(*args, capture=False):
        raise pynithy_build.BuildError("docker is not started by the tests")
    monkeypatch.setattr(pynithy_build, "docker", docker)
    monkeypatch.setattr(sys, "argv", ["ecld-build"])
    with pytest.raises(SystemExit):
        commands_build.main()
    written = json.loads((tmp_path / ".config.json").read_text(encoding="utf-8"))
    assert written["VERSION"] == 5 and written["SECURELOCK_SESSION"].endswith("_5")
    assert written["IPFS_HASH"] == "" and all(written[key] == "" for key in pynithy_build.BUILD_RECORD
                                             if key in written and key != "SECURELOCK_SESSION")
