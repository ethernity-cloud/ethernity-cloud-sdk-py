"""What ecld-publish holds a build to before its first send: the network and
the template the build was made for (and with saved state on the state
registry it bakes); the trustedzone of the tree, measured as the securelock
is under the compose that names its heap of 512M, held to the image the
build pushed and to the measurement it is signed with, and found among the
rules of its session (on an -unsafe network in the newest certificate of its
name); the securelock's session name, whose latest version holds no other
body; a registry that holds key sets; the balance against the publish's gas
at the fee ceiling. Each refusal ends the publish with nothing registered or
sent. The session body a publish writes is read as the members read one
(spec/secret-kinds.json form): no refusal. ecld-init run again keeps VERSION
and each file of src/ that stands. No docker, no chain: the docker steps,
the registries and the reads of the chain are stand-ins."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from web3 import Web3

from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from ethernity_cloud_sdk_py.commands.spinner import Spinner
from tests.litvm_checkout import not_held, spec_json
from tests.test_fee_ceiling import _ecld_publish, _Web3
from tests.test_publish_build_gate import (DIGEST, HOST, KEY, OTHER_DIGEST, OTHER_MRENCLAVE, SIGNED, _IPFS, _Kubo,
                                           _main, _publish_module, _Registry, measured_certificate)

REPO_ROOT = Path(__file__).resolve().parents[1]
RUN_SRC = REPO_ROOT / "ethernity_cloud_sdk_py" / "commands" / "pynithy" / "run"
TRUSTEDZONE_SESSION = "etny-pynithy-testnet-pox20-trustedzone-v3-0.0.0"
CAS = "cas.example:19787"


class _Stop(BaseException):
    """Raised by a stand-in where the test's publish has passed every check;
    no `except Exception` of the publish takes it."""


class _Registry2:
    """An image registry whose registration ends the run (_Stop), its
    certificate of the trustedzone's name recording `recorded`, and whose
    key sets' read answers `holds`; `reached` lists what was asked of it."""

    image_registry_address = "0x" + "aa" * 20

    def __init__(self, recorded=SIGNED, holds=True):
        self.recorded = recorded
        self.holds = holds
        self.reached = []

    def set_private_key(self, private_key):
        pass

    def get_trusted_zone_certificate(self, name):
        self.reached.append(("certificate", name))
        return measured_certificate(self.recorded)

    def holds_key_sets(self):
        self.reached.append("key sets")
        return self.holds

    def register_image(self, ipfs_hash, docker_compose_hash, ipfs_peer, fee):
        self.reached.append("register")
        raise _Stop("registered")


def _publish(monkeypatch, tmp_path, network, registry_, served=None, measured=None, signed=None,
             admitted=(SIGNED,), in_use=False):
    """_publish of a build for `network` over the docker stand-ins (`served`
    the digest of each image by repository, `measured` its measurement,
    `signed` its /signed_mrenclave.txt), the run directory copied as the
    composes' step copies it with a shipped compose of one line in it,
    `registry_` as the image registry and, on a
    CAS-attested network, the trustedzone's session TRUSTEDZONE_SESSION whose
    rules admit `admitted`, the securelock's session holding another body
    where `in_use`. Answers the exit code ("registered" where the run
    reached the registration) and the SessionRegistry reads made."""
    publish = _publish_module(monkeypatch, tmp_path, BLOCKCHAIN_NETWORK=network)
    served = {"etny-securelock": DIGEST, "etny-trustedzone": DIGEST, "etny-las": DIGEST, **(served or {})}
    measured = {"etny-securelock": SIGNED, "etny-trustedzone": SIGNED, **(measured or {})}
    signed = {"etny-securelock": SIGNED, "etny-trustedzone": SIGNED, **(signed or {})}
    reads = []
    monkeypatch.setattr(publish, "get_docker_server_info", lambda: True)

    def composes(dest, host):
        shutil.copytree(RUN_SRC, dest, dirs_exist_ok=True)
        (dest / "docker-compose-final.yml").write_text("version: '3.2'\n", encoding="utf-8")
        return True

    monkeypatch.setattr(publish, "update_docker_compose_files", composes)
    monkeypatch.setattr(publish, "pull_build_images", lambda: True)
    monkeypatch.setattr(publish, "extract_scone_hash", lambda service: measured[service])
    monkeypatch.setattr(publish, "extract_signed_mrenclave", lambda service: signed[service])
    monkeypatch.setattr(publish, "served_securelock_digest", lambda image: served[image.rsplit("/", 1)[1]])
    monkeypatch.setattr(publish, "image_registry", registry_)
    monkeypatch.setattr(publish, "trustedzone_session_of", lambda name: TRUSTEDZONE_SESSION)

    def admitted_measurements(net, address, form, name, service):
        reads.append(("rules", name, service, form, address))
        return list(admitted)

    def body_in_use(net, address, name, body):
        reads.append(("latest", name, address))
        return in_use

    monkeypatch.setattr(publish.session_registry, "admitted_measurements", admitted_measurements)
    monkeypatch.setattr(publish.session_registry, "body_in_use", body_in_use)
    try:
        publish._publish(KEY, Spinner(), _IPFS(), _Kubo("demo"), _Registry("demo", str(tmp_path / "build" / "registry")),
                         (DIGEST, SIGNED))
        code = None
    except SystemExit as exit_:
        code = exit_.code
    except _Stop:
        code = "registered"
    return code, reads


# ------------------------------------------------------------- the heap

def test_the_compose_names_512m_for_the_trustedzone_on_a_pox_2_0_network(monkeypatch, tmp_path):
    """In both branches: the CAS-attested network's and the self-signing
    twin's (the network type testnet), the local compose and the shipped
    one."""
    for network in ("BLOXBERG_TESTNET", "BLOXBERG_TESTNET_UNSAFE"):
        (tmp_path / network).mkdir()
        publish = _publish_module(monkeypatch, tmp_path / network, BLOCKCHAIN_NETWORK=network)
        monkeypatch.setattr(publish, "trustedzone_session_of", lambda name: TRUSTEDZONE_SESSION)
        monkeypatch.setattr(publish.cas_resolver, "cas_address_for", lambda rpc, registry: CAS)
        monkeypatch.setattr(publish.cas_resolver, "published_cas_address", lambda rpc, registry: CAS)
        dest = tmp_path / network / "build" / "securelock" / "run"
        assert publish.update_docker_compose_files(dest, HOST) is True
        for name in ("docker-compose.yml", "docker-compose-final.yml"):
            environment = yaml.safe_load((dest / name).read_text(encoding="utf-8"))["services"]["etny-trustedzone"][
                "environment"]
            assert "SCONE_HEAP=512M" in environment, (network, name)
    assert publish.TRUSTEDZONE_HEAP == "512M"


# ------------------------------------------------------------- the build's target

@pytest.mark.parametrize("record, message", [
    ({"BUILD_NETWORK": "POLYGON_AMOY"}, "this build was made for POLYGON_AMOY (Pynithy), and the project is set to "
                                        "BLOXBERG_TESTNET (Pynithy)"),
    ({"BUILD_TEMPLATE": "Custom"}, "this build was made for BLOXBERG_TESTNET (Custom)"),
    ({"BUILD_NETWORK": None}, "this build records no network and template it was made for"),
    ({"TRUSTEDZONE_IMAGE_DIGEST": None}, "this build records no TRUSTEDZONE_IMAGE_DIGEST and "
                                         "MRENCLAVE_TRUSTEDZONE_SIGNED"),
    ({"LAS_IMAGE_DIGEST": None}, "this build records no LAS_IMAGE_DIGEST"),
])
def test_a_build_of_another_target_ends_the_publish_before_anything_starts(monkeypatch, tmp_path, capsys, record,
                                                                          message):
    publish = _publish_module(monkeypatch, tmp_path, **record)
    containers, published = _main(monkeypatch, publish, None)
    with pytest.raises(SystemExit) as exit_:
        publish.main(KEY)
    assert exit_.value.code == 1
    assert message in capsys.readouterr().out
    assert containers == {} and published == []


def test_with_saved_state_a_build_that_bakes_another_state_registry_ends_the_publish(monkeypatch, tmp_path, capsys):
    row = BlockchainNetworks.get_esr_contract_address("BLOXBERG_TESTNET")
    for baked, refused in ((row, False), (row.lower(), False), ("0x" + "11" * 20, True), ("", True)):
        publish = _publish_module(monkeypatch, tmp_path, BLOCKCHAIN_NETWORK="BLOXBERG_TESTNET",
                                  ESR={"enabled": True, "contract_address": row}, BUILD_STATE_REGISTRY=baked)
        containers, published = _main(monkeypatch, publish, None)
        if refused:
            with pytest.raises(SystemExit):
                publish.main(KEY)
            assert f"this build bakes the state registry {baked or 'none'}" in capsys.readouterr().out
            assert containers == {} and published == []
        else:
            publish.main(KEY)
            assert len(published) == 1


# ------------------------------------------------------------- the trustedzone

@pytest.mark.parametrize("network", ["BLOXBERG_TESTNET", "BLOXBERG_TESTNET_UNSAFE"])
def test_a_tree_whose_trustedzone_is_another_image_ends_the_publish_before_the_registration(
        monkeypatch, tmp_path, capsys, network):
    registry_ = _Registry2()
    code, _ = _publish(monkeypatch, tmp_path, network, registry_, served={"etny-trustedzone": OTHER_DIGEST})
    assert code == 1 and "register" not in registry_.reached
    assert (f"the trustedzone served by this build's image tree has digest {OTHER_DIGEST}, not the "
            f"TRUSTEDZONE_IMAGE_DIGEST recorded at build ({DIGEST})") in capsys.readouterr().out


def test_a_tree_whose_las_is_another_image_ends_the_publish_before_the_registration(monkeypatch, tmp_path, capsys):
    registry_ = _Registry2()
    code, _ = _publish(monkeypatch, tmp_path, "BLOXBERG_TESTNET", registry_, served={"etny-las": OTHER_DIGEST})
    assert code == 1 and "register" not in registry_.reached
    assert (f"the LAS served by this build's image tree has digest {OTHER_DIGEST}, not the LAS_IMAGE_DIGEST "
            f"recorded at build ({DIGEST})") in capsys.readouterr().out


def test_the_las_of_the_tree_is_held_to_the_build_s_on_a_cas_network_and_not_read_on_an_unsafe_one(
        monkeypatch, tmp_path, capsys):
    for network, read in (("BLOXBERG_TESTNET", True), ("BLOXBERG_TESTNET_UNSAFE", False)):
        (tmp_path / network).mkdir()
        registry_ = _Registry2()
        code, _ = _publish(monkeypatch, tmp_path / network, network, registry_,
                           served={"etny-las": DIGEST if read else OTHER_DIGEST})
        assert "register" in registry_.reached, network
        assert (f"The LAS is this build's image ({DIGEST})" in capsys.readouterr().out) is read


@pytest.mark.parametrize("measured, signed", [(OTHER_MRENCLAVE, SIGNED), (SIGNED, OTHER_MRENCLAVE), (SIGNED, "")])
def test_a_trustedzone_measured_otherwise_than_it_is_signed_ends_the_publish(monkeypatch, tmp_path, capsys, measured,
                                                                            signed):
    registry_ = _Registry2()
    code, reads = _publish(monkeypatch, tmp_path, "BLOXBERG_TESTNET", registry_,
                           measured={"etny-trustedzone": measured}, signed={"etny-trustedzone": signed})
    assert code == 1 and registry_.reached == [] and reads == []
    assert (f"Error: trustedzone runtime MRENCLAVE ({measured}) != the MRENCLAVE it is signed with "
            f"({signed or 'none'}; recorded at build {SIGNED}).") in capsys.readouterr().out


def test_on_the_attested_road_the_trustedzone_is_found_among_the_rules_of_its_session(monkeypatch, tmp_path, capsys):
    registry_ = _Registry2()
    code, reads = _publish(monkeypatch, tmp_path, "BLOXBERG_TESTNET", registry_, admitted=(OTHER_MRENCLAVE,))
    assert code == 1 and registry_.reached == []
    assert (f"Error: the trustedzone of this build's tree measures {SIGNED}, which the rules of its session "
            f"{TRUSTEDZONE_SESSION} do not list.") in capsys.readouterr().out
    assert reads[0] == ("rules", TRUSTEDZONE_SESSION, "application", 2,
                        BlockchainNetworks.get_session_registry_address("BLOXBERG_TESTNET"))
    registry_ = _Registry2()
    code, _ = _publish(monkeypatch, tmp_path, "BLOXBERG_TESTNET", registry_,
                       admitted=(OTHER_MRENCLAVE, " 0x" + SIGNED.upper() + " "))
    assert code == "registered" and registry_.reached == ["key sets", "register"]


def test_on_the_unsafe_road_the_trustedzone_is_the_one_its_newest_certificate_records(monkeypatch, tmp_path, capsys):
    registry_ = _Registry2(recorded=OTHER_MRENCLAVE)
    code, reads = _publish(monkeypatch, tmp_path, "BLOXBERG_TESTNET_UNSAFE", registry_)
    assert code == 1 and "register" not in registry_.reached and reads == []
    assert (f"the trustedzone of this build's tree measures {SIGNED}, and the newest certificate of "
            f"etny-pynithy-testnet-pox20-unsafe records {OTHER_MRENCLAVE}") in capsys.readouterr().out
    registry_ = _Registry2()
    assert _publish(monkeypatch, tmp_path, "BLOXBERG_TESTNET_UNSAFE", registry_)[0] == "registered"


def test_a_certificate_measurement_is_read_from_its_extension_alone(monkeypatch, tmp_path):
    publish = _publish_module(monkeypatch, tmp_path)
    assert publish.certificate_measurement(measured_certificate(SIGNED.upper() + "\n")) == SIGNED
    assert publish.certificate_measurement(measured_certificate("12" * 31)) is None
    assert publish.certificate_measurement("no certificate") is None
    assert publish.certificate_measurement("") is None


# ------------------------------------------------------------- the session name, the key sets

def test_a_session_name_whose_latest_version_holds_another_body_ends_the_publish(monkeypatch, tmp_path, capsys):
    registry_ = _Registry2()
    code, reads = _publish(monkeypatch, tmp_path, "BLOXBERG_TESTNET", registry_, in_use=True)
    assert code == 1 and "register" not in registry_.reached
    assert ("demo_SECURELOCK_V3_testnet_1: this session name is in use, run ecld-build again"
            in capsys.readouterr().out)
    assert ("latest", "demo_SECURELOCK_V3_testnet_1",
            BlockchainNetworks.get_session_registry_address("BLOXBERG_TESTNET")) in reads


def test_a_registry_without_key_sets_ends_the_publish_before_the_registration(monkeypatch, tmp_path, capsys):
    registry_ = _Registry2(holds=False)
    code, _ = _publish(monkeypatch, tmp_path, "BLOXBERG_TESTNET", registry_)
    assert code == 1 and registry_.reached == ["key sets"]
    assert "holds no suite-2 key sets (imageKeySet reverts)" in capsys.readouterr().out


def test_body_in_use_reads_the_latest_version_s_body_hash(monkeypatch):
    from ethernity_cloud_sdk_py.commands.pynithy import session_registry
    body = b"name: demo\n"
    answers = {}
    monkeypatch.setattr(session_registry, "latest_record", lambda reg, name: answers.get(name))
    network = BlockchainNetworks.BLOXBERG_TESTNET
    address = BlockchainNetworks.get_session_registry_address("BLOXBERG_TESTNET")
    assert session_registry.body_in_use(network, address, "demo", body) is False
    answers["demo"] = (b"\x01" * 32, session_registry.session_hash(body), "0x" + "77" * 20)
    assert session_registry.body_in_use(network, address, "demo", body) is False
    answers["demo"] = (b"\x01" * 32, session_registry.session_hash(b"another"), "0x" + "77" * 20)
    assert session_registry.body_in_use(network, address, "demo", body) is True


# ------------------------------------------------------------- the balance

@pytest.mark.parametrize("network, ceiling", [("BLOXBERG_TESTNET", 2_000_000), ("POLYGON_AMOY", 64 * 10 ** 9)])
def test_the_balance_is_held_to_the_publish_s_gas_at_the_fee_ceiling(monkeypatch, tmp_path, capsys, network,
                                                                       ceiling):
    member = BlockchainNetworks[network]
    cost = 4_000_000 * ceiling
    for balance, refused in ((cost - 1, True), (cost, False)):
        w3 = _Web3(0)
        w3.eth.get_balance = lambda address, balance=balance: balance
        code, out, reached, sent = _ecld_publish(monkeypatch, tmp_path, capsys, member, w3)
        assert code == (1 if refused else 0), out
        assert ("Insufficient gas" in out) is refused
        assert reached == ([] if refused else ["ownership check", "publish script"]) and sent == []
        if refused:
            assert "the publish's 4,000,000 gas at the fee ceiling of" in out
            assert str(Web3.from_wei(cost, "ether")) in out


# ------------------------------------------------------------- the session body

def services_counted(body):
    """The services a member counts of `body` (spec/secret-kinds.json
    form.rule): the entries of services: by name, two list items of one name
    one service, a list item that names none and a block-list item under
    mrenclaves: a service of no name."""
    listed = [value for key, value in yaml.compose(body).value if key.value == "services"]
    names = set()
    for service in listed[0].value if listed else []:
        members = {key.value: value for key, value in service.value}
        names.add(members["name"].value if "name" in members else None)
        measured = members.get("mrenclaves")
        if isinstance(measured, yaml.SequenceNode) and measured.value and not measured.flow_style:
            names.add(None)
    return len(names)


def form_refusal(body, form):
    """The first refusal of spec/secret-kinds.json `form` a member makes of
    `body`, by its key in form.texts, or None."""
    document = yaml.safe_load(body)
    secrets = document.get("secrets") or []
    kinds = {row["kind"]: row["keyTypes"] for row in form["kinds"]}
    today = set(form["todaysKinds"]["kinds"])
    if len(secrets) > form["form"]["maxSecrets"]:
        return "tooMany"
    names, seeds = [], set()
    by_kind = {secret["name"]: secret["kind"] for secret in secrets}
    for secret in secrets:
        name, kind, key_type = secret["name"], secret["kind"], secret.get("key_type")
        if name in names:
            return "sameName"
        names.append(name)
        if kind not in today and kind not in kinds:
            return "refusal"
        if kind in kinds and (key_type not in kinds[kind] if kinds[kind] else key_type is not None):
            return "refusal"
        if kind in kinds:
            if (kind, key_type) in seeds:
                return "secondSeed"
            seeds.add((kind, key_type))
        if kind in ("x509-ca", "x509") and by_kind.get(secret.get("private_key")) != "private-key":
            return "noPrivateKey"
        if kind == "x509" and by_kind.get(secret.get("issuer")) != "x509-ca":
            return "noIssuer"
    if seeds and services_counted(body) > 1:
        return "seedOfServices"
    return None


@pytest.fixture
def secret_kinds():
    value = spec_json("secret-kinds.json")
    if value is None:
        pytest.skip(not_held())
    return value


def test_the_session_body_a_publish_writes_is_one_the_members_install(monkeypatch, tmp_path, secret_kinds):
    row = BlockchainNetworks.get_esr_contract_address("BLOXBERG_TESTNET")
    for esr in ({"enabled": False}, {"enabled": True, "contract_address": row}):
        work = tmp_path / str(esr["enabled"])
        work.mkdir()
        publish = _publish_module(monkeypatch, work, BLOCKCHAIN_NETWORK="BLOXBERG_TESTNET", ESR=esr)
        shutil.copy(RUN_SRC / "etny-securelock-test.yaml.tpl", work / "body.tpl")
        assert publish.render_session_file(str(work / "body.tpl"), str(work / "body.yaml")) is True
        body = (work / "body.yaml").read_text(encoding="utf-8")
        assert form_refusal(body, secret_kinds) is None
        assert [s["name"] for s in yaml.safe_load(body)["secrets"]] == [
            "CA_KEY", "CA_CERT", "SERVER_KEY", "SERVER_CERT", "SUITE2_KEY"]
        twice = body + "   - name: SUITE2_KEY_TWO\n     kind: hybrid-kem-seed\n     key_type: MLKEM1024-P384\n"
        assert form_refusal(twice, secret_kinds) == "secondSeed"


def test_the_seed_of_the_session_body_is_the_one_service_s_the_members_count_by_name(
        monkeypatch, tmp_path, secret_kinds):
    publish = _publish_module(monkeypatch, tmp_path, BLOCKCHAIN_NETWORK="BLOXBERG_TESTNET")
    template = str(RUN_SRC / "etny-securelock-test.yaml.tpl")
    assert publish.render_session_file(template, str(tmp_path / "body.yaml")) is True
    body = (tmp_path / "body.yaml").read_text(encoding="utf-8")
    assert services_counted(body) == 1 and form_refusal(body, secret_kinds) is None
    service = "   - name: application\n"
    image = "     image_name: application_image\n"
    assert body.count(service + image) == 1
    of_one_name = body.replace(service, service + image + service)
    assert services_counted(of_one_name) == 1 and form_refusal(of_one_name, secret_kinds) is None
    in_a_block_list, lists = re.subn(r"^( +)mrenclaves: \[ (\S+) \]$", r"\1mrenclaves:\n\1  - \2", body, flags=re.M)
    assert lists == 1 and yaml.safe_load(in_a_block_list) == yaml.safe_load(body)
    for two in (body.replace(service, "   - name: another\n" + image + service),
                body.replace(service, "   - image_name: application_image\n" + service), in_a_block_list):
        assert services_counted(two) == 2 and form_refusal(two, secret_kinds) == "seedOfServices"


# ------------------------------------------------------------- ecld-init again

def _ecld_init(cwd):
    env = {name: value for name, value in os.environ.items() if not name.startswith("ECLD_")}
    env.update(PYTHONPATH=str(REPO_ROOT), PYTHONIOENCODING="utf-8", ECLD_NON_INTERACTIVE="1",
               ECLD_PROJECT_NAME="demo", ECLD_BLOCKCHAIN_NETWORK="BLOXBERG_TESTNET", ECLD_DAPP_TYPE="Pynithy",
               ECLD_APP_TEMPLATE="yes")
    run = subprocess.run([sys.executable, "-c", "from ethernity_cloud_sdk_py.cli import main_init; main_init()"],
                         cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8")
    assert run.returncode == 0, run.stdout + run.stderr
    return run.stdout


def test_ecld_init_run_again_keeps_version_and_each_file_of_src_that_stands(tmp_path):
    first = _ecld_init(tmp_path)
    assert "  src/serverless/backend.py written" in first
    assert json.loads((tmp_path / ".config.json").read_text())["VERSION"] == 0
    backend = tmp_path / "src" / "serverless" / "backend.py"
    backend.write_text("def mine():\n    return 'mine'\n", encoding="utf-8")
    (tmp_path / "src" / "ethernity_task.py").unlink()
    stored = json.loads((tmp_path / ".config.json").read_text())
    stored["VERSION"] = 7
    (tmp_path / ".config.json").write_text(json.dumps(stored))
    second = _ecld_init(tmp_path)
    assert backend.read_text(encoding="utf-8") == "def mine():\n    return 'mine'\n"
    assert "  src/serverless/backend.py kept: the file stands, init leaves it as it is" in second
    assert "  src/ethernity_task.py written" in second and (tmp_path / "src" / "ethernity_task.py").is_file()
    assert "VERSION 7 kept: ecld-build counts on from it" in second
    assert json.loads((tmp_path / ".config.json").read_text())["VERSION"] == 7
