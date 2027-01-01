"""ecld-publish measures the securelock from the project's own image tree,
served by a registry of the project's own, and refuses an image other than
the one ecld-build recorded; when it ends the registry is removed and the
Kubo released, which keeps it while it serves a registered image whose
certificate is not on chain, and a SIGTERM or SIGHUP ends it as Ctrl+C does
(`exit_on_interrupt`). No docker, no chain and no SGX: the docker steps, the
containers and the chain are replaced (_Chain: the image registry, the key
store, the SessionRegistry and the network's IPFS node of one network).
publish.py builds an ImageRegistry from the .config.json of the CWD at
import, so the module is imported from a directory holding one."""
import hashlib
import importlib
import json
import os
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from ethernity_cloud_sdk_py.commands.config import Config
from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from ethernity_cloud_sdk_py.commands.pynithy.publish_bounds import file_node_length
from ethernity_cloud_sdk_py.commands.spinner import Spinner

DIGEST = "sha256:" + "ab" * 32
OTHER_DIGEST = "sha256:" + "cd" * 32
SIGNED = "81a7f8e8" + "0" * 56
OTHER_MRENCLAVE = "571eb7c6" + "0" * 56
HOST = "127.0.0.1:49153"
KEY = "0x" + "11" * 32
PEER = "12D3KooWB8qpxeHqcdb6xTNu3FXjrWE4zTFPverw8XMpms2Qm4pJ"
IMAGE_CID = "QmImage" + "a" * 39
COMPOSE_CID = "QmCompose" + "b" * 37
SESSION = "demo_SECURELOCK_V3_testnet_1"
TRUSTEDZONE_SESSION = "etny-pynithy-testnet-pox20-trustedzone-v3-0.0.0"
CAS = "cas.example:19787"
CERTIFICATE = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
RUN_SRC = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py" / "commands" / "pynithy" / "run"


def _publish_module(monkeypatch, tmp_path, **changes):
    """The publish module with its config over a .config.json in tmp_path,
    the CWD: a build for BLOXBERG_TESTNET, a CAS-attested network, its
    securelock and its trustedzone recorded as DIGEST and SIGNED, made for
    the network it names (BUILD_NETWORK, BUILD_TEMPLATE). A key set to None
    is left out."""
    stored = {
        "PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "DAPP_TYPE": "Pynithy", "VERSION": 1,
        "SECURELOCK_SESSION": SESSION, "MEMORY_TO_ALLOCATE": "1G",
        "SECURELOCK_IMAGE_DIGEST": DIGEST, "MRENCLAVE_SECURELOCK_SIGNED": SIGNED, "MRENCLAVE_SECURELOCK": SIGNED,
        "TRUSTEDZONE_IMAGE_DIGEST": DIGEST, "MRENCLAVE_TRUSTEDZONE_SIGNED": SIGNED, "BUILD_TEMPLATE": "Pynithy",
        "LAS_IMAGE_DIGEST": DIGEST,
    }
    stored.update(changes)
    stored.setdefault("BUILD_NETWORK", stored["BLOCKCHAIN_NETWORK"])
    stored.setdefault("TRUSTED_ZONE_IMAGE",
                      BlockchainNetworks[stored["BLOCKCHAIN_NETWORK"]].template_image["Pynithy"].trusted_zone_image)
    stored = {key: value for key, value in stored.items() if value is not None}
    (tmp_path / ".config.json").write_text(json.dumps(stored), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ECLD_IPFS_ENDPOINT", raising=False)
    monkeypatch.delenv("ECLD_IPFS_TOKEN", raising=False)
    monkeypatch.delenv("ECLD_EPC_MIB", raising=False)
    monkeypatch.delenv("ECLD_REMOTE_CERT_EXTRACTION", raising=False)
    publish = importlib.import_module("ethernity_cloud_sdk_py.commands.pynithy.publish")
    cfg = Config(tmp_path / ".config.json")
    cfg.load()
    monkeypatch.setattr(publish, "config", cfg)
    return publish


def _compose_stand_ins(monkeypatch, publish):
    """The reads of the chain the composes' step makes on a CAS-attested
    network: the trustedzone's session TRUSTEDZONE_SESSION, and the CAS the
    two composes name, CAS."""
    monkeypatch.setattr(publish, "trustedzone_session_of", lambda name: TRUSTEDZONE_SESSION)
    monkeypatch.setattr(publish.cas_resolver, "cas_address_for", lambda rpc, registry: CAS)
    monkeypatch.setattr(publish.cas_resolver, "published_cas_address", lambda rpc, registry: CAS)


class _Registry:
    def __init__(self, name, tree):
        self.container = f"ecld-registry-{name}"
        self.tree = tree
        self.host = None
        self.started = 0
        self.stopped = 0

    def start(self):
        self.started += 1
        self.host = HOST
        return True

    def image(self, repository):
        return f"{self.host}/{repository}"

    def stop(self):
        self.stopped += 1


class _Kubo:
    """The publish's Kubo, whose start ends in `start_outcome`: an exception
    raised, or None for a start that completes. `released` counts the
    release calls; what a release does with the container is LocalKubo's
    (test_local_kubo.py)."""

    def __init__(self, name, start_outcome=None):
        self.container = f"ecld-kubo-{name}"
        self.api_url = "http://127.0.0.1:5001"
        self.start_outcome = start_outcome
        self.serving = False
        self.started = 0
        self.stopped = 0
        self.released = 0
        self.provided = []

    def start(self):
        self.started += 1
        if self.start_outcome is not None:
            raise self.start_outcome
        return True

    def peer_multiaddr(self):
        return f"/p2p/{PEER}"

    def provide(self, cid):
        self.provided.append(cid)

    def stop(self):
        self.stopped += 1

    def release(self):
        self.released += 1


def measured_certificate(measurement):
    """A self-signed certificate recording `measurement` in the extension
    1.3.6.1.4.1.99999.1 as the Python trustedzone writes it: the hex text's
    bytes as the value of an unrecognized extension."""
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "trustedzone")])
    start = datetime.datetime(2026, 12, 23)
    extension = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.1"), measurement.encode("ascii"))
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(start).not_valid_after(start + datetime.timedelta(days=1))
            .add_extension(extension, critical=False).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


class _NoChain:
    """An image registry that is not seeding, whose next read ends the run.
    With `seeding` its seeding_open answers it, an exception raised."""

    image_registry_address = "0x" + "aa" * 20

    def __init__(self, seeding=False):
        self.seeding = seeding

    def set_private_key(self, private_key):
        pass

    def seeding_open(self):
        if isinstance(self.seeding, Exception):
            raise self.seeding
        return self.seeding

    def get_trusted_zone_certificate(self, name):
        return measured_certificate(SIGNED)

    def holds_key_sets(self):
        raise Exception("no chain in this test")


class _Stopped(BaseException):
    """The publish's process ending right after a send (_Chain stop_after):
    no `except Exception` of the publish takes it."""


class _Chain:
    """The image registry, the key store, the SessionRegistry and the
    network's IPFS node of one network as a publish meets them. Each send is
    recorded in `sends` by the contract function's name and applied to the
    state; a send the state holds already is not made, as the contracts
    refuse it (registered, held, certified, the same body) or the publish
    reads it first (the reward address). `steps` lists the steps in order.
    The run ends right after the send named `stop_after` (_Stopped); a step
    named in `refusals` raises its exception. The key store answers
    `record` at every name, the network's node holds `pinned`."""

    image_registry_address = "0x" + "aa" * 20

    def __init__(self, record=(0, b""), pinned=(IMAGE_CID, COMPOSE_CID), stop_after=None, refusals=None,
                 held=None):
        self.record = record
        self.pinned_cids = set(pinned)
        self.stop_after = stop_after
        self.refusals = refusals or {}
        self.sends, self.steps, self.asked = [], [], []
        self.images, self.epc, self.key_sets, self.certs, self.rewards = {}, {}, dict(held or {}), {}, {}
        self.sessions, self.links = {}, {}

    def _refuse(self, step):
        if step in self.refusals:
            raise self.refusals[step]

    def _sent(self, name):
        self.sends.append(name)
        if name == self.stop_after:
            self.stop_after = None
            raise _Stopped(name)

    # the image registry
    def set_private_key(self, private_key):
        pass

    def get_trusted_zone_certificate(self, name):
        return measured_certificate(SIGNED)

    def holds_key_sets(self):
        return True

    def register_image(self, ipfs_hash, docker_compose_hash, ipfs_peer, fee):
        self.steps.append("register")
        self._refuse("register")
        if ipfs_hash in self.images:
            return False
        self.images[ipfs_hash] = {"compose": docker_compose_hash, "peer": ipfs_peer, "session": SESSION, "fee": fee}
        self._sent("registerImage")
        return True

    def record_epc_need(self, ipfs_hash, units):
        self.steps.append(("epc", ipfs_hash, units))
        self._refuse("epc")
        if units > 1 and ipfs_hash not in self.epc:
            self.epc[ipfs_hash] = units
            self._sent("setImageEpcUnits")
        return ""

    def members_record(self, validator_registry, name):
        self.asked.append((validator_registry, name))
        return self.record

    def write_key_set(self, ipfs_hash, value):
        self.steps.append(("keyset", ipfs_hash))
        held = self.key_sets.get(ipfs_hash)
        if held == value:
            return "held"
        if held:
            raise Exception("the image registry holds another suite-2 key set")
        self.key_sets[ipfs_hash] = value
        self._sent("setImageKeySet")
        return "written"

    def wait_for_key_set(self, ipfs_hash, value):
        self.steps.append("readback")
        assert self.key_sets.get(ipfs_hash) == value
        return "read back"

    def image_key_set(self, ipfs_hash):
        return self.key_sets.get(ipfs_hash, b"")

    def image_session(self, ipfs_hash):
        return self.images[ipfs_hash]["session"]

    def get_image_details(self, ipfs_hash):
        if ipfs_hash not in self.images:
            return None
        return SimpleNamespace(owner="0x" + "77" * 20, public_key=self.certs.get(ipfs_hash, ""))

    def set_image_cert(self, ipfs_hash, certificate):
        self.steps.append("cert")
        self._refuse("cert")
        if ipfs_hash in self.certs:
            return False
        self.certs[ipfs_hash] = certificate
        self._sent("setImageCert")
        return True

    def set_reward_address(self, ipfs_hash, reward_address):
        self.steps.append("reward")
        if self.rewards.get(ipfs_hash) != reward_address:
            self.rewards[ipfs_hash] = reward_address
            self._sent("changeImageRewardAddress")

    # the SessionRegistry
    def register_session(self, network, registry_address, rules_form, key, body, ipfs_api_url, image_cid="",
                         ipfs_headers=None):
        self.steps.append("session")
        name = re.search(r"^name: (\S+)", body.decode("utf-8"), re.M).group(1)
        digest = hashlib.sha256(body).digest()
        if self.sessions.get(name) == digest:
            return name, digest.hex(), "bafkrei" + "c" * 52, False
        self.sessions[name] = digest
        self._sent("register")
        return name, digest.hex(), "bafkrei" + "c" * 52, True

    def body_in_use(self, network, registry_address, name, body):
        return name in self.sessions and self.sessions[name] != hashlib.sha256(body).digest()

    def link_image(self, network, registry_address, key, name, image_cid):
        self.steps.append("link")
        self.links[name] = image_cid
        self._sent("linkImage")

    # the network's IPFS node
    def wait_until_pinned(self, client, cid):
        self.steps.append(("pin", cid))
        return cid in self.pinned_cids


class _IPFS:
    """An IPFS client whose add of the compose file gives COMPOSE_CID, which
    states the length of the one block the file is, and of anything else
    IMAGE_CID, which states 1,200,000,000 bytes."""

    api_url = "http://127.0.0.1:5001"
    headers = {}

    def upload(self, path, only_hash=False):
        return COMPOSE_CID if path == "docker-compose-final.yml" else IMAGE_CID

    def stated_size(self, cid):
        compose = file_node_length(os.path.getsize("docker-compose-final.yml"))
        return {COMPOSE_CID: compose, IMAGE_CID: 1_200_000_000}[cid]


# The network's IPFS node the pins are waited for on.
NETWORK_IPFS = SimpleNamespace(api_url="https://ipfs.example")


def _docker(monkeypatch, publish, measured, served, chain=None, harvest=""):
    """The docker steps of _publish replaced, with the image whose digest was
    asked for recorded; the composes written over _compose_stand_ins; the
    chain `chain` (a _Chain), else _NoChain, whose first read ends the run;
    the local harvest printing CERTIFICATE and `harvest`. Answers the images
    asked for."""
    inspected = []
    monkeypatch.setattr(publish, "get_docker_server_info", lambda: True)
    _compose_stand_ins(monkeypatch, publish)
    monkeypatch.setattr(publish, "pull_build_images", lambda: True)
    monkeypatch.setattr(publish, "extract_scone_hash", lambda service: measured)
    monkeypatch.setattr(publish, "extract_signed_mrenclave", lambda service: SIGNED)
    monkeypatch.setattr(publish, "served_securelock_digest", lambda image: inspected.append(image) or served)
    monkeypatch.setattr(publish, "image_registry", chain or _NoChain())
    sessions = chain or _Chain()
    monkeypatch.setattr(publish.session_registry, "admitted_measurements",
                        lambda network, address, form, name, service: [SIGNED])
    monkeypatch.setattr(publish.session_registry, "body_in_use", sessions.body_in_use)
    monkeypatch.setattr(publish.session_registry, "register", sessions.register_session)
    monkeypatch.setattr(publish.session_registry, "wait_visible", lambda *arguments: None)
    monkeypatch.setattr(publish.session_registry, "link_image", sessions.link_image)
    monkeypatch.setattr(publish, "wait_until_pinned", sessions.wait_until_pinned)

    def extract():
        sessions.steps.append("harvest")
        publish.harvest_output = f"PUBLIC_CERT: {CERTIFICATE}\n{harvest}\n"
        return CERTIFICATE

    monkeypatch.setattr(publish, "extract_public_key_local", extract)
    return inspected


def test_the_local_compose_names_the_builds_registry_and_the_shipped_one_localhost(monkeypatch, tmp_path):
    publish = _publish_module(monkeypatch, tmp_path)
    _compose_stand_ins(monkeypatch, publish)
    dest = tmp_path / "build" / "securelock" / "run"
    assert publish.update_docker_compose_files(dest, HOST) is True
    local = yaml.safe_load((dest / "docker-compose.yml").read_text(encoding="utf-8"))
    final = yaml.safe_load((dest / "docker-compose-final.yml").read_text(encoding="utf-8"))
    assert {name: service["image"] for name, service in local["services"].items()} == {
        "las": f"{HOST}/etny-las",
        "etny-securelock": f"{HOST}/etny-securelock",
        "etny-trustedzone": f"{HOST}/etny-trustedzone"}
    assert {name: service["image"] for name, service in final["services"].items()} == {
        "las": "localhost:5000/etny-las",
        "etny-securelock": "localhost:5000/etny-securelock",
        "etny-trustedzone": "localhost:5000/etny-trustedzone"}
    assert "localhost:5000" not in (dest / "docker-compose.yml").read_text(encoding="utf-8")


def _run_publish(publish, tmp_path):
    registry = _Registry("demo", str(tmp_path / "build" / "registry"))
    with pytest.raises(SystemExit) as exit_:
        publish._publish(KEY, Spinner(), _IPFS(), None, registry, (DIGEST, SIGNED))
    return exit_.value.code, registry


def test_the_gate_refuses_a_tree_serving_another_digest(monkeypatch, tmp_path, capsys):
    publish = _publish_module(monkeypatch, tmp_path)
    inspected = _docker(monkeypatch, publish, SIGNED, OTHER_DIGEST)
    code, registry = _run_publish(publish, tmp_path)
    out = capsys.readouterr().out
    assert code == 1
    assert registry.started == 1
    assert inspected == [f"{HOST}/etny-securelock"]
    assert (f"Error: the securelock served by this build's image tree has digest {OTHER_DIGEST}, "
            f"not the SECURELOCK_IMAGE_DIGEST recorded at build ({DIGEST}).") in out
    assert "The tree does not hold the image ecld-build recorded. Refusing to publish; run ecld-build again." in out
    assert "The measured securelock is this build's image" not in out


def test_the_gate_refuses_a_measurement_other_than_the_signed_one_recorded(monkeypatch, tmp_path, capsys):
    publish = _publish_module(monkeypatch, tmp_path)
    _docker(monkeypatch, publish, OTHER_MRENCLAVE, DIGEST)
    code, _ = _run_publish(publish, tmp_path)
    out = capsys.readouterr().out
    assert code == 1
    assert (f"Error: securelock runtime MRENCLAVE ({OTHER_MRENCLAVE}) != MRENCLAVE_SECURELOCK_SIGNED "
            f"recorded at build ({SIGNED}).") in out
    assert "The measured enclave is not the one ecld-build signed. Refusing to publish; run ecld-build again." in out
    assert "The measured securelock is this build's image" not in out


def test_the_gate_passes_the_builds_own_image(monkeypatch, tmp_path, capsys):
    publish = _publish_module(monkeypatch, tmp_path)
    _docker(monkeypatch, publish, SIGNED, DIGEST)
    code, _ = _run_publish(publish, tmp_path)
    out = capsys.readouterr().out
    assert code == 1
    assert f"The measured securelock is this build's image ({DIGEST})" in out
    assert "Could not read the image registry: no chain in this test" in out
    assert "Refusing to publish" not in out


def test_a_measurement_that_fails_ends_the_publish(monkeypatch, tmp_path, capsys):
    publish = _publish_module(monkeypatch, tmp_path)
    inspected = _docker(monkeypatch, publish, None, DIGEST)
    code, _ = _run_publish(publish, tmp_path)
    assert code == 1
    assert inspected == []
    assert "Error:" not in capsys.readouterr().out


@pytest.fixture(scope="module")
def securelock_image():
    """The securelock image of spec/key-set.json's vectors: its harvest line
    and the members' record of its value."""
    from tests.litvm_checkout import suite2_spec
    image = suite2_spec("key-set.json")["vectors"]["images"]["securelock"]
    record_key = bytes.fromhex(image["record"]["key"].removeprefix("0x"))
    return SimpleNamespace(line=image["harvestLine"], record=(image["record"]["version"], record_key),
                           value=bytes.fromhex(image["value"].removeprefix("0x")))


def _two_step_publish(monkeypatch, publish, tmp_path, chain, image, kubo=None):
    """_publish on `chain` past the gate, with the image uploaded by _IPFS,
    the certificate extracted locally with `image`'s harvest line, the pins
    waited for on NETWORK_IPFS. Returns the exit code (None when the publish
    completes, "stopped" where the chain stopped it) and the Kubo."""
    chain.record = image.record
    _docker(monkeypatch, publish, SIGNED, DIGEST, chain=chain, harvest=image.line)
    monkeypatch.setattr(publish, "_is_valid_certificate", lambda value: True)
    kubo = kubo or _Kubo("demo")
    local_registry = _Registry("demo", str(tmp_path / "build" / "registry"))
    try:
        publish._publish(KEY, Spinner(), _IPFS(), kubo, local_registry, (DIGEST, SIGNED), NETWORK_IPFS)
    except SystemExit as exit_:
        return exit_.code, kubo
    except _Stopped:
        return "stopped", kubo
    return None, kubo


def test_the_kubo_serves_the_registered_image_until_its_certificate_is_on_chain(monkeypatch, tmp_path,
                                                                               securelock_image):
    publish = _publish_module(monkeypatch, tmp_path)
    chain = _Chain()
    code, kubo = _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)
    assert code is None
    assert chain.images[IMAGE_CID]["peer"] == f"/p2p/{PEER}" and chain.images[IMAGE_CID]["compose"] == COMPOSE_CID
    assert list(chain.certs) == [IMAGE_CID]
    assert kubo.provided == [IMAGE_CID, COMPOSE_CID]
    assert kubo.serving is False


def test_a_publish_that_ends_before_the_certificate_leaves_the_kubo_serving(monkeypatch, tmp_path, capsys,
                                                                           securelock_image):
    publish = _publish_module(monkeypatch, tmp_path)
    chain = _Chain(refusals={"cert": Exception("the chain refused the certificate")})
    code, kubo = _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)
    assert code == 1
    assert len(chain.images) == 1 and chain.certs == {}
    assert "the chain refused the certificate" in capsys.readouterr().out
    assert kubo.serving is True


def test_the_epc_need_is_recorded_after_the_registration_and_before_the_certificate(monkeypatch, tmp_path,
                                                                                   securelock_image):
    publish = _publish_module(monkeypatch, tmp_path)
    monkeypatch.setenv("ECLD_EPC_MIB", "200")
    chain = _Chain()
    code, _ = _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)
    assert code is None
    assert chain.steps.index(("epc", IMAGE_CID, 4)) == chain.steps.index("register") + 1
    assert chain.steps.index(("epc", IMAGE_CID, 4)) < chain.steps.index("cert")
    monkeypatch.delenv("ECLD_EPC_MIB")
    chain = _Chain()
    _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)
    assert ("epc", IMAGE_CID, 1) in chain.steps and "setImageEpcUnits" not in chain.sends


def test_a_recorded_epc_need_that_differs_ends_the_publish_before_the_certificate(monkeypatch, tmp_path, capsys,
                                                                                 securelock_image):
    publish = _publish_module(monkeypatch, tmp_path)
    chain = _Chain(refusals={"epc": Exception("the image registry records an EPC need of 3 units")})
    code, kubo = _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)
    assert code == 1
    assert chain.steps == ["register", ("epc", IMAGE_CID, 1)] and chain.certs == {}
    assert "the image registry records an EPC need of 3 units" in capsys.readouterr().out
    assert kubo.serving is True


@pytest.mark.parametrize("setting", ["0", "4194241", "1.5", "64M"])
def test_an_epc_setting_out_of_its_bound_ends_the_publish_before_anything_starts(monkeypatch, tmp_path, capsys,
                                                                                  setting):
    publish = _publish_module(monkeypatch, tmp_path)
    monkeypatch.setenv("ECLD_EPC_MIB", setting)
    containers, published = _main(monkeypatch, publish, None)
    with pytest.raises(SystemExit) as exit_:
        publish.main(KEY)
    assert exit_.value.code == 1
    assert ("ECLD_EPC_MIB is the EPC the securelock needs, in MiB: a whole number of 1 to 4194240, "
            f"not \"{setting}\"") in capsys.readouterr().out
    assert containers == {} and published == []


def test_a_registration_that_fails_leaves_the_kubo_serving_nothing(monkeypatch, tmp_path, capsys, securelock_image):
    publish = _publish_module(monkeypatch, tmp_path)
    chain = _Chain(refusals={"register": Exception("demo is owned by another wallet")})
    code, kubo = _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)
    assert code == 1
    assert chain.images == {} and chain.certs == {} and chain.sends == []
    assert "demo is owned by another wallet" in capsys.readouterr().out
    assert kubo.serving is False


def _main(monkeypatch, publish, outcome, kubo_start=None, seeding=False):
    """publish.main with the containers replaced, the Kubo's start ending in
    `kubo_start`, _publish in `outcome` (an exception raised, or None for
    one that completes) and the image registry's seeding_open answering
    `seeding`. Returns the containers by name and the list of _publish
    calls."""
    containers = {}
    published = []
    # The signal handlers are the process's; `exit_on_interrupt` is checked on
    # its own in test_local_kubo.py.
    monkeypatch.setattr(publish, "exit_on_interrupt", lambda: None)
    monkeypatch.setattr(publish, "LocalKubo", lambda name: containers.setdefault("kubo", _Kubo(name, kubo_start)))
    monkeypatch.setattr(publish, "LocalRegistry",
                        lambda name, tree: containers.setdefault("registry", _Registry(name, tree)))
    monkeypatch.setattr(publish, "image_registry", _NoChain(seeding))

    def _publish(*args, **kwargs):
        published.append(args)
        if outcome is not None:
            raise outcome

    monkeypatch.setattr(publish, "_publish", _publish)
    return containers, published


def _ended(containers):
    """(registry removals, Kubo releases, Kubo removals) when main ended."""
    return containers["registry"].stopped, containers["kubo"].released, containers["kubo"].stopped


def test_the_registry_is_removed_and_the_kubo_released_when_the_publish_fails(monkeypatch, tmp_path):
    publish = _publish_module(monkeypatch, tmp_path)
    containers, published = _main(monkeypatch, publish, SystemExit(1))
    with pytest.raises(SystemExit):
        publish.main(KEY)
    assert len(published) == 1
    assert containers["kubo"].container == "ecld-kubo-demo"
    assert containers["registry"].container == "ecld-registry-demo"
    assert containers["registry"].tree == str(tmp_path / "build" / "registry")
    assert containers["kubo"].started == 1
    assert _ended(containers) == (1, 1, 0)


def test_main_makes_a_sigterm_or_sighup_end_the_publish_as_ctrl_c_does(monkeypatch, tmp_path):
    publish = _publish_module(monkeypatch, tmp_path)
    _main(monkeypatch, publish, None)
    installed = []
    monkeypatch.setattr(publish, "exit_on_interrupt", lambda: installed.append(True))
    publish.main(KEY)
    assert installed == [True]


def test_an_interrupted_publish_removes_the_registry_and_releases_the_kubo_too(monkeypatch, tmp_path):
    publish = _publish_module(monkeypatch, tmp_path)
    containers, _ = _main(monkeypatch, publish, KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        publish.main(KEY)
    assert _ended(containers) == (1, 1, 0)


def test_a_publish_that_completes_removes_the_registry_and_releases_the_kubo(monkeypatch, tmp_path):
    publish = _publish_module(monkeypatch, tmp_path)
    containers, published = _main(monkeypatch, publish, None)
    publish.main(KEY)
    assert len(published) == 1
    assert containers["kubo"].started == 1
    assert _ended(containers) == (1, 1, 0)


def test_a_kubo_that_does_not_start_ends_the_publish_with_the_registry_removed(monkeypatch, tmp_path, capsys):
    publish = _publish_module(monkeypatch, tmp_path)
    refused = "docker could not start ipfs/kubo:release: Bind for 0.0.0.0:4001 failed: port is already allocated"
    containers, published = _main(monkeypatch, publish, None, kubo_start=Exception(refused))
    with pytest.raises(SystemExit) as exit_:
        publish.main(KEY)
    assert exit_.value.code == 1
    assert published == []
    assert refused in capsys.readouterr().out
    assert containers["kubo"].started == 1
    assert _ended(containers) == (1, 1, 0)


def test_an_interrupt_while_the_kubo_starts_removes_the_registry_and_releases_the_kubo(monkeypatch, tmp_path):
    publish = _publish_module(monkeypatch, tmp_path)
    containers, published = _main(monkeypatch, publish, None, kubo_start=KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        publish.main(KEY)
    assert published == []
    assert _ended(containers) == (1, 1, 0)


@pytest.mark.parametrize("missing", [
    {"SECURELOCK_IMAGE_DIGEST": None},
    {"MRENCLAVE_SECURELOCK_SIGNED": None},
    {"SECURELOCK_IMAGE_DIGEST": None, "MRENCLAVE_SECURELOCK_SIGNED": None},
    {"SECURELOCK_IMAGE_DIGEST": ""},
])
def test_a_build_by_an_older_sdk_ends_the_publish_before_anything_starts(monkeypatch, tmp_path, capsys, missing):
    publish = _publish_module(monkeypatch, tmp_path, **missing)
    containers, published = _main(monkeypatch, publish, None)
    with pytest.raises(SystemExit) as exit_:
        publish.main(KEY)
    out = capsys.readouterr().out
    assert exit_.value.code == 1
    assert "Error: this build records no SECURELOCK_IMAGE_DIGEST and MRENCLAVE_SECURELOCK_SIGNED." in out
    assert ("The securelock was built by an SDK older than these records; "
            "run ecld-build with the current SDK, then publish again.") in out
    assert containers == {} and published == []


def test_a_registry_seeding_its_name_owners_ends_the_publish_before_anything_starts(monkeypatch, tmp_path, capsys):
    publish = _publish_module(monkeypatch, tmp_path)
    containers, published = _main(monkeypatch, publish, None, seeding=True)
    with pytest.raises(SystemExit) as exit_:
        publish.main(KEY)
    out = capsys.readouterr().out
    assert exit_.value.code == 1
    assert (f"The image registry {_NoChain.image_registry_address} is seeding its securelock name owners "
            "(seedingOpen() answers true): it refuses registerImage and addImage with SeedingOpen()") in out
    assert containers == {} and published == []


def test_a_registry_whose_seeding_cannot_be_read_ends_the_publish_before_anything_starts(monkeypatch, tmp_path,
                                                                                          capsys):
    publish = _publish_module(monkeypatch, tmp_path)
    containers, published = _main(monkeypatch, publish, None, seeding=Exception("503 Service Unavailable"))
    with pytest.raises(SystemExit) as exit_:
        publish.main(KEY)
    assert exit_.value.code == 1
    assert "Could not read whether the image registry is seeding: 503 Service Unavailable" in capsys.readouterr().out
    assert containers == {} and published == []
