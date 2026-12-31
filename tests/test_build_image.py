"""The securelock's image as Dockerfile.tpl and the build directory make it,
and what the publish states of it: the enclave's root of a hello-world
project holds what the enclave runs and nothing else, name by name; the
signing key is made in a stage of its own, of an image that installs
openssl, that the published image does not descend from, and the signed
interpreter alone is copied out of the stage that holds the key; the image's
ENTRYPOINT, the session's command with its
pwd and the composes' command of each enclave say the same words on a CAS
network and on an -unsafe one; the session's body is written with LF line
ends alone and is the body whose hash the registration sends. No docker."""
import hashlib
import json
import re
import shutil
from pathlib import Path

import pytest
import yaml

from ethernity_cloud_sdk_py.commands.pynithy import build, session_registry
from tests.test_publish_build_gate import (HOST, _Chain, _compose_stand_ins, _publish_module, _two_step_publish,
                                           securelock_image)

ROOT = Path(__file__).resolve().parent.parent
SECURELOCK = ROOT / "ethernity_cloud_sdk_py" / "commands" / "pynithy" / "build" / "securelock"
DOCKERFILE = SECURELOCK / "Dockerfile.tpl"
RUN_SRC = ROOT / "ethernity_cloud_sdk_py" / "commands" / "pynithy" / "run"
SESSION_TEMPLATE = RUN_SRC / "etny-securelock-test.yaml.tpl"
TEMPLATE = ROOT / "ethernity_cloud_sdk_py" / "templates" / "src" / "serverless"
VECTOR = ["/usr/local/bin/python", "-I", "/etny-securelock/securelock.py"]
TRUSTEDZONE_VECTOR = ["/usr/local/bin/python", "-I", "/etny-trustedzone/trustedzone.py"]

# The files of /etny-securelock in the enclave's root of a hello-world
# project: the securelock's modules and data, the dApp's serverless package,
# securelock.py as pyfreeze.sh renders it and the empty OpenSSL configuration
# enclave-root.sh makes.
ENCLAVE_FILES = sorted([
    "abi/etnyImplementationV2.abi", "abi/image_registry.abi", "answered.py", "bounded_http.py", "chain_rpc.py",
    "ecld_state.py", "esr.abi", "esr_wallet.py", "etny_exec.py", "etny_session_exec.py",
    "fixed-start/openssl.cnf", "get_sgx_report.so", "log_text.py", "models.py", "payload_form.py", "securelock.py",
    "securelock_probe.py", "serverless/Dockerfile.serverless", "serverless/__init__.py", "serverless/backend.py",
    "serverless/requirements.txt", "store_credential.py", "suite2_handover.py", "suite2_hpke.py", "suite2_kem.py",
    "suite2_key_set.py", "swift_stream_service.py", "task_digest.py",
])


def _read(path):
    return Path(path).read_text(encoding="utf-8").replace("\r\n", "\n")


def _stages(dockerfile):
    """{stage name: (its FROM's image, its text)}; the last, unnamed, stage
    is "final"."""
    stages = {}
    for text in re.split(r"^(?=FROM )", dockerfile, flags=re.M):
        m = re.match(r"FROM (\S+)(?: AS (\S+))?\n", text)
        if m:
            stages[m.group(2) or "final"] = (m.group(1), text)
    return stages


def test_the_enclave_s_root_of_a_hello_world_project_holds_what_the_enclave_runs_name_by_name(monkeypatch, tmp_path):
    shutil.copytree(TEMPLATE, tmp_path / "src" / "serverless")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(build.BAKE_SETTING, raising=False)
    build_dir = tmp_path / "build"
    assert build.copy_from_module_to_build_dir(build_dir) is True
    assert build.copy_backend_to_build_dir(build_dir) is True
    # /etny-securelock is build/securelock/src (COPY ./src /etny-securelock/,
    # test_fixed_start.py), get_sgx_report.so among it, then securelock.py
    # rendered and fixed-start/openssl.cnf made.
    src = build_dir / "securelock" / "src"
    held = sorted(p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file())
    assert sorted(held + ["securelock.py", "fixed-start/openssl.cnf"]) == ENCLAVE_FILES
    assert (build_dir / "securelock" / "template" / "securelock.py.tmpl").is_file()
    assert sorted(p.name for p in (build_dir / "securelock" / "scripts").iterdir()) == [
        "binary-fs-build.sh", "enclave-root.sh", "pyfreeze.sh"]


def test_the_signing_key_is_made_in_a_stage_the_published_image_does_not_descend_from():
    stages = _stages(_read(DOCKERFILE))
    assert list(stages) == ["build-sgx-module", "pyfreeze", "binfs", "signing-key", "signing", "final"]
    # The key is made in signing-key alone and read in signing alone.
    makers = [name for name, (_, text) in stages.items() if "openssl genrsa" in text]
    assert makers == ["signing-key"]
    assert [name for name, (_, text) in stages.items() if "/enclave-key.pem" in text] == ["signing-key", "signing"]

    def ancestors(name):
        image = stages[name][0]
        return [image] + (ancestors(image) if image in stages else [])

    assert not {"signing-key", "signing"} & set(ancestors("final"))
    final = stages["final"][1]
    assert re.findall(r"^COPY --from=(\S+) (\S+) (\S+)$", final, re.M) == [
        ("binfs", "/usr/local/bin/scone", "/usr/local/bin/scone"),
        ("binfs", "/libbinary-fs.so", "/lib/libbinary-fs.so"),
        ("signing", "/usr/local/bin/python", "/usr/local/bin/python"),
        ("pyfreeze", "/securelock_packages.txt", "/securelock_packages.txt"),
    ]
    assert "__SCONE_SIGN__" in stages["signing"][1] and "__SCONE_SIGN__" not in final


def test_the_stage_that_runs_openssl_is_of_an_image_whose_dockerfile_installs_it():
    stages = _stages(_read(DOCKERFILE))
    runs = [name for name, (_, text) in stages.items() if re.search(r"(?:^RUN|&&|;)\s*openssl ", text, re.M)]
    assert runs == ["signing-key"]
    # ecld-build makes that image under BASE_IMAGE of Dockerfile.base.tpl
    # (test_build_docker.py), one stage.
    assert f"{stages['signing-key'][0]}:latest" == build.BASE_IMAGE
    base = _read(SECURELOCK / "Dockerfile.base.tpl")
    assert len(re.findall(r"^FROM ", base, re.M)) == 1
    installed = [package for line in re.findall(r"^RUN apk add (.+)$", base, re.M) for package in line.split()]
    assert "openssl" in installed


@pytest.mark.parametrize("network", ["BLOXBERG_TESTNET", "BLOXBERG_TESTNET_UNSAFE"])
def test_the_image_the_session_and_the_composes_state_one_vector_of_each_enclave(monkeypatch, tmp_path, network):
    entrypoint = re.search(r"^ENTRYPOINT (\[.*\])\s*$", _read(DOCKERFILE), re.M)
    assert json.loads(entrypoint.group(1)) == VECTOR
    session = yaml.safe_load(_read(SESSION_TEMPLATE).replace("__ESR_ENVIRONMENT__", "# none"))["services"][0]
    assert session["command"].split(" ") == VECTOR
    assert session["pwd"] == "/etny-securelock" == VECTOR[2].rsplit("/", 1)[0]
    publish = _publish_module(monkeypatch, tmp_path, BLOCKCHAIN_NETWORK=network)
    _compose_stand_ins(monkeypatch, publish)
    dest = tmp_path / "run"
    assert publish.update_docker_compose_files(dest, HOST) is True
    for name in ("docker-compose.yml", "docker-compose-final.yml"):
        services = yaml.safe_load((dest / name).read_text(encoding="utf-8"))["services"]
        assert services["etny-securelock"]["command"] == VECTOR, (network, name)
        assert services["etny-trustedzone"]["command"] == TRUSTEDZONE_VECTOR, (network, name)
        assert services["etny-securelock"]["entrypoint"] == services["etny-trustedzone"]["entrypoint"] == ""
        assert not re.search(r"[&*]id\d+", (dest / name).read_text(encoding="utf-8")), "no anchor and no alias"


@pytest.mark.parametrize("network", ["BLOXBERG_TESTNET", "BLOXBERG_TESTNET_UNSAFE"])
def test_no_compose_and_no_session_names_the_store_credential_s_directory_a_volume_or_a_user(monkeypatch, tmp_path,
                                                                                            network):
    """The node agent mounts /run/ecld: the composes the publish writes
    declare no volume and no user of an enclave's service, and neither they
    nor the securelock's session name the directory."""
    publish = _publish_module(monkeypatch, tmp_path, BLOCKCHAIN_NETWORK=network)
    _compose_stand_ins(monkeypatch, publish)
    dest = tmp_path / "run"
    assert publish.update_docker_compose_files(dest, HOST) is True
    for name in ("docker-compose.yml", "docker-compose-final.yml"):
        text = (dest / name).read_text(encoding="utf-8")
        compose = yaml.safe_load(text)
        assert "/run/ecld" not in text and "volumes" not in compose, name
        for service in ("etny-securelock", "etny-trustedzone"):
            assert not {"volumes", "user", "tmpfs"} & set(compose["services"][service]), (name, service)
    assert "/run/ecld" not in _read(SESSION_TEMPLATE)


def test_the_session_body_is_written_with_lf_alone_and_is_the_body_the_registration_hashes(monkeypatch, tmp_path):
    publish = _publish_module(monkeypatch, tmp_path)
    publish.config.write("MRENCLAVE_SECURELOCK", "ab" * 32)
    # The template as a checkout with CR LF line ends holds it.
    crlf = tmp_path / "body.tpl"
    crlf.write_bytes(SESSION_TEMPLATE.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    assert publish.render_session_file(str(crlf), str(tmp_path / "body.yaml")) is True
    body = (tmp_path / "body.yaml").read_bytes()
    assert b"\r" not in body and body.endswith(b"\n")
    lf = (_read(SESSION_TEMPLATE).replace("__MRENCLAVE__", "ab" * 32)
          .replace("__ENCLAVE_NAME__", publish.config.read("SECURELOCK_SESSION"))
          .replace("__ESR_ENVIRONMENT__", "# ESR not enabled")).encode("utf-8")
    assert body == lf
    assert session_registry.session_hash(body) == hashlib.sha256(lf).digest()


class _BodyChain(_Chain):
    """_Chain recording the bodies the publish registers."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.bodies = []

    def register_session(self, network, registry_address, rules_form, key, body, ipfs_api_url, image_cid="",
                         ipfs_headers=None):
        self.bodies.append(body)
        return super().register_session(network, registry_address, rules_form, key, body, ipfs_api_url, image_cid,
                                        ipfs_headers)


def test_the_body_the_publish_registers_is_the_lf_file_it_rendered(monkeypatch, tmp_path, securelock_image):
    publish = _publish_module(monkeypatch, tmp_path, MRENCLAVE_SECURELOCK=None)
    chain = _BodyChain()
    assert _two_step_publish(monkeypatch, publish, tmp_path, chain, securelock_image)[0] is None
    rendered = (tmp_path / "build" / "securelock" / "run" / "etny-securelock-test.yaml").read_bytes()
    assert chain.bodies == [rendered] and b"\r" not in rendered
    assert chain.sessions[publish.config.read("SECURELOCK_SESSION")] == session_registry.session_hash(rendered)
