"""A project's src/serverless/svc is neither built nor published: the
compose ecld-publish writes holds the services las, etny-securelock and
etny-trustedzone and no other, byte for byte the compose of the same project
without the folder, and ecld-build builds and pushes no image of it; each
command prints project_services.SVC_NOTICE once for it and goes on. No
docker, no chain and no SGX: build.main runs with the command runner and the
docker steps replaced, publish._publish with the harness of
test_publish_build_gate.py (an image registry whose first read ends the
run)."""
import json

import pytest
import yaml

from ethernity_cloud_sdk_py.commands.config import Config
from ethernity_cloud_sdk_py.commands.pynithy import build, project_services
from ethernity_cloud_sdk_py.commands.spinner import Spinner
from tests.test_publish_build_gate import DIGEST, HOST, KEY, SIGNED, _NoChain, _publish_module, _Registry

SERVICES = {"las", "etny-securelock", "etny-trustedzone"}
# A project's own service as the dApp hgec held one: its compose and its
# Dockerfile under src/serverless/svc/hgecr.
SVC_COMPOSE = """services:
  hgecr:
    image: localhost:5000/hgecr
    container_name: hgecr
    depends_on:
      - etny-securelock
    networks:
      - ethernity
    restart: unless-stopped
"""
BACKEND = "def hello(msg='World'):\n    return 'Hello ' + msg\n"


def _project(root, svc):
    """A project directory at `root` with src/serverless/backend.py and, with
    `svc`, src/serverless/svc/hgecr holding a compose and a Dockerfile."""
    serverless = root / "src" / "serverless"
    serverless.mkdir(parents=True)
    (serverless / "backend.py").write_text(BACKEND, encoding="utf-8")
    if svc:
        (serverless / "svc" / "hgecr").mkdir(parents=True)
        (serverless / "svc" / "hgecr" / "docker-compose.yml").write_text(SVC_COMPOSE, encoding="utf-8")
        (serverless / "svc" / "hgecr" / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    return root


def _notices(out, command):
    return out.count(project_services.SVC_NOTICE.format(command=command))


def _composes(dest):
    return {name: (dest / name).read_bytes() for name in ("docker-compose.yml", "docker-compose-final.yml")}


# ------------------------------------------------------------- the compose

def test_the_compose_of_a_project_with_src_serverless_svc_is_byte_for_byte_the_compose_without_it(
        monkeypatch, tmp_path):
    written = {}
    for svc in (False, True):
        root = _project(tmp_path / ("with" if svc else "without"), svc)
        publish = _publish_module(monkeypatch, root)
        dest = root / "build" / "securelock" / "run"
        assert publish.update_docker_compose_files(dest, HOST) is True
        written[svc] = _composes(dest)
    assert written[True] == written[False]
    for text in written[True].values():
        assert set(yaml.safe_load(text)["services"]) == SERVICES
        assert b"hgecr" not in text


def test_svc_notice_prints_the_notice_where_the_project_holds_the_folder_alone(tmp_path, capsys):
    assert project_services.svc_notice(_project(tmp_path / "without", False), "ecld-build") is False
    assert capsys.readouterr().out == ""
    assert project_services.svc_notice(_project(tmp_path / "with", True), "ecld-build") is True
    assert capsys.readouterr().out == project_services.SVC_NOTICE.format(command="ecld-build") + "\n"
    assert "src/serverless/svc" in project_services.SVC_NOTICE
    assert "las, etny-securelock and etny-trustedzone" in project_services.SVC_NOTICE


# ------------------------------------------------------------- ecld-publish

def test_ecld_publish_of_a_project_with_src_serverless_svc_prints_the_notice_once_and_publishes_the_three_services(
        monkeypatch, tmp_path, capsys):
    composes = {}
    for svc in (False, True):
        root = _project(tmp_path / ("with" if svc else "without"), svc)
        publish = _publish_module(monkeypatch, root)
        monkeypatch.setattr(publish, "get_docker_server_info", lambda: True)
        monkeypatch.setattr(publish, "pull_build_images", lambda: True)
        monkeypatch.setattr(publish, "extract_scone_hash", lambda service: SIGNED)
        monkeypatch.setattr(publish, "extract_signed_mrenclave", lambda service: SIGNED)
        monkeypatch.setattr(publish, "served_securelock_digest", lambda image: DIGEST)
        monkeypatch.setattr(publish, "image_registry", _NoChain())
        capsys.readouterr()
        with pytest.raises(SystemExit):
            publish._publish(KEY, Spinner(), None, None, _Registry("demo", str(root / "build" / "registry")),
                             (DIGEST, SIGNED))
        out = capsys.readouterr().out
        assert _notices(out, "ecld-publish") == (1 if svc else 0)
        assert "Could not read the image registry: no chain in this test" in out
        composes[svc] = _composes(root / "build" / "securelock" / "run")
    assert composes[True] == composes[False]
    assert set(yaml.safe_load(composes[True]["docker-compose-final.yml"])["services"]) == SERVICES


# ------------------------------------------------------------- ecld-build

def _build(monkeypatch, root):
    """build.main in project `root` for BLOXBERG_TESTNET, the commands it
    gives the command runner recorded and none run, the docker steps
    replaced. Answers the commands."""
    (root / ".config.json").write_text(json.dumps({
        "PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "DAPP_TYPE": "Pynithy", "VERSION": 1,
        "MEMORY_TO_ALLOCATE": "1G"}), encoding="utf-8")
    monkeypatch.chdir(root)
    cfg = Config(root / ".config.json")
    cfg.load()
    monkeypatch.setattr(build, "config", cfg)
    commands = []
    monkeypatch.setattr(build, "run_command", lambda command, redirect_output=False: commands.append(command))
    monkeypatch.setattr(build, "get_docker_server_info", lambda: True)
    monkeypatch.setattr(build, "clean_up_registry", lambda: True)
    monkeypatch.setattr(build, "record_securelock_image", lambda: cfg.write("SECURELOCK_IMAGE_DIGEST", DIGEST))
    monkeypatch.setattr(build, "record_trustedzone_image",
                        lambda reference: cfg.write("TRUSTEDZONE_IMAGE_DIGEST", DIGEST))
    build.main()
    return commands


def test_ecld_build_of_a_project_with_src_serverless_svc_prints_the_notice_once_and_builds_no_image_of_it(
        monkeypatch, tmp_path, capsys):
    commands = {}
    for svc in (False, True):
        root = _project(tmp_path / ("with" if svc else "without"), svc)
        capsys.readouterr()
        commands[svc] = _build(monkeypatch, root)
        assert _notices(capsys.readouterr().out, "ecld-build") == (1 if svc else 0)
    assert commands[True] == commands[False]
    assert not any("hgecr" in command or "svc" in command for command in commands[True])
    assert "docker push localhost:5000/etny-securelock" in commands[True]
