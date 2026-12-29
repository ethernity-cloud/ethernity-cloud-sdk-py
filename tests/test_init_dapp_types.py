"""ecld-init offers the one template this release builds, Pynithy: a choice
of another (Custom among them) ends ecld-init with status 2 over the line
that names the choices, before the type is written; the template's settings
are its trustedzone, its base images' repository and its base image's tag.
ecld-init is driven through ECLD_* variables in a process of its own; no
chain is reached."""
import dataclasses
import json
import os
import subprocess
import sys

from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks, TemplateConfig, dAppTypes

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _ecld_init(tmp_path, dapp_type):
    env = {name: value for name, value in os.environ.items() if not name.startswith("ECLD_")}
    env.update(PYTHONPATH=REPO_ROOT, PYTHONIOENCODING="utf-8",
               ECLD_NON_INTERACTIVE="1", ECLD_PROJECT_NAME="demo",
               ECLD_BLOCKCHAIN_NETWORK="BLOXBERG_TESTNET", ECLD_DAPP_TYPE=dapp_type,
               ECLD_APP_TEMPLATE="no")
    return subprocess.run(
        [sys.executable, "-c", "from ethernity_cloud_sdk_py.cli import main_init; main_init()"],
        cwd=tmp_path, env=env, capture_output=True, text=True, encoding="utf-8")


def test_the_one_template_offered_is_pynithy_and_its_settings_hold_no_docker_login():
    assert [member.value for member in dAppTypes] == ["Pynithy"]
    assert [field.name for field in dataclasses.fields(TemplateConfig)] == [
        "trusted_zone_image", "docker_repo_url", "base_image_tag"]
    for member in BlockchainNetworks:
        assert sorted(member.template_image) == ["Pynithy"], member.name


def test_a_choice_of_custom_ends_ecld_init_before_the_type_is_written(tmp_path):
    run = _ecld_init(tmp_path, "Custom")
    assert run.returncode == 2
    assert "ERROR: ECLD_DAPP_TYPE='Custom' is not one of: Pynithy" in run.stdout
    written = json.loads((tmp_path / ".config.json").read_text())
    assert "DAPP_TYPE" not in written and "DOCKER_LOGIN" not in written and "DOCKER_PASSWORD" not in written


def test_a_choice_of_pynithy_writes_the_type_and_no_docker_login(tmp_path):
    run = _ecld_init(tmp_path, "Pynithy")
    assert run.returncode == 0, run.stdout + run.stderr
    written = json.loads((tmp_path / ".config.json").read_text())
    assert written["DAPP_TYPE"] == "Pynithy"
    assert "DOCKER_LOGIN" not in written and "DOCKER_PASSWORD" not in written
