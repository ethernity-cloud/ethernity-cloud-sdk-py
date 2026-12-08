"""ecld-build pushes the LAS into the image tree ecld-publish uploads on every
network but an -unsafe one (build.push_las_image): an -unsafe network's
compose runs no LAS, so its tree carries none, as @ethernity-cloud/sdk-js's
build leaves it out. No docker: the command runner is replaced."""
import inspect

import pytest

from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from ethernity_cloud_sdk_py.commands.pynithy import build

LAS = "registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/las:scone6.0.7"
PUSHED = [f"docker pull {LAS}", f"docker tag {LAS} localhost:5000/etny-las", "docker push localhost:5000/etny-las"]
UNSAFE = [member for member in BlockchainNetworks if member.is_unsafe]
OTHERS = [member for member in BlockchainNetworks if not member.is_unsafe]


def _commands(monkeypatch):
    """The commands build.run_command is given, in order, none of them run."""
    commands = []
    monkeypatch.setattr(build, "run_command", lambda command, redirect_output=False: commands.append(command))
    return commands


def test_the_networks_split_into_unsafe_ones_and_the_others_with_every_cas_network_among_the_others():
    assert UNSAFE and OTHERS
    assert [member for member in BlockchainNetworks if member.cas_provisioned and member.is_unsafe] == []


@pytest.mark.parametrize("network", UNSAFE, ids=lambda member: member.name)
def test_an_unsafe_networks_tree_carries_no_las(monkeypatch, network):
    commands = _commands(monkeypatch)
    assert build.push_las_image(network) is False
    assert commands == []


@pytest.mark.parametrize("network", OTHERS, ids=lambda member: member.name)
def test_every_other_networks_tree_carries_the_las(monkeypatch, network):
    commands = _commands(monkeypatch)
    assert build.push_las_image(network) is True
    assert commands == PUSHED


def test_the_build_pushes_the_las_through_push_las_image_alone():
    assert "push_las_image(BLOCKCHAIN_CONFIG)" in inspect.getsource(build.main)
    assert inspect.getsource(build).count("docker push localhost:5000/etny-las") == 1
    assert "docker push localhost:5000/etny-las" in inspect.getsource(build.push_las_image)
