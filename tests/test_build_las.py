"""ecld-build pulls the LAS by its tag and digest and pushes it into the image
tree ecld-publish uploads on every network but an -unsafe one
(build.push_las_image), to the build's own registry, and records the digest
of the manifest it pushed as LAS_IMAGE_DIGEST: an -unsafe network's compose
runs no LAS, so its tree carries none and the record is empty. No docker:
the docker stand-in (tests/docker_stand_in.py) answers."""
import pytest

from ethernity_cloud_sdk_py.commands.config import Config
from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
from ethernity_cloud_sdk_py.commands.pynithy import build
from ethernity_cloud_sdk_py.commands.pynithy.local_registry import LocalRegistry
from tests.docker_stand_in import DockerStandIn

LAS = ("registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/sconecuratedimages/las:scone6.0.7"
       "@sha256:ef62f107aa9b8c72444b334e5f654b5c6728aa76f5a48bb2da63aa90d99f10c8")
UNSAFE = [member for member in BlockchainNetworks if member.is_unsafe]
OTHERS = [member for member in BlockchainNetworks if not member.is_unsafe]


@pytest.fixture
def registry(monkeypatch, tmp_path):
    """The build's registry of project demo, running on the stand-in, and
    build.config over a .config.json of its own."""
    cfg = Config(tmp_path / ".config.json")
    cfg.write("PROJECT_NAME", "demo")
    monkeypatch.setattr(build, "config", cfg)
    docker = DockerStandIn().install(monkeypatch)
    started = LocalRegistry.for_build("demo")
    started.start()
    docker.log.clear()
    yield started, docker, cfg
    started.stop()
    docker.close()


def test_the_networks_split_into_unsafe_ones_and_the_others_with_every_cas_network_among_the_others():
    assert UNSAFE and OTHERS
    assert [member for member in BlockchainNetworks if member.cas_provisioned and member.is_unsafe] == []


@pytest.mark.parametrize("network", UNSAFE, ids=lambda member: member.name)
def test_an_unsafe_networks_tree_carries_no_las(registry, network):
    started, docker, cfg = registry
    assert build.push_las_image(network, started) is False
    assert docker.log == []
    assert cfg.read("LAS_IMAGE_DIGEST") == ""


@pytest.mark.parametrize("network", OTHERS, ids=lambda member: member.name)
def test_every_other_networks_tree_carries_the_las_and_its_digest_is_recorded(registry, network):
    started, docker, cfg = registry
    assert build.push_las_image(network, started) is True
    reference = f"{started.host}/etny-las:latest"
    assert docker.log == [
        ["pull", LAS], ["tag", LAS, reference], ["push", reference],
        ["inspect", f"{started.host}/etny-las", "--format", "{{range .RepoDigests}}{{println .}}{{end}}"]]
    assert cfg.read("LAS_IMAGE_DIGEST") == docker.pushed[(started.host, "etny-las")]
    assert build.LAS_IMAGE == LAS
