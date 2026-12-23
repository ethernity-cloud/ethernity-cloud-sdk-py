"""ecld-build records the securelock and the trustedzone it pushed to its own
registry in .config.json, for the publish to check its tree against:
SECURELOCK_IMAGE_DIGEST and TRUSTEDZONE_IMAGE_DIGEST, the digests of the
manifests pushed, and the images' /signed_mrenclave.txt; the images are
read in a container of the build's own. No docker: the docker stand-in
(tests/docker_stand_in.py) answers."""
import pytest

from ethernity_cloud_sdk_py.commands.config import Config
from ethernity_cloud_sdk_py.commands.pynithy import build
from ethernity_cloud_sdk_py.commands.pynithy.local_registry import LocalRegistry
from tests.docker_stand_in import SIGNED, DockerStandIn

TRUSTEDZONE_REF = ("registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/"
                   "etny-pynithy-testnet-pox20/trustedzone:bloxberg_testnet_pox20")
FORMAT = "{{range .RepoDigests}}{{println .}}{{end}}"


@pytest.fixture
def pushed(monkeypatch, tmp_path):
    """The build's registry of project demo on the stand-in, with the
    securelock and the trustedzone pushed to it; build.config over a
    .config.json of its own."""
    cfg = Config(tmp_path / ".config.json")
    cfg.write("PROJECT_NAME", "demo")
    monkeypatch.setattr(build, "config", cfg)
    docker = DockerStandIn(images=[build.SECURELOCK_BUILT]).install(monkeypatch)
    registry = LocalRegistry.for_build("demo")
    registry.start()
    build.push(build.SECURELOCK_BUILT, registry, "etny-securelock")
    docker.images[TRUSTEDZONE_REF] = "sha256:" + "77" * 32
    build.push(TRUSTEDZONE_REF, registry, "etny-trustedzone")
    docker.log.clear()
    yield registry, docker, cfg
    registry.stop()
    docker.close()


def test_the_build_records_the_pushed_digest_and_the_signed_mrenclave(pushed):
    registry, docker, cfg = pushed
    assert build.record_securelock_image(registry) is True
    assert cfg.read("SECURELOCK_IMAGE_DIGEST") == docker.pushed[(registry.host, "etny-securelock")]
    assert cfg.read("MRENCLAVE_SECURELOCK_SIGNED") == SIGNED
    assert docker.log == [
        ["inspect", f"{registry.host}/etny-securelock", "--format", FORMAT],
        ["rm", "-f", "ecld-build-demo-read"],
        ["run", "--rm", "--name", "ecld-build-demo-read", "--entrypoint", "cat", "etny-securelock:latest",
         "/signed_mrenclave.txt"]]
    assert Config(cfg.file_path).load()["SECURELOCK_IMAGE_DIGEST"] == cfg.read("SECURELOCK_IMAGE_DIGEST")


def test_the_digest_is_the_build_registry_s_among_several(pushed, monkeypatch):
    registry, docker, cfg = pushed
    inspect = docker._inspect
    monkeypatch.setattr(docker, "_inspect", lambda args: (
        f"registry.example/team/etny-securelock@sha256:{'ff' * 32}\n" + inspect(args)))
    build.record_securelock_image(registry)
    assert cfg.read("SECURELOCK_IMAGE_DIGEST") == docker.pushed[(registry.host, "etny-securelock")]


def test_a_push_docker_records_no_digest_of_fails_the_build(pushed, capsys):
    registry, docker, cfg = pushed
    docker.pushed.clear()
    with pytest.raises(SystemExit) as exit_:
        build.record_securelock_image(registry)
    assert exit_.value.code == 1
    assert (f"ERROR: docker records no digest of {registry.host}/etny-securelock after the push"
            in capsys.readouterr().out)
    assert cfg.read("SECURELOCK_IMAGE_DIGEST") is None
    assert cfg.read("MRENCLAVE_SECURELOCK_SIGNED") is None


def test_an_image_without_a_signed_mrenclave_fails_the_build(pushed, capsys):
    registry, docker, cfg = pushed
    docker.signed = "cat: can't open '/signed_mrenclave.txt': No such file or directory"
    with pytest.raises(SystemExit) as exit_:
        build.record_securelock_image(registry)
    assert exit_.value.code == 1
    assert "ERROR: the securelock image holds no signed MRENCLAVE in /signed_mrenclave.txt" in capsys.readouterr().out
    assert cfg.read("SECURELOCK_IMAGE_DIGEST") is None


def test_the_build_records_the_trustedzone_it_pushed_into_the_tree(pushed):
    """The tag pulled, the digest of the manifest pushed to the build's
    registry, and the image's /signed_mrenclave.txt."""
    registry, docker, cfg = pushed
    docker.signed = SIGNED.upper()
    assert build.record_trustedzone_image(TRUSTEDZONE_REF, registry) is True
    assert cfg.read("TRUSTEDZONE_IMAGE_REF") == TRUSTEDZONE_REF
    assert cfg.read("TRUSTEDZONE_IMAGE_DIGEST") == docker.pushed[(registry.host, "etny-trustedzone")]
    assert cfg.read("MRENCLAVE_TRUSTEDZONE_SIGNED") == SIGNED.upper()
    assert docker.log == [
        ["inspect", f"{registry.host}/etny-trustedzone", "--format", FORMAT],
        ["rm", "-f", "ecld-build-demo-read"],
        ["run", "--rm", "--name", "ecld-build-demo-read", "--entrypoint", "cat", TRUSTEDZONE_REF,
         "/signed_mrenclave.txt"]]


def test_a_trustedzone_without_a_signed_mrenclave_fails_the_build(pushed, capsys):
    registry, docker, cfg = pushed
    docker.signed = ""
    with pytest.raises(SystemExit):
        build.record_trustedzone_image(TRUSTEDZONE_REF, registry)
    assert "ERROR: the trustedzone image holds no signed MRENCLAVE" in capsys.readouterr().out
    assert cfg.read("TRUSTEDZONE_IMAGE_DIGEST") is None


def _config(monkeypatch, tmp_path):
    cfg = Config(tmp_path / ".config.json")
    monkeypatch.setattr(build, "config", cfg)
    return cfg


def test_the_build_records_its_network_template_and_state_registry(monkeypatch, tmp_path):
    cfg = _config(monkeypatch, tmp_path)
    build.record_build("BLOXBERG_TESTNET", "Pynithy", {"enabled": True, "contract_address": "0x" + "37" * 20})
    assert [cfg.read(key) for key in ("BUILD_NETWORK", "BUILD_TEMPLATE", "BUILD_STATE_REGISTRY")] == [
        "BLOXBERG_TESTNET", "Pynithy", "0x" + "37" * 20]
    build.record_build("BLOXBERG_TESTNET", "Pynithy", {"enabled": False, "contract_address": "0x" + "37" * 20})
    assert cfg.read("BUILD_STATE_REGISTRY") == ""
    assert set(build.BUILD_RECORD) >= {"BUILD_NETWORK", "BUILD_TEMPLATE", "BUILD_STATE_REGISTRY",
                                       "TRUSTEDZONE_IMAGE_DIGEST", "MRENCLAVE_TRUSTEDZONE_SIGNED", "LAS_IMAGE_DIGEST"}


STATE_REGISTRY = "0x375C4812Da3E13eE62F09bf3B12AB6067DbD238e"


@pytest.mark.parametrize("configured, refused", [
    ("", False), (STATE_REGISTRY, False), (STATE_REGISTRY.lower(), False),
    ("0x" + "11" * 20, True), ("oops", True)])
def test_saved_state_is_built_with_the_state_registry_of_the_network_s_pox_alone(monkeypatch, tmp_path, capsys,
                                                                                configured, refused):
    cfg = _config(monkeypatch, tmp_path)
    cfg.write("BLOCKCHAIN_NETWORK", "BLOXBERG_TESTNET")
    cfg.write_esr({"enabled": True, "contract_address": configured})
    if refused:
        with pytest.raises(SystemExit):
            build.validate_esr_config()
        assert "ERROR: ESR is enabled" in capsys.readouterr().out
    else:
        assert build.validate_esr_config()["contract_address"] == STATE_REGISTRY
        assert cfg.read_esr()["contract_address"] == STATE_REGISTRY
