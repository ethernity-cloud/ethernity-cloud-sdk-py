"""ecld-build records the securelock it pushed in .config.json, for the
publish to check its tree against: SECURELOCK_IMAGE_DIGEST, the digest of
the pushed manifest, and MRENCLAVE_SECURELOCK_SIGNED, the image's
/signed_mrenclave.txt. No docker: the command runner is replaced."""
import pytest

from ethernity_cloud_sdk_py.commands.config import Config
from ethernity_cloud_sdk_py.commands.pynithy import build

DIGEST = "sha256:" + "ab" * 32
SIGNED = "81a7f8e8" + "0" * 56


def _build(monkeypatch, tmp_path, outputs):
    """build.config over a .config.json of its own, and get_command_output
    answering each command with the output of the first key it contains."""
    cfg = Config(tmp_path / ".config.json")
    monkeypatch.setattr(build, "config", cfg)
    commands = []

    def run(command):
        commands.append(command)
        return next((out for key, out in outputs.items() if key in command), None)

    monkeypatch.setattr(build, "get_command_output", run)
    return cfg, commands


def test_the_build_records_the_pushed_digest_and_the_signed_mrenclave(monkeypatch, tmp_path):
    cfg, commands = _build(monkeypatch, tmp_path, {
        "docker inspect": f"localhost:5000/etny-securelock@{DIGEST}\n",
        "signed_mrenclave": f"{SIGNED}\n"})
    assert build.record_securelock_image() is True
    assert cfg.read("SECURELOCK_IMAGE_DIGEST") == DIGEST
    assert cfg.read("MRENCLAVE_SECURELOCK_SIGNED") == SIGNED
    assert commands == [
        'docker inspect localhost:5000/etny-securelock --format "{{range .RepoDigests}}{{println .}}{{end}}"',
        "docker run --rm --entrypoint cat etny-securelock:latest /signed_mrenclave.txt"]
    assert Config(tmp_path / ".config.json").load()["SECURELOCK_IMAGE_DIGEST"] == DIGEST


def test_the_digest_is_the_local_registrys_among_several(monkeypatch, tmp_path):
    cfg, _ = _build(monkeypatch, tmp_path, {
        "docker inspect": f"registry.example/team/etny-securelock@sha256:{'ff' * 32}\nlocalhost:5000/etny-securelock@{DIGEST}\n",
        "signed_mrenclave": SIGNED})
    build.record_securelock_image()
    assert cfg.read("SECURELOCK_IMAGE_DIGEST") == DIGEST


def test_a_push_docker_records_no_digest_of_fails_the_build(monkeypatch, tmp_path, capsys):
    cfg, _ = _build(monkeypatch, tmp_path, {"docker inspect": "", "signed_mrenclave": SIGNED})
    with pytest.raises(SystemExit) as exit_:
        build.record_securelock_image()
    assert exit_.value.code == 1
    assert "ERROR: docker records no digest of localhost:5000/etny-securelock after the push" in capsys.readouterr().out
    assert cfg.read("SECURELOCK_IMAGE_DIGEST") is None
    assert cfg.read("MRENCLAVE_SECURELOCK_SIGNED") is None


def test_an_image_without_a_signed_mrenclave_fails_the_build(monkeypatch, tmp_path, capsys):
    cfg, _ = _build(monkeypatch, tmp_path, {
        "docker inspect": f"localhost:5000/etny-securelock@{DIGEST}\n",
        "signed_mrenclave": "cat: can't open '/signed_mrenclave.txt': No such file or directory"})
    with pytest.raises(SystemExit) as exit_:
        build.record_securelock_image()
    assert exit_.value.code == 1
    assert "ERROR: the securelock image holds no signed MRENCLAVE in /signed_mrenclave.txt" in capsys.readouterr().out
    assert cfg.read("SECURELOCK_IMAGE_DIGEST") is None


TRUSTEDZONE_REF = ("registry.ethernity.cloud:443/debuggingdelight/ethernity-cloud-sdk-registry/"
                   "etny-pynithy-testnet-pox20/trustedzone:bloxberg_testnet_pox20")


def test_the_build_records_the_trustedzone_it_pushed_into_the_tree(monkeypatch, tmp_path):
    """The tag pulled, the digest of the manifest pushed to the local
    registry, and the image's /signed_mrenclave.txt."""
    cfg, commands = _build(monkeypatch, tmp_path, {
        "docker inspect": f"localhost:5000/etny-trustedzone@{DIGEST}\n",
        "signed_mrenclave": f"{SIGNED.upper()}\n"})
    assert build.record_trustedzone_image(TRUSTEDZONE_REF) is True
    assert cfg.read("TRUSTEDZONE_IMAGE_REF") == TRUSTEDZONE_REF
    assert cfg.read("TRUSTEDZONE_IMAGE_DIGEST") == DIGEST
    assert cfg.read("MRENCLAVE_TRUSTEDZONE_SIGNED") == SIGNED.upper()
    assert commands == [
        'docker inspect localhost:5000/etny-trustedzone --format "{{range .RepoDigests}}{{println .}}{{end}}"',
        f"docker run --rm --entrypoint cat {TRUSTEDZONE_REF} /signed_mrenclave.txt"]


def test_a_trustedzone_without_a_signed_mrenclave_fails_the_build(monkeypatch, tmp_path, capsys):
    cfg, _ = _build(monkeypatch, tmp_path, {
        "docker inspect": f"localhost:5000/etny-trustedzone@{DIGEST}\n", "signed_mrenclave": ""})
    with pytest.raises(SystemExit):
        build.record_trustedzone_image(TRUSTEDZONE_REF)
    assert "ERROR: the trustedzone image holds no signed MRENCLAVE" in capsys.readouterr().out
    assert cfg.read("TRUSTEDZONE_IMAGE_DIGEST") is None


def test_the_build_records_its_network_template_and_state_registry(monkeypatch, tmp_path):
    cfg, _ = _build(monkeypatch, tmp_path, {})
    build.record_build("BLOXBERG_TESTNET", "Pynithy", {"enabled": True, "contract_address": "0x" + "37" * 20})
    assert [cfg.read(key) for key in ("BUILD_NETWORK", "BUILD_TEMPLATE", "BUILD_STATE_REGISTRY")] == [
        "BLOXBERG_TESTNET", "Pynithy", "0x" + "37" * 20]
    build.record_build("BLOXBERG_TESTNET", "Pynithy", {"enabled": False, "contract_address": "0x" + "37" * 20})
    assert cfg.read("BUILD_STATE_REGISTRY") == ""
    assert set(build.BUILD_RECORD) >= {"BUILD_NETWORK", "BUILD_TEMPLATE", "BUILD_STATE_REGISTRY",
                                       "TRUSTEDZONE_IMAGE_DIGEST", "MRENCLAVE_TRUSTEDZONE_SIGNED"}


STATE_REGISTRY = "0x375C4812Da3E13eE62F09bf3B12AB6067DbD238e"


@pytest.mark.parametrize("configured, refused", [
    ("", False), (STATE_REGISTRY, False), (STATE_REGISTRY.lower(), False),
    ("0x" + "11" * 20, True), ("oops", True)])
def test_saved_state_is_built_with_the_state_registry_of_the_network_s_pox_alone(monkeypatch, tmp_path, capsys,
                                                                                configured, refused):
    cfg, _ = _build(monkeypatch, tmp_path, {})
    cfg.write("BLOCKCHAIN_NETWORK", "BLOXBERG_TESTNET")
    cfg.write_esr({"enabled": True, "contract_address": configured})
    if refused:
        with pytest.raises(SystemExit):
            build.validate_esr_config()
        assert "ERROR: ESR is enabled" in capsys.readouterr().out
    else:
        assert build.validate_esr_config()["contract_address"] == STATE_REGISTRY
        assert cfg.read_esr()["contract_address"] == STATE_REGISTRY
