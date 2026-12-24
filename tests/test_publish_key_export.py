"""What ecld-publish writes to src/.env of the key: never a plain key. The
encrypted key of the wallet it resolved, as the configuration holds it once
the key is resolved, or no key line where the configuration holds none of
that wallet (ECLD_PRIVATE_KEY without ECLD_KEY_PASSWORD); a PRIVATE_KEY
line, and an ENC_PRIVATE_KEY line of another wallet, that stand are
removed; the publish asks only whether to export. Dummy keys alone; the
chain is stood in (the PoX check, the balance, the name's owner) and the
Pynithy publish replaced."""
import importlib
import json
import sys
import types

import pytest

KEY = "0x" + "11" * 32
OTHER_KEY = "0x" + "22" * 32


def _run(tmp_path, monkeypatch, answer, env, stored, env_file=None):
    """ecld-publish in a project in tmp_path whose .config.json holds
    `stored`, the environment holding `env`, every question answered
    `answer`; answers (src/.env's text or None, the questions asked)."""
    (tmp_path / "src").mkdir()
    if env_file is not None:
        (tmp_path / "src" / ".env").write_text(env_file, encoding="utf-8")
    cfg = {"PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "DAPP_TYPE": "Pynithy",
           "VERSION": 3, "TRUSTED_ZONE_IMAGE": "etny-pynithy-testnet-pox20", "IPFS_HASH": "", **stored}
    (tmp_path / ".config.json").write_text(json.dumps(cfg), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    for name in ("ECLD_PRIVATE_KEY", "ECLD_KEY_PASSWORD"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    for name in [m for m in sys.modules if m.startswith("ethernity_cloud_sdk_py.commands")]:
        monkeypatch.delitem(sys.modules, name)
    from ethernity_cloud_sdk_py.commands import pox_check
    from ethernity_cloud_sdk_py.commands.enums import BlockchainNetworks
    row = BlockchainNetworks.BLOXBERG_TESTNET
    monkeypatch.setattr(pox_check, "read_pox", lambda rpc_url, address, state: (
        "2.0", row.image_registry_contract_address, BlockchainNetworks.get_esr_contract_address(row.name)))
    publish = importlib.import_module("ethernity_cloud_sdk_py.commands.publish")
    monkeypatch.setattr(publish.image_registry, "maximum_fee", lambda: 15)
    monkeypatch.setattr(publish.image_registry, "check_balance", lambda: 1)
    monkeypatch.setattr(publish.image_registry, "check_image_permissions", lambda: "ok")
    fake = types.ModuleType("ethernity_cloud_sdk_py.commands.pynithy.publish")
    fake.main = lambda key: None
    monkeypatch.setitem(sys.modules, fake.__name__, fake)
    import ethernity_cloud_sdk_py.commands.pynithy as package
    monkeypatch.setattr(package, "publish", fake, raising=False)
    asked = []
    monkeypatch.setattr(publish, "prompt_options", lambda message, *a, **k: asked.append(message) or answer)
    try:
        publish.main()
    except SystemExit as ended:
        assert ended.code == 0
    path = tmp_path / "src" / ".env"
    return (path.read_text(encoding="utf-8") if path.exists() else None), asked


def _lines(text):
    return dict(line.split("=", 1) for line in text.splitlines() if "=" in line)


@pytest.fixture
def encrypted():
    from ethernity_cloud_sdk_py.commands.private_key import PrivateKeyManager
    return PrivateKeyManager("pw").encrypt_private_key(KEY)


@pytest.mark.parametrize("answer", ["y", "yes", "n"])
def test_whatever_the_answer_no_plain_key_is_written(tmp_path, monkeypatch, encrypted, answer):
    text, asked = _run(tmp_path, monkeypatch, answer, {"ECLD_KEY_PASSWORD": "pw"},
                       {"ENC_PRIVATE_KEY": encrypted, "WALLET_ADDRESS": "0x1"})
    assert len(asked) == 1 and "export the runtime variables" in asked[0]
    if answer == "n":
        assert text is None
        return
    assert KEY not in text and KEY[2:] not in text and "PRIVATE_KEY=" not in text.replace("ENC_PRIVATE_KEY=", "")
    assert _lines(text)["ENC_PRIVATE_KEY"] == encrypted


def test_on_the_environment_s_key_without_a_password_no_key_line_is_written(tmp_path, monkeypatch):
    text, _ = _run(tmp_path, monkeypatch, "y", {"ECLD_PRIVATE_KEY": KEY}, {})
    assert "ENC_PRIVATE_KEY" not in text and "PRIVATE_KEY" not in text and KEY[2:] not in text
    assert "ENC_PRIVATE_KEY=None" not in text


def test_on_the_environment_s_key_with_a_password_its_encrypted_key_is_written(tmp_path, monkeypatch):
    from ethernity_cloud_sdk_py.commands.private_key import PrivateKeyManager
    text, _ = _run(tmp_path, monkeypatch, "y", {"ECLD_PRIVATE_KEY": KEY, "ECLD_KEY_PASSWORD": "pw"}, {})
    stored = json.loads((tmp_path / ".config.json").read_text(encoding="utf-8"))["ENC_PRIVATE_KEY"]
    assert _lines(text)["ENC_PRIVATE_KEY"] == stored
    assert PrivateKeyManager("pw").decrypt_private_key(stored) == KEY and KEY[2:] not in text


def test_a_plain_key_line_and_another_wallet_s_encrypted_key_that_stand_are_removed(tmp_path, monkeypatch):
    from ethernity_cloud_sdk_py.commands.private_key import PrivateKeyManager
    earlier = PrivateKeyManager("old").encrypt_private_key(OTHER_KEY)
    text, _ = _run(tmp_path, monkeypatch, "y", {"ECLD_PRIVATE_KEY": KEY},
                   {"ENC_PRIVATE_KEY": earlier, "WALLET_ADDRESS": "0x2"},
                   env_file=f"PRIVATE_KEY={OTHER_KEY}\nENC_PRIVATE_KEY={earlier}\nIPFS_API=http://127.0.0.1:5001\n")
    assert OTHER_KEY not in text and earlier not in text and "PRIVATE_KEY" not in text
    assert _lines(text)["IPFS_API"] == "http://127.0.0.1:5001"
