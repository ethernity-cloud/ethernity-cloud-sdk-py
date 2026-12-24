"""ecld-info's registrations on ECImageRegistryV4 (pox-smart-contract-litvm
ECImageRegistryV4.sol at 33153c03): the securelock looked up under the name
the publish registers it by (<project>-unsafe on an -unsafe network), --name
before the configured hash, --ipfs before both; the trustedzone under
TRUSTED_ZONE_IMAGE; then the image's details, its session and its suite-2
key set. An image is published where it is certified with its key set and,
on a network that is not -unsafe, its session; the lines are
`published: yes|no   certified: yes|no   key set: yes|no` and
`session: <name or none>`, the JSON members published, certified, key_set
and session; a name with no certified image is answered `no certified image
of '<name>' on this network`. The registry is stood in."""
import json
from types import SimpleNamespace

import pytest

from ethernity_cloud_sdk_py.commands import info

OWNER = "0x" + "77" * 20
SESSION = "demo_SECURELOCK_V3_testnet_1"
TZ = "etny-pynithy-testnet-pox20"
TZ_HASH = "QmTrustedzone" + "t" * 33


class _V4:
    """An image registry holding `images` (hash: record) and, by name, the
    newest certified image of each name of `newest` (securelocks) and
    `trustedzones`; each call is recorded as (function, arguments)."""

    def __init__(self, images, newest=None, trustedzones=None):
        self.images = images
        self.newest = newest or {}
        self.trustedzones = trustedzones or {}
        self.calls = []
        names = ("imageDetails", "trustedZoneImageDetails", "getLatestImageVersionPublicKey",
                 "getLatestTrustedZoneImageCertPublicKey", "getImageSession", "getTrustedZoneImageSession",
                 "imageKeySet", "trustedZoneImageKeySet")
        self.functions = SimpleNamespace(**{name: self._function(name) for name in names})

    def _function(self, name):
        def bound(*arguments):
            self.calls.append((name, arguments))
            return SimpleNamespace(call=lambda: self._answer(name, *arguments))
        return bound

    def _answer(self, name, *arguments):
        if name.startswith("getLatest"):
            table = self.trustedzones if "TrustedZone" in name else self.newest
            if arguments[0] not in table or arguments[1] != "v3":
                raise ValueError("execution reverted: Image not found")
            return [table[arguments[0]], "certificate", "QmCompose"]
        record = self.images[arguments[0]]
        if name.endswith("Details"):
            return [OWNER, arguments[0], "v3", record.get("session", ""), 0, OWNER, False, False,
                    "-----BEGIN CERTIFICATE-----" if record.get("certified", True) else "", "QmCompose",
                    record.get("name", "demo")]
        if name.endswith("Session"):
            return record.get("session", "")
        return b"ECKS" if record.get("key_set", True) else b""


def _image(**fields):
    return {"session": SESSION, **fields}


def _info(monkeypatch, tmp_path, capsys, reg, argv=(), config=None):
    """ecld-info's main over `reg` in a project whose .config.json holds
    `config`; answers its exit code and its output."""
    stored = {"PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "DAPP_TYPE": "Pynithy",
              "TRUSTED_ZONE_IMAGE": TZ, **(config or {})}
    (tmp_path / ".config.json").write_text(json.dumps(stored), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ESR_NETWORK", raising=False)
    monkeypatch.setattr(info, "_w3", lambda rpc: SimpleNamespace(is_connected=lambda: True,
                                                                  eth=SimpleNamespace(block_number=7)))
    monkeypatch.setattr(info, "_reg_contract", lambda w3, details: reg)
    monkeypatch.setattr(info, "section_esr", lambda *arguments: {"note": "no ESR in this test"})
    code = info.main(list(argv))
    return code, capsys.readouterr().out


def _block(out, label):
    """The lines of `out`'s section `label`."""
    lines = out.splitlines()
    start = lines.index(label) + 1
    end = next((i for i in range(start, len(lines)) if not lines[i].startswith("  ")), len(lines))
    return lines[start:end]


@pytest.mark.parametrize("record, flags", [
    (_image(), ("yes", "yes", "yes")),
    (_image(key_set=False), ("no", "yes", "no")),
    (_image(session=""), ("no", "yes", "yes")),
    (_image(certified=False), ("no", "no", "yes")),
], ids=["certified with its key set and its session", "no key set", "no session", "no certificate"])
def test_a_securelock_is_published_where_certified_with_its_key_set_and_its_session(monkeypatch, tmp_path, capsys,
                                                                                    record, flags):
    reg = _V4({"QmDemo": record, TZ_HASH: _image(name=TZ)}, newest={"demo": "QmDemo"}, trustedzones={TZ: TZ_HASH})
    code, out = _info(monkeypatch, tmp_path, capsys, reg)
    assert code == 0
    lines = _block(out, "SECURELOCK")
    assert lines[0] == "  published:    %s   certified: %s   key set: %s" % flags
    assert lines[-1] == "  session:      %s" % (record["session"] or "none")
    assert "validated" not in out and "attestation" not in out
    assert ("getLatestImageVersionPublicKey", ("demo", "v3")) in reg.calls
    assert ("imageKeySet", ("QmDemo", 2)) in reg.calls and ("getImageSession", ("QmDemo",)) in reg.calls


def test_a_twin_s_securelock_without_a_session_is_published_under_project_unsafe(monkeypatch, tmp_path, capsys):
    reg = _V4({"QmUnsafe": _image(session="", name="demo-unsafe")}, newest={"demo-unsafe": "QmUnsafe"},
              trustedzones={TZ + "-unsafe": "QmTz"})
    reg.images["QmTz"] = _image(session="", name=TZ + "-unsafe")
    code, out = _info(monkeypatch, tmp_path, capsys, reg,
                      config={"BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET_UNSAFE", "TRUSTED_ZONE_IMAGE": TZ + "-unsafe"})
    assert code == 0
    assert _block(out, "SECURELOCK")[0] == "  published:    yes   certified: yes   key set: yes"
    assert _block(out, "SECURELOCK")[-1] == "  session:      none"
    assert ("getLatestImageVersionPublicKey", ("demo-unsafe", "v3")) in reg.calls
    assert "BLOXBERG_TESTNET_UNSAFE (testnet, chain 8995)" in out


def test_the_trustedzone_is_found_under_trusted_zone_image(monkeypatch, tmp_path, capsys):
    reg = _V4({TZ_HASH: _image(name=TZ, session="etny-pynithy-testnet-pox20-trustedzone-v3-0.0.0")},
              trustedzones={TZ: TZ_HASH})
    code, out = _info(monkeypatch, tmp_path, capsys, reg)
    assert code == 0
    assert ("getLatestTrustedZoneImageCertPublicKey", (TZ, "v3")) in reg.calls
    assert ("trustedZoneImageKeySet", (TZ_HASH, 2)) in reg.calls
    assert _block(out, "TRUSTEDZONE")[0] == "  published:    yes   certified: yes   key set: yes"
    assert "BLOXBERG_TESTNET (testnet_cas, chain 8995)" in out


def test_a_name_with_no_certified_image_is_answered_so(monkeypatch, tmp_path, capsys):
    code, out = _info(monkeypatch, tmp_path, capsys, _V4({}), argv=("securelock",))
    assert code == 0 and "note: no certified image of 'demo' on this network" in out
    code, out = _info(monkeypatch, tmp_path, capsys, _V4({}))
    assert _block(out, "SECURELOCK") == ["  not found     (no certified image of 'demo' on this network)"]
    assert _block(out, "TRUSTEDZONE") == [f"  not found     (no certified image of '{TZ}' on this network)"]


def test_name_stands_before_the_configured_hash_and_ipfs_before_both(monkeypatch, tmp_path, capsys):
    reg = _V4({"QmConfigured": _image(), "QmNamed": _image(name="other"), "QmGiven": _image()},
              newest={"other": "QmNamed", "demo": "QmConfigured"})
    config = {"IPFS_HASH": "QmConfigured"}
    _info(monkeypatch, tmp_path, capsys, reg, argv=("--name", "other"), config=config)
    assert ("imageDetails", ("QmNamed",)) in reg.calls and ("imageDetails", ("QmConfigured",)) not in reg.calls
    reg.calls.clear()
    _info(monkeypatch, tmp_path, capsys, reg, config=config)
    assert ("imageDetails", ("QmConfigured",)) in reg.calls
    assert not [call for call in reg.calls if call[0] == "getLatestImageVersionPublicKey"]
    reg.calls.clear()
    _info(monkeypatch, tmp_path, capsys, reg, argv=("--ipfs", "QmGiven", "--name", "other"), config=config)
    assert ("imageDetails", ("QmGiven",)) in reg.calls and ("imageDetails", ("QmNamed",)) not in reg.calls


def test_json_holds_published_certified_key_set_and_session_and_no_validated(monkeypatch, tmp_path, capsys):
    reg = _V4({"QmDemo": _image(key_set=False)}, newest={"demo": "QmDemo"})
    code, out = _info(monkeypatch, tmp_path, capsys, reg, argv=("--json",))
    securelock = json.loads(out)["securelock"]
    assert code == 0
    assert {key: securelock[key] for key in ("published", "certified", "key_set", "session")} == {
        "published": False, "certified": True, "key_set": False, "session": SESSION}
    assert "validated" not in securelock
