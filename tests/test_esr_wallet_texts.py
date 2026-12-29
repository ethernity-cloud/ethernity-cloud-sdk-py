"""What the SDK says of an enclave's wallet: the securelock of a build that
signs its own certificate logs beside the wallet's address that the state it
signs is disposable and the wallet holds no tokens
(esr_wallet.INSECURE_IDENTITY_WARNING), and ecld-publish says of a changed
address that the previous one was the previous enclave identity's and that
an enclave's wallet holds no tokens (pynithy publish
_capture_esr_wallet_address). No chain."""
from tests.f_session_support import load_modules
from tests.test_publish_build_gate import _publish_module

FIRST = ("[TESTNET-INSECURE] This network runs the enclave on SGX but WITHOUT attestation, so the ESR wallet's "
         "keypair — though generated inside the enclave — is reproducible by anyone who rebuilds the image (its "
         "derivation input, MR_ENCLAVE, is public and nothing verifies the enclave).")
LAST = "Treat the state this wallet signs as disposable; the wallet holds no tokens and is funded by nobody."


def test_the_warning_of_a_build_that_signs_its_own_certificate_says_the_wallet_holds_no_tokens(monkeypatch):
    assert load_modules(monkeypatch)["esr_wallet"].INSECURE_IDENTITY_WARNING == f"{FIRST} {LAST}"


def test_a_changed_address_is_said_to_be_the_previous_identity_s_and_no_enclave_s_wallet_holds_tokens(
        monkeypatch, tmp_path, capsys):
    old, new = "0x" + "11" * 20, "0x" + "22" * 20
    publish = _publish_module(monkeypatch, tmp_path, ESR={"enabled": True, "wallet_address": old})
    assert publish._capture_esr_wallet_address(f"ESR_WALLET_ADDRESS: {new}") == new
    lines = capsys.readouterr().out.splitlines()
    assert lines[:2] == [
        f"\t⚠  ESR wallet address changed: {old} -> {new}",
        "\t   The previous address was the previous enclave identity's; an enclave's wallet holds no tokens and is "
        "funded by nobody."]
    assert publish.config.read_esr()["wallet_address"] == new
