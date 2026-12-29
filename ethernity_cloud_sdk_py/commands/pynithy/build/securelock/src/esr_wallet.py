"""The enclave's state wallet, derived from the enclave's identity key.

The enclave's Ethereum wallet is derived from the enclave's IDENTITY PRIVATE
KEY (the cert key), never from MR_ENCLAVE:

    eth_priv    = keccak256(DOMAIN_SEP || identity_priv_der)   # secp256k1 scalar
    eth_address = address(secp256k1(eth_priv))

The cert key is secp384r1 (P-384) and an Ethereum signature is secp256k1, so
the wallet's key is derived from the identity key rather than being it. The
wallet is held as the identity key is:

  * a CAS-attested network — identity key is the CAS-provisioned secret, so
    the wallet is enclave-only and stable across every node running this
    MRENCLAVE.
  * an -unsafe network — identity key is derived from MR_SIGNER/MR_ENCLAVE,
    both PUBLIC, so the wallet is public too. Functional testing only; the
    securelock logs INSECURE_IDENTITY_WARNING beside the address.

DOMAIN_SEP separates this key from every other use of the identity key; the
state's encryption key is derived under a separator of its own
(ecld_state.DOMAIN_SEP_STATE).

Nothing here serializes, logs or returns the private key. The value that
leaves the enclave is the ADDRESS, which the state's records name: the wallet
signs records and sends nothing.
"""

# The module's interface is the address and the warning;
# _derive_wallet_private_key serves derive_wallet_address and the state
# module's signer of records (ecld_state).
__all__ = [
    "DOMAIN_SEP",
    "derive_wallet_address",
    "INSECURE_IDENTITY_WARNING",
]

DOMAIN_SEP = b"ethernity-cloud/esr-wallet/v1"

# secp256k1 group order; a valid private scalar is in [1, N-1].
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _keccak256(data: bytes) -> bytes:
    """Keccak-256 (Ethereum's hash), not SHA3-256."""
    try:
        from Crypto.Hash import keccak  # pycryptodome

        h = keccak.new(digest_bits=256)
        h.update(data)
        return h.digest()
    except ImportError:
        from eth_hash.auto import keccak as eth_keccak  # web3 dependency

        return eth_keccak(data)


def _derive_wallet_private_key(identity_priv_der: bytes) -> bytes:
    """32-byte secp256k1 private key derived from the enclave identity key.

    Kept private to this module's callers; never log or transmit the result.
    """
    if not identity_priv_der:
        raise ValueError("empty enclave identity key; cannot derive ESR wallet")
    digest = _keccak256(DOMAIN_SEP + identity_priv_der)
    # A scalar of 0 or >= N is no key: the digest is hashed again until it
    # is one.
    while True:
        scalar = int.from_bytes(digest, "big")
        if 0 < scalar < _SECP256K1_N:
            return digest
        digest = _keccak256(DOMAIN_SEP + digest)


def derive_wallet_address(identity_priv_der: bytes) -> str:
    """Checksummed 0x address of the enclave's ESR wallet (safe to publish)."""
    priv = _derive_wallet_private_key(identity_priv_der)
    try:
        from eth_keys import keys

        return keys.PrivateKey(priv).public_key.to_checksum_address()
    except ImportError:
        # eth_account ships with the runner dependency chain and is always
        # present in the enclave image; use it when eth_keys is unavailable.
        from eth_account import Account

        return Account.from_key(priv).address


# What the securelock of a network whose enclaves no CAS attests (an -unsafe
# network) logs beside its wallet's address. The secrecy of the identity key
# is attestation's, not SGX's: both kinds of network run the same in-enclave
# generator (get_sgx_report.c) on SGX hardware, but where no CAS verifies the
# MRENCLAVE, anyone who rebuilds the image reproduces the key from its public
# derivation input. ecld-publish reads the marker [TESTNET-INSECURE] of it.
INSECURE_IDENTITY_WARNING = (
    "[TESTNET-INSECURE] This network runs the enclave on SGX but WITHOUT "
    "attestation, so the ESR wallet's keypair — though generated inside the "
    "enclave — is reproducible by anyone who rebuilds the image (its derivation "
    "input, MR_ENCLAVE, is public and nothing verifies the enclave). Treat the "
    "state this wallet signs as disposable; the wallet holds no tokens and is "
    "funded by nobody."
)
