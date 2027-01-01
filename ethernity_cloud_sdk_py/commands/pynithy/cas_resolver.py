"""Which CAS a CAS-attested network's enclaves are provisioned from.

On a CAS-attested testnet (one with a SessionRegistry configured -- the
bloxberg testnet) the securelock takes its certificate from an
ethernity-cas validator, so `ecld-publish` must name one in the compose it
ships (`SCONE_CAS_ADDR`) and dial one itself to harvest the public key. The
validators are enumerated from the ValidatorRegistry and their enclave
endpoints read from the CasKeyStore the registry names via `keyStore()` --
the same chain data the node's own resolver uses before every task, so a
node that rewrites `SCONE_CAS_ADDR` picks from the same set.

Only `/dns4`, `/dns6`, `/dns` and `/ip4` endpoints whose host and port are
of the form of an endpoint (endpoint_of: a host of letters, digits, dots and
dashes, 1 to 253 of them, and a port of decimal digits from 1 to 65535) are
used, and every other endpoint is passed over: one that is no UTF-8 text, an
`/ip6` one, whose host holds colons, and an `/onion3` one, which the SDK on a
developer's machine with no Tor proxy does not dial.
The CAS the publish dials is taken only after its REST port answered
`GET /validator/identity`. The CAS the shipped compose names is the first
active validator in registry order, unprobed: the node and the extraction
service resolve a CAS again before they run the compose, and a rerun of the
same publish renders the same compose while the validator set is unchanged.

Multiaddrs advertise the ENCLAVE port; the REST port follows the members'
rule for every enclave port (ethernity-cas cas_config.rs `rest_port_for`):
`rest = 8081 + (enclave - 18765)`, the container pair 18765/8081 shifted
alike (19785/9101, 19787/9103, ...), and none where that is below 1 or above
65535; an endpoint without one is passed over.

`ECLD_CAS_ADDR=host:port` overrides resolution, for a CAS that is not
published on chain (a local instance under test); a value of another form
than an endpoint's is refused (cas_override).
"""
import json
import os
import random
import re
import urllib.request

from web3 import Web3

REGISTRY_ABI = [
    {"name": "validatorCount", "type": "function", "stateMutability": "view",
     "inputs": [], "outputs": [{"type": "uint256"}]},
    {"name": "validatorSet", "type": "function", "stateMutability": "view",
     "inputs": [{"type": "uint256"}], "outputs": [{"type": "address"}]},
    {"name": "isValidator", "type": "function", "stateMutability": "view",
     "inputs": [{"type": "address"}], "outputs": [{"type": "bool"}]},
    {"name": "keyStore", "type": "function", "stateMutability": "view",
     "inputs": [], "outputs": [{"type": "address"}]},
]

# The contract's multiaddrsOf answers a string[], read here as a bytes[] (one
# encoding, one selector), whose elements _multiaddrs_of decodes one by one.
STORE_ABI = [
    {"name": "multiaddrsOf", "type": "function", "stateMutability": "view",
     "inputs": [{"type": "address"}], "outputs": [{"type": "bytes[]"}]},
]

# A member's container pair of ports: its enclave port and the REST port
# paired with it.
ENCLAVE_PORT = 18765
REST_PORT = 8081


# The form of a CAS endpoint's host and of its port.
HOST_FORM = re.compile(r"[A-Za-z0-9.-]{1,253}")
PORT_FORM = re.compile(r"[0-9]{1,5}")
# The variable that names a CAS of the developer's own, and the one line
# that refuses a value of it of another form than an endpoint's.
CAS_ADDR_SETTING = "ECLD_CAS_ADDR"
CAS_ADDR_REFUSED = ("ECLD_CAS_ADDR is not of the form host:port, a host of letters, digits, dots and dashes "
                    "(1 to 253 of them), a colon and a port of decimal digits from 1 to 65535: its value of "
                    "{n} characters is not used. Nothing was sent.")


def endpoint_of(host, port):
    """(host, the port as a number) where `host` and `port`, texts, are of
    the form of an endpoint (HOST_FORM, PORT_FORM, the port 1 to 65535);
    None otherwise."""
    if HOST_FORM.fullmatch(host) and PORT_FORM.fullmatch(port) and 1 <= int(port) <= 65535:
        return host, int(port)
    return None


def parse_multiaddr(ma):
    """`/dns4|dns6|dns|ip4/HOST/tcp/PORT` -> (host, port), its host and its
    port of the form of an endpoint (endpoint_of); anything else None, an
    `/ip6/` endpoint among them."""
    parts = [p for p in str(ma).split("/") if p != ""]
    if len(parts) != 4 or parts[2] != "tcp":
        return None
    if parts[0] not in ("dns4", "dns6", "dns", "ip4"):
        return None
    return endpoint_of(parts[1], parts[3])


def cas_override():
    """The value of ECLD_CAS_ADDR as it stands, None where it is not set or
    is empty; raises ValueError over CAS_ADDR_REFUSED, which names the
    variable, the form and the value's length alone, where it is not a host
    and a port of the form of an endpoint with a colon between them."""
    value = os.environ.get(CAS_ADDR_SETTING, "")
    if not value:
        return None
    host, colon, port = value.rpartition(":")
    if not colon or endpoint_of(host, port) is None:
        raise ValueError(CAS_ADDR_REFUSED.format(n=len(value)))
    return value


def rest_port_for(enclave_port):
    """The REST port paired with a published enclave port, or None where the
    offset leaves the port range."""
    rest = REST_PORT + (enclave_port - ENCLAVE_PORT)
    return rest if 1 <= rest <= 65535 else None


def identity_answers(host, rest_port, timeout):
    """Does the CAS REST port serve its identity? The address it reports is
    returned, or None when the endpoint did not answer."""
    url = f"http://{host}:{rest_port}/validator/identity"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            body = json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None
    return str(body.get("address", "")) or None


def _registry(provider_url, registry_address):
    """The ValidatorRegistry and the CasKeyStore it names, and its validator count."""
    # Bounded: a stalled RPC must fail the resolution, not hang the publish.
    w3 = Web3(Web3.HTTPProvider(provider_url, request_kwargs={"timeout": 30}))
    reg = w3.eth.contract(address=Web3.to_checksum_address(registry_address), abi=REGISTRY_ABI)
    total = reg.functions.validatorCount().call()
    store = w3.eth.contract(address=reg.functions.keyStore().call(), abi=STORE_ABI) if total else None
    return reg, store, total


def _multiaddrs_of(reg, store, index):
    """The multiaddrs validator `index` publishes, one that is no UTF-8 text
    passed over, or none when it is not an active validator."""
    v = reg.functions.validatorSet(index).call()
    if not reg.functions.isValidator(v).call():
        return []
    multiaddrs = []
    for ma in store.functions.multiaddrsOf(v).call():
        try:
            multiaddrs.append(bytes(ma).decode("utf-8"))
        except UnicodeDecodeError:
            continue
    return multiaddrs


def _endpoints_of(reg, store, index):
    """The usable endpoints of validator `index` as (host, ENCLAVE port), or
    none when it is not an active validator."""
    return [p for p in map(parse_multiaddr, _multiaddrs_of(reg, store, index)) if p is not None]


def resolve_cas(provider_url, registry_address, probe_timeout=10, start_at=None):
    """`host:port` (the ENCLAVE port) of the first active validator whose REST
    port answers, sweeping from a rotating offset so publishes spread across
    the set. None when no validator answered."""
    reg, store, total = _registry(provider_url, registry_address)
    if total == 0:
        return None
    offset = random.randrange(total) if start_at is None else start_at % total
    for step in range(total):
        for host, port in _endpoints_of(reg, store, (offset + step) % total):
            rest_port = rest_port_for(port)
            if rest_port is not None and identity_answers(host, rest_port, probe_timeout):
                return f"{host}:{port}"
    return None


def cas_address_for(provider_url, registry_address):
    """The CAS to provision against: `ECLD_CAS_ADDR` when set, else resolved
    from chain. Exits with the reason when neither yields one, since a compose
    without a reachable CAS cannot harvest a certificate."""
    override = cas_override()
    if override:
        return override
    if not registry_address:
        raise SystemExit("no ValidatorRegistry is known for this network and ECLD_CAS_ADDR is not set")
    resolved = resolve_cas(provider_url, registry_address)
    if not resolved:
        raise SystemExit(
            f"no CAS validator registered in {registry_address} answered on its REST port; "
            "set ECLD_CAS_ADDR=host:port to name one")
    return resolved


# The kinds of endpoint the shipped compose names a CAS by: the agent's compose
# takes a host name or an IPv4 address alone.
PUBLISHED_KINDS = ("dns4", "ip4")


def published_cas_address(provider_url, registry_address):
    """The CAS the shipped compose names: `ECLD_CAS_ADDR` when set, else
    `host:port` (the ENCLAVE port) of the first endpoint of a PUBLISHED_KINDS
    kind of the active validators in registry order, unprobed; an endpoint
    of another kind is passed over. Exits with the reason when neither
    yields one, naming the endpoints found."""
    override = cas_override()
    if override:
        return override
    if not registry_address:
        raise SystemExit("no ValidatorRegistry is known for this network and ECLD_CAS_ADDR is not set")
    reg, store, total = _registry(provider_url, registry_address)
    found = []
    for index in range(total):
        for multiaddr in _multiaddrs_of(reg, store, index):
            endpoint = parse_multiaddr(multiaddr)
            if endpoint is None:
                continue
            kind = [part for part in str(multiaddr).split("/") if part][0]
            if kind in PUBLISHED_KINDS:
                return f"{endpoint[0]}:{endpoint[1]}"
            found.append(f"/{kind}/{endpoint[0]}/tcp/{endpoint[1]}")
    raise SystemExit(f"no active validator in {registry_address} publishes a /dns4 or /ip4 endpoint "
                     f"(found {', '.join(found) if found else 'none'})")
