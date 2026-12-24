"""The securelock's suite-2 key set at ecld-publish (pox-smart-contract-litvm
spec key-set.json harvest, registrant, members, readers; MATCHING-DESIGN.md
D303, D306, D308; PQC-MIGRATION-PLAN.md SD5, SD7).

The road of a network:
- attested: a network whose validator set is our CAS (it has a
  SessionRegistry). The publish registers no image of a session whose name
  gets no key-set record (1 to 247 bytes, no /), harvests once the members
  hold the session (wait_for_session), reads the harvest's key,
  waits for the members' record of the session's key set at
  <session>/keyset/2 in the key store of the network's ValidatorRegistry,
  builds the value at the record's version and writes it only where its
  SHA-256 is the record's key.
- unsafe: its -unsafe entry. The value is built at keyVersion 1 and no
  record is read.
Every other network (one that signs its own certificate and is not an
-unsafe entry) is refused: a self-signing image of an entry that is not
-unsafe gets no key set and no certificate (spec key-set.json
registrant.rule). On both roads the network type and the trustedzone's
name agree (spec key-set.json readers.unsafe), the harvest gives the key,
the key set is written, read back until its value is seen and held to the
readers' checks, and then the certificate is written.

The form, the checks and the harvest's reading are suite2_key_set.py of the
securelock's sources, which imports no KEM and runs here outside the
enclave.
"""

import hashlib
import importlib.util
import time
from pathlib import Path


def _securelock_key_set():
    path = Path(__file__).resolve().parent / "build" / "securelock" / "src" / "suite2_key_set.py"
    spec = importlib.util.spec_from_file_location("ecld_publish_suite2_key_set", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


KEY_SET = _securelock_key_set()
ROAD_ATTESTED = KEY_SET.ROAD_ATTESTED
ROAD_UNSAFE = KEY_SET.ROAD_UNSAFE
# How long the publish waits for the members' record of its session's key
# set after the harvest, and between two reads: session_registry.wait_visible's
# 180 s, every 5 s.
RECORD_WAIT_SECONDS = 180
RECORD_POLL_SECONDS = 5
# How long the publish waits, before the harvest, for the members to hold its
# session (wait_for_session), and how often it says so: the members' record
# of the session's key set stands only once a majority of them established the
# session's secrets.
SESSION_WAIT_SECONDS = 1800
SESSION_LINE_SECONDS = 60


class KeySetRefusal(Exception):
    """A step of the key set that stops the publish; str() is the reason."""


def road(blockchain_config, trustedzone_name):
    """ROAD_ATTESTED or ROAD_UNSAFE for `blockchain_config`'s network and the
    trustedzone image `trustedzone_name` it bundles. Raises KeySetRefusal
    for a network that is neither CAS-attested nor -unsafe, and where the
    network type and the name disagree."""
    if not (blockchain_config.is_unsafe or blockchain_config.cas_provisioned):
        raise KeySetRefusal(
            f"{blockchain_config.display_name} has no SessionRegistry and is not an -unsafe network: a securelock "
            f"of it would sign its own certificate, and such an image gets no key set and no certificate")
    try:
        return KEY_SET.road_of(blockchain_config.runner_network[1], trustedzone_name)
    except ValueError as refusal:
        raise KeySetRefusal(str(refusal)) from None


def session_refusal(road_, session):
    """On the attested road, why no image of the session `session` is
    registered (its name gets no key-set record, K6); None where it gets
    one, and on the -unsafe road."""
    if road_ != ROAD_ATTESTED or KEY_SET.session_refusal(session) is None:
        return None
    return (f"the session name {session!r} gets no key-set record (1 to 247 bytes and no /, "
            f"{KEY_SET.record_name(session)!r} at most 256 bytes): an image of it takes no order")


def holds_key_line(output):
    """Whether the harvest's output holds the SUITE2_KEY:0051: line of one
    key (KEY_SET.read_harvest gives a key)."""
    return KEY_SET.read_harvest(output or "")[0] is not None


def harvested_key(output):
    """The 1,665-byte suite-2 public key the harvest's output gives out
    (KEY_SET.read_harvest), its point and its ML-KEM part checked (K4).
    Raises KeySetRefusal where the output gives no key or one that fails."""
    key_hex, why = KEY_SET.read_harvest(output or "")
    if why == KEY_SET.HARVEST_NONE:
        raise KeySetRefusal("the enclave printed no SUITE2_KEY:0051: line: it holds no suite-2 key")
    if why is not None:
        raise KeySetRefusal(f"the enclave's SUITE2_KEY:0051: line gives no key ({why})")
    key = bytes.fromhex(key_hex)
    if KEY_SET.key_refusal(key) is not None:
        raise KeySetRefusal("the enclave's suite-2 key fails K4 (its P-384 point or its ML-KEM-1024 part)")
    return key


def wait_for_record(read_record, session, sleep=time.sleep, now=time.monotonic):
    """The members' record (version, key) at the session's record name,
    read by read_record(name) every RECORD_POLL_SECONDS until it holds a
    version or RECORD_WAIT_SECONDS passed. Raises KeySetRefusal where none
    is recorded by then."""
    name = KEY_SET.record_name(session)
    deadline = now() + RECORD_WAIT_SECONDS
    while True:
        version, key = read_record(name)
        if version != 0:
            return version, key
        if now() >= deadline:
            raise KeySetRefusal(f"the members record no key set at {name!r} within {RECORD_WAIT_SECONDS} s: "
                                f"no key set and no certificate is written")
        sleep(RECORD_POLL_SECONDS)


def wait_for_session(read_record, session, sleep=time.sleep, now=time.monotonic, log=print):
    """Waits until the members hold `session`: their record of its key set,
    read by read_record(name) at the session's record name every
    RECORD_POLL_SECONDS, holds a version; a read that raises is no record
    yet. `log` is told every SESSION_LINE_SECONDS what is waited for. Raises
    KeySetRefusal once SESSION_WAIT_SECONDS passed with none."""
    name = KEY_SET.record_name(session)
    start = now()
    told = start
    while True:
        try:
            version, _ = read_record(name)
        except Exception:
            version = 0
        if version != 0:
            return
        if now() - start >= SESSION_WAIT_SECONDS:
            raise KeySetRefusal(f"the members recorded no key set of the session {session} within "
                                f"{SESSION_WAIT_SECONDS} s: they do not hold the session yet; publish again later, "
                                f"the publish goes on from there")
        if now() - told >= SESSION_LINE_SECONDS:
            told = now()
            log(f"\t   Waiting for the members to hold the session {session} (their record of its key set), "
                f"{round(told - start)} s of {SESSION_WAIT_SECONDS} s")
        sleep(RECORD_POLL_SECONDS)


def value_of(road_, key, record=None):
    """The value the publish writes: at the record's version on the attested
    road, where its SHA-256 is the record's key; at keyVersion 1 on the
    -unsafe road. Raises KeySetRefusal for a key that is not the members'."""
    if road_ == ROAD_UNSAFE:
        return KEY_SET.build_value(key, 1)
    version, digest = record
    value = KEY_SET.build_value(key, version)
    if hashlib.sha256(value).digest() != bytes(digest):
        raise KeySetRefusal(f"the enclave's suite-2 key is not the one the members recorded at version {version}: "
                            f"no key set and no certificate is written")
    return value


def read_back_refusal(road_, value, session, read_record):
    """The first of the readers' checks the image's key set as the registry
    holds it fails: K1 to K7 on the attested road, K1 to K5 on the -unsafe
    road; None where it passes (spec key-set.json readers)."""
    if road_ == ROAD_UNSAFE:
        return KEY_SET.value_refusal(value)
    return KEY_SET.attested_refusal(value, session, read_record)
