"""An image's suite-2 key set (securelock src suite2_key_set.py) against
pox-smart-contract-litvm spec/key-set.json at SOURCE_COMMIT (read by
tests/litvm_checkout.suite2_spec): the value, its SHA-256, the record's name
and the harvest's line of each image of the vectors; the readers' checks K1
to K7 of every case on the attested road and K1 to K5 on the -unsafe road;
the -unsafe images' values read on the attested road; the reading of every
harvest output."""
import hashlib
import importlib
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.litvm_checkout import suite2_spec

SRC = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py/commands/pynithy/build/securelock/src"


def unhex(text):
    return bytes.fromhex(text[2:] if text.startswith("0x") else text)


@pytest.fixture(scope="module")
def s():
    key_set = suite2_spec("key-set.json")
    sys.path.insert(0, str(SRC))
    try:
        sys.modules.pop("suite2_key_set", None)
        module = importlib.import_module("suite2_key_set")
    finally:
        sys.path.remove(str(SRC))
    return SimpleNamespace(file=key_set, v=key_set["vectors"], ks=module)


def value_of(s, case):
    """A case's value: given, named by valueIs, or none (valueIs null)."""
    if case.get("value") is not None:
        return unhex(case["value"])
    if case.get("valueIs"):
        image = case["valueIs"].split(".")[1]
        return unhex(s.v["images"][image]["value"])
    return b""


def recorded(case):
    """The key store's answer at the record's name: (version, key)."""
    return case["record"]["version"], unhex(case["record"]["key"])


IMAGES = ["securelock", "trustedzone", "anotherTrustedzone", "unsafeTrustedzone", "unsafeSecurelock"]


@pytest.mark.parametrize("image", IMAGES)
def test_each_image_s_value_record_name_and_harvest_line(s, image):
    ks = s.ks
    entry = s.v["images"][image]
    key = unhex(entry["publicKey"])
    version = entry.get("keyVersion", entry["record"]["version"])
    value = ks.build_value(key, version)
    assert value == unhex(entry["value"]) and len(value) == entry["valueBytes"] == ks.VALUE_BYTES
    assert hashlib.sha256(value).digest() == unhex(entry["valueSha256"])
    assert ks.public_key(value) == key and ks.key_version(value) == version
    assert ks.harvest_line(key) == entry["harvestLine"]
    if "recordName" in entry:
        assert ks.record_name(entry["session"]) == entry["recordName"]
        assert unhex(entry["record"]["key"]) == hashlib.sha256(value).digest()
    assert ks.value_refusal(value) is None


def test_the_value_s_layout_and_bound_are_the_file_s(s):
    ks = s.ks
    layout = s.file["value"]["layout"]
    assert [(f["offset"], f["bytes"]) for f in layout] == [(0, 4), (4, 1), (5, 1), (6, 4), (10, 2), (12, 1665)]
    assert s.file["value"]["bytes"] == ks.VALUE_BYTES == 1677
    assert s.file["harvest"]["whys"] == [ks.HARVEST_NONE, ks.HARVEST_FORM, ks.HARVEST_TWO_KEYS]
    assert [c["check"] for c in s.file["readers"]["checks"]] == ["K1", "K2", "K3", "K4", "K5", "K6", "K7"]


def test_every_reader_case_of_the_attested_road(s):
    ks = s.ks
    for case in s.v["readers"]["cases"]:
        asked = []

        def read_record(name, case=case):
            asked.append(name)
            return recorded(case)

        value = value_of(s, case)
        assert len(value) == case["valueBytes"], case["name"]
        assert ks.attested_refusal(value, case["session"], read_record) == case["expected"], case["name"]
        if case["expected"] in (None, "K7a", "K7b"):
            assert asked == [case["session"] + "/keyset/2"], case["name"]
        else:
            assert asked == [], case["name"]


def test_every_reader_case_of_the_unsafe_road(s):
    ks = s.ks
    for case in s.v["unsafe"]["readers"]["cases"]:
        value = value_of(s, case)
        assert len(value) == case["valueBytes"], case["name"]
        assert ks.value_refusal(value) == case["expected"], case["name"]


def test_the_unsafe_images_values_read_on_the_attested_road_have_no_record(s):
    ks = s.ks
    for case in s.v["unsafe"]["attested"]["cases"]:
        assert ks.record_name(case["session"]) == case["recordName"]
        found = ks.attested_refusal(value_of(s, case), case["session"], lambda name, case=case: recorded(case))
        assert found == case["expected"], case["name"]


@pytest.mark.parametrize("group", ["harvest", "unsafe"])
def test_every_harvest_output_reads_as_the_file_states(s, group):
    ks = s.ks
    cases = s.v["harvest"]["cases"] if group == "harvest" else s.v["unsafe"]["harvest"]["cases"]
    for case in cases:
        assert ks.read_harvest(case["output"]) == (case["expected"]["key"], case["expected"]["why"]), case["name"]


def test_the_road_of_each_network_type_and_trustedzone_name(s):
    for case in s.v["unsafe"]["road"]["cases"]:
        expected = case["expected"]
        if "road" in expected:
            assert s.ks.road_of(case["networkType"], case["trustedzone"]) == expected["road"], case["name"]
        else:
            with pytest.raises(ValueError) as refused:
                s.ks.road_of(case["networkType"], case["trustedzone"])
            assert str(refused.value) == expected["refused"], case["name"]


def test_a_runner_s_or_an_sdk_s_outcome_for_the_two_images(s):
    """readers.runner: suite 2 sealed to the trustedzone value's key at its
    keyVersion where both values pass, else refused with each value's
    first failing check (runner.cases on the attested road, unsafe.runner
    on the -unsafe road)."""
    ks = s.ks
    for road, cases in (("attested", s.v["runner"]["cases"]), ("unsafe", s.v["unsafe"]["runner"]["cases"])):
        for case in cases:
            whys = {}
            for image in ("securelock", "trustedzone"):
                value = value_of(s, case[image])
                if road == "unsafe":
                    whys[image] = ks.value_refusal(value)
                else:
                    whys[image] = ks.attested_refusal(value, case[image]["session"],
                                                      lambda name, c=case[image]: recorded(c))
            expected = case["expected"]
            if expected.get("refused"):
                assert whys == {"securelock": expected["securelock"], "trustedzone": expected["trustedzone"]}, case["name"]
            else:
                tz_value = value_of(s, case["trustedzone"])
                assert whys == {"securelock": None, "trustedzone": None}, case["name"]
                assert ks.public_key(tz_value) == unhex(expected["key"]) and ks.key_version(tz_value) == expected["keyVersion"]


@pytest.mark.parametrize("session,why", [("a" * 247, None), ("a" * 248, "K6"), ("", "K6"), ("a/b", "K6"),
                                         ("é" * 123, None), ("é" * 124, "K6")])
def test_a_session_name_gets_a_record_at_1_to_247_bytes_without_a_slash(s, session, why):
    assert s.ks.session_refusal(session) == why


def test_a_key_outside_its_size_fails_k4(s):
    key = unhex(s.v["images"]["trustedzone"]["publicKey"])
    assert s.ks.key_refusal(key) is None
    assert s.ks.key_refusal(key[:-1]) == "K4" and s.ks.key_refusal(key + b"\x00") == "K4"
