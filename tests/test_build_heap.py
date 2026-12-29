"""What ecld-build says of the securelock's heap (commands/pynithy/build.py
heap_file_sizes, heap_line): the largest payload and input, taken equal,
the heap holds beside a reserve of 256 MiB with both files' bytes and both
their texts, as texts of one-byte and of four-byte characters; nothing
printed where the second figure is the rules' fileMaxBytes or more, one line
where the first is and the second is not, and a WARNING line where the first
is below it; the build goes on in every case. fileMaxBytes is held to the
sentence of pox-smart-contract-litvm spec verdict-word.json
memberRecords.sizeLimit. No docker."""
import json

import pytest

from ethernity_cloud_sdk_py.commands.config import Config
from ethernity_cloud_sdk_py.commands.pynithy import build
from tests.litvm_checkout import suite2_spec

FIGURES = {
    "256M": (0, 0),
    "512M": (67_108_864, 26_843_545),
    "1G": (201_326_592, 80_530_636),
    "2G": (469_762_048, 187_904_819),
}


def test_file_max_bytes_is_the_rules_figure_where_the_parameter_set_names_none():
    sentence = json.dumps(suite2_spec("verdict-word.json")["memberRecords"]["sizeLimit"])
    assert f"{build.FILE_MAX_BYTES:,} at the first set and where there is none" in sentence
    assert build.HEAP_RESERVE_BYTES == 268_435_456


@pytest.mark.parametrize("memory", sorted(FIGURES))
def test_the_heap_holds_files_of_its_free_part_over_four_and_over_ten(memory):
    assert build.heap_file_sizes(memory) == FIGURES[memory]


def test_a_heap_below_the_bound_in_one_byte_characters_is_a_warning_naming_both_figures():
    assert build.heap_line("256M") == (
        "WARNING: the securelock's heap of 256M holds a payload and an input of 0 bytes (0.0 MiB) each as text of "
        "one-byte characters, and of 0 bytes (0.0 MiB) each as text of four-byte characters, below the 104,857,600 "
        "bytes a file of an order may hold: an order with larger files ends with no result.")
    assert build.heap_line("512M") == (
        "WARNING: the securelock's heap of 512M holds a payload and an input of 67,108,864 bytes (64.0 MiB) each as "
        "text of one-byte characters, and of 26,843,545 bytes (25.6 MiB) each as text of four-byte characters, below "
        "the 104,857,600 bytes a file of an order may hold: an order with larger files ends with no result.")


def test_a_heap_that_holds_the_bound_in_one_byte_characters_alone_is_one_line_and_no_warning():
    assert build.heap_line("1G") == (
        "\t   The securelock's heap of 1G holds a payload and an input of 201,326,592 bytes (192.0 MiB) each as text "
        "of one-byte characters, and of 80,530,636 bytes (76.8 MiB) each as text of four-byte characters.")


def test_a_heap_that_holds_the_bound_in_four_byte_characters_says_nothing_and_a_setting_of_no_form_neither():
    assert build.heap_line("2G") is None and build.heap_line("1GB") is None and build.heap_line(None) is None


class _Stop(Exception):
    pass


def _stop(build_dir, held=False):
    raise _Stop


@pytest.mark.parametrize("memory, printed", [("256M", True), ("1G", True), ("2G", False)])
def test_ecld_build_prints_the_line_after_the_heap_and_goes_on(monkeypatch, tmp_path, capsys, memory, printed):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".config.json").write_text(json.dumps({
        "PROJECT_NAME": "demo", "BLOCKCHAIN_NETWORK": "BLOXBERG_TESTNET", "DAPP_TYPE": "Pynithy",
        "MEMORY_TO_ALLOCATE": memory}), encoding="utf-8")
    cfg = Config(tmp_path / ".config.json")
    cfg.load()
    monkeypatch.setattr(build, "config", cfg)
    monkeypatch.setattr(build, "get_docker_server_info", lambda: True)
    monkeypatch.setattr(build, "copy_backend_to_build_dir", _stop)
    with pytest.raises(_Stop):
        build.main()
    lines = capsys.readouterr().out.splitlines()
    at = lines.index(f"\t✔  The securelock's heap: {memory}")
    assert lines[at + 1:at + 2] == ([build.heap_line(memory)] if printed else [])
