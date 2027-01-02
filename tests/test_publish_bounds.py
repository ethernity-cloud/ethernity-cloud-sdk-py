"""The sizes ecld-publish holds an image to before its first send
(commands/pynithy/publish_bounds.py), over the chain stand-in of
test_publish_build_gate.py and the SDK's own IPFSClient on a stand-in of an
IPFS API (_Api): the image tree's root states at most 2,147,483,648 bytes,
and the compose is one block of at most 17,409 bytes that holds at most 16,384
bytes of text. At a bound the publish sends what it sends of every image; one
byte above it, and for a compose of more than one block, it ends with status 1
and one sentence that names what was measured and the bound, no transaction
sent, nothing uploaded and no pin waited for. What a root states is read of
the answer to the only-hash add, and of files/stat for an upload of an earlier
publish. The members' figures, of the tree, the compose's content and its
block, are held to pox-smart-contract-litvm spec verdict-word.json
memberRecords.sizeLimit, and the tree's and the text's to the node agent's
where a checkout of it stands beside this repository. No docker, no chain, no
IPFS node."""
import hashlib
import json
import os
import re
from types import SimpleNamespace

import pytest
from requests.exceptions import ConnectionError

from ethernity_cloud_sdk_py.commands.pynithy import ipfs_client, publish_bounds
from ethernity_cloud_sdk_py.commands.spinner import Spinner
from tests.litvm_checkout import suite2_spec
from tests.test_build_pins import AGENT_COMMIT, _shown
from tests.test_publish_build_gate import (COMPOSE_CID, DIGEST, IMAGE_CID, KEY, NETWORK_IPFS, SIGNED, _Chain, _docker,
                                           _Kubo, _publish_module, _Registry, securelock_image)

TREE_MAX = publish_bounds.TREE_STATED_MAX_BYTES
# The sends of a publish on a CAS-attested network, in their order.
SENDS = ["registerImage", "register", "setImageKeySet", "setImageCert", "linkImage"]
API = "http://127.0.0.1:5001"
DIGITS = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


# ------------------------------------------------------------- an IPFS API

def _varint(value):
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes(out) + bytes([value])


def _field(number, data):
    """A length-delimited protobuf field."""
    return _varint(number << 3 | 2) + _varint(len(data)) + data


def _file_node(data, leaves=()):
    """The dag-pb block of a UnixFS file node: of the bytes `data`, or of
    `leaves`, (block, the content's size) of each."""
    links = b"".join(_field(2, _field(1, b"\x12\x20" + hashlib.sha256(block).digest()) + _field(2, b"")
                            + b"\x18" + _varint(len(block))) for block, _ in leaves)
    size = len(data) + sum(size for _, size in leaves)
    message = (b"\x08\x02" + (_field(2, data) if data else b"") + b"\x18" + _varint(size)
               + b"".join(b"\x20" + _varint(size) for _, size in leaves))
    return links + _field(1, message)


def _added(data, chunk=262_144, raw=False):
    """(the root's block, the bytes it states) of an add of `data` in chunks
    of `chunk` bytes, its leaves raw blocks where `raw`, else file nodes."""
    pieces = [data[at:at + chunk] for at in range(0, len(data), chunk)]
    leaves = [(piece if raw else _file_node(piece), len(piece)) for piece in pieces]
    if len(leaves) == 1:
        return leaves[0][0], len(leaves[0][0])
    root = _file_node(b"", leaves)
    return root, len(root) + sum(len(block) for block, _ in leaves)


def _cid_v0(block):
    value = int.from_bytes(b"\x12\x20" + hashlib.sha256(block).digest(), "big")
    text = ""
    while value:
        value, digit = divmod(value, 58)
        text = DIGITS[digit] + text
    return text


class _Answer:
    def __init__(self, status, *entries):
        self.status_code = status
        self.text = "".join(json.dumps(entry) + "\n" for entry in entries)

    def json(self):
        return json.loads(self.text)


class _Api:
    """An IPFS API in the place of requests.post: an add of one file, which
    it chunks by `chunk` into leaves that are raw blocks where `raw`, gives
    COMPOSE_CID, one of a directory IMAGE_CID, whose root states `tree`
    bytes. With `block` the add of one file states `block` bytes, whatever
    the file holds. `files/stat` answers what the newest add that was not
    only-hash gave, and nothing (a 500) with `stat` off; with `sizes` off no
    add states a size. `asked` lists the calls."""

    def __init__(self, tree, chunk=262_144, raw=False, stat=True, sizes=True, block=None):
        self.tree, self.chunk, self.raw, self.stat, self.sizes = tree, chunk, raw, stat, sizes
        self.block = block
        self.stored, self.asked = {}, []

    def post(self, url, data=None, files=None, headers=None, stream=None, timeout=None):
        call = url.removeprefix(f"{API}/api/v0/")
        self.asked.append(call)
        if call.startswith("files/stat?arg=/ipfs/"):
            stated = self.stored.get(call.removeprefix("files/stat?arg=/ipfs/")) if self.stat else None
            if stated is None:
                return _Answer(500, {"Message": "not found"})
            return _Answer(200, {"Hash": "root", "Size": 0, "CumulativeSize": stated, "Blocks": 0})
        assert call.split("?")[0] == "add", call
        if files is not None:
            cid, stated = COMPOSE_CID, self.block or _added(files["file"].read(), self.chunk, self.raw)[1]
            entries = [{"Name": "docker-compose-final.yml", "Hash": cid}]
        else:
            while data.read(65536):
                pass
            cid, stated = IMAGE_CID, self.tree
            entries = [{"Name": "docker", "Hash": "QmDirectory", "Size": "7"}, {"Name": "", "Hash": cid}]
        if self.sizes:
            entries[-1]["Size"] = str(stated)
        if "only-hash=true" not in call:
            self.stored[cid] = stated
        return _Answer(200, *entries)

    def kinds(self):
        """Each call as its name, an only-hash add as `hash`, in order."""
        return ["hash" if "only-hash=true" in call else call.split("?")[0] for call in self.asked]


def _prepared(monkeypatch, tmp_path, api, image, compose_bytes=None):
    """The publish module over `api` and a _Chain, a tree of one file on
    disk and the published compose brought to `compose_bytes` by a comment.
    Answers (run, chain, kubo): run(own=False) is one publish, with the
    publish's own IPFS node `kubo`, or with an API of the application's own
    where `own`, and answers its exit code, None for one that completes."""
    publish = _publish_module(monkeypatch, tmp_path)
    chain = _Chain(record=image.record)
    _docker(monkeypatch, publish, SIGNED, DIGEST, chain=chain, harvest=image.line)
    monkeypatch.setattr(publish, "_is_valid_certificate", lambda value: True)
    monkeypatch.setattr(ipfs_client.requests, "post", api.post)
    write_composes = publish.update_docker_compose_files

    def written(dest_dir, host):
        assert write_composes(dest_dir, host) is True
        if compose_bytes is not None:
            final = dest_dir / "docker-compose-final.yml"
            text = final.read_bytes() + b"#"
            final.write_bytes(text + b"-" * (compose_bytes - len(text)))
            assert os.path.getsize(final) == compose_bytes
        return True

    monkeypatch.setattr(publish, "update_docker_compose_files", written)
    tree = tmp_path / "build" / "registry"
    tree.mkdir(parents=True)
    (tree / "data").write_bytes(b"a layer")
    kubo = _Kubo("demo")

    def run(own=False):
        monkeypatch.chdir(tmp_path)
        try:
            publish._publish(KEY, Spinner(), ipfs_client.IPFSClient(API), None if own else kubo,
                             _Registry("demo", str(tree)), (DIGEST, SIGNED), NETWORK_IPFS)
        except SystemExit as exit_:
            return exit_.code
        return None

    return run, chain, kubo


def _assert_published(chain, kubo, api):
    assert chain.sends == SENDS and list(chain.certs) == [IMAGE_CID]
    assert kubo.provided == [IMAGE_CID, COMPOSE_CID]
    assert api.kinds() == ["hash", "hash", "add", "add"]


def _assert_refused(chain, kubo, api, out, sentence):
    """The publish ended over `sentence` alone, with nothing sent: both CIDs
    were hashed and neither file was uploaded, and no step of the chain, the
    pins' wait among them, was made."""
    assert f"\t✖  Refusing to publish: {sentence}\n" in out and out.count("Refusing to publish") == 1
    assert chain.sends == [] and chain.steps == [] and chain.images == {}
    assert kubo.provided == [] and kubo.serving is False
    assert api.kinds() == ["hash", "hash"] and api.stored == {}


# ------------------------------------------------------------- the figures

def test_the_members_two_figures_are_the_rules():
    """The tree's and the block's, with the content's the block's is made
    of, which is one byte above the text's bound."""
    rule = suite2_spec("verdict-word.json")["memberRecords"]["sizeLimit"]
    (tree,) = re.findall(r"the image tree's root is a directory that states at most ([0-9,]+) bytes, its block's length "
                         r"and the Tsize of its links", rule)
    ((content, block),) = re.findall(r"the compose is one block, a raw block or a file node, whose content is at most "
                                     r"([0-9,]+) bytes and whose own bytes are at most ([0-9,]+), that figure and a "
                                     r"sixteenth of it", rule)
    content, block = int(content.replace(",", "")), int(block.replace(",", ""))
    assert publish_bounds.TREE_STATED_MAX_BYTES == int(tree.replace(",", ""))
    assert publish_bounds.COMPOSE_BLOCK_MAX_BYTES == block == content + content // 16
    assert publish_bounds.COMPOSE_TEXT_MAX_BYTES == content - 1


def test_the_compose_s_text_and_the_tree_are_held_to_the_node_agent_s_figures():
    form = _shown("mvp-pox-node", "MVP_POX_NODE", AGENT_COMMIT, "node/compose_form.py")
    (text,) = re.findall(r"^COMPOSE_MAX_BYTES = ([0-9_]+)$", form, re.M)
    constants = _shown("mvp-pox-node", "MVP_POX_NODE", AGENT_COMMIT, "node/constants.py")
    (tree,) = re.findall(r"^ORDER_TREE_MAX_BYTES = ([0-9_]+)$", constants, re.M)
    assert publish_bounds.COMPOSE_TEXT_MAX_BYTES == int(text) == 16_384
    assert publish_bounds.TREE_STATED_MAX_BYTES == int(tree)


def test_a_file_node_s_length_is_that_of_the_block_an_add_writes():
    block, stated = _added(b"hello world\n")
    assert _cid_v0(block) == "QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o"
    assert stated == len(block) == publish_bounds.file_node_length(12) == 20
    for size in [*range(1, 300), *range(16_300, 16_500), 262_144]:
        assert publish_bounds.file_node_length(size) == _added(b"-" * size)[1], size
    # The most text a node reads.
    assert publish_bounds.file_node_length(publish_bounds.COMPOSE_TEXT_MAX_BYTES) == 16_398


@pytest.mark.parametrize("raw", [True, False], ids=["raw leaves", "file nodes"])
@pytest.mark.parametrize("size, chunk", [(2, 1), (300, 299), (16_384, 16_383), (16_000, 1_000)])
def test_a_root_of_more_than_one_block_states_neither_length_of_one(size, chunk, raw):
    stated = _added(b"-" * size, chunk, raw)[1]
    assert stated > publish_bounds.file_node_length(size) > size
    assert "is more than one block" in publish_bounds.compose_refusal(size, stated)


# ------------------------------------------------------------- the publish

def test_a_tree_whose_root_states_the_bound_is_published(monkeypatch, tmp_path, capsys, securelock_image):
    api = _Api(TREE_MAX)
    run, chain, kubo = _prepared(monkeypatch, tmp_path, api, securelock_image)
    assert run() is None
    _assert_published(chain, kubo, api)
    assert "\t✔  The image tree's root states 2,147,483,648 bytes (at most 2,147,483,648)\n" in capsys.readouterr().out


def test_a_tree_whose_root_states_one_byte_more_ends_the_publish_with_nothing_sent(monkeypatch, tmp_path, capsys,
                                                                                  securelock_image):
    api = _Api(TREE_MAX + 1)
    run, chain, kubo = _prepared(monkeypatch, tmp_path, api, securelock_image)
    assert run() == 1
    _assert_refused(chain, kubo, api, capsys.readouterr().out,
                    "the image tree's root states 2,147,483,649 bytes, above the 2,147,483,648 an image tree's root "
                    "may state.")


@pytest.mark.parametrize("raw, stated", [(False, 16_398), (True, 16_384)], ids=["a file node", "a raw block"])
def test_a_compose_at_the_text_s_bound_is_published(monkeypatch, tmp_path, securelock_image, raw, stated):
    """A text of 16,384 bytes, the most a node reads, in the one file node a
    default add writes and as a raw block."""
    assert _added(b"-" * 16_384, raw=raw)[1] == stated
    api = _Api(1_200_000_000, raw=raw)
    run, chain, kubo = _prepared(monkeypatch, tmp_path, api, securelock_image, 16_384)
    assert run() is None
    _assert_published(chain, kubo, api)


@pytest.mark.parametrize("raw, size, sentence", [
    (False, 16_385, "docker-compose-final.yml holds 16,385 bytes, above the 16,384 a node reads of a compose."),
    (True, 16_385, "docker-compose-final.yml holds 16,385 bytes, above the 16,384 a node reads of a compose."),
    (False, 262_145, "docker-compose-final.yml holds 262,145 bytes, above the 16,384 a node reads of a compose."),
], ids=["a file node", "a raw block", "two blocks"])
def test_a_compose_above_the_text_s_bound_ends_the_publish_with_nothing_sent(monkeypatch, tmp_path, capsys,
                                                                            securelock_image, raw, size, sentence):
    api = _Api(1_200_000_000, raw=raw)
    run, chain, kubo = _prepared(monkeypatch, tmp_path, api, securelock_image, size)
    assert run() == 1
    _assert_refused(chain, kubo, api, capsys.readouterr().out, sentence)


@pytest.mark.parametrize("block, sentence", [
    (17_409, None),
    (17_410, "docker-compose-final.yml is one block of 17,410 bytes, above the 17,409 a compose's one block may be."),
], ids=["at the bound", "one byte more"])
def test_the_one_block_of_a_compose_is_held_to_the_members_bound_of_its_own_bytes(monkeypatch, tmp_path, capsys,
                                                                                 securelock_image, block, sentence):
    """An API that states `block` bytes for a text of 16,384. No add writes
    a file node of that length for it (16,398 is an add's), so the length of
    the one block is stood in beside the API's answer."""
    monkeypatch.setattr(publish_bounds, "file_node_length", lambda size: block)
    api = _Api(1_200_000_000, block=block)
    run, chain, kubo = _prepared(monkeypatch, tmp_path, api, securelock_image, 16_384)
    ended = run()
    if sentence is None:
        assert ended is None
        _assert_published(chain, kubo, api)
    else:
        assert ended == 1
        _assert_refused(chain, kubo, api, capsys.readouterr().out, sentence)


@pytest.mark.parametrize("raw", [False, True], ids=["file nodes", "raw leaves"])
def test_a_compose_of_more_than_one_block_ends_the_publish_with_nothing_sent(monkeypatch, tmp_path, capsys,
                                                                            securelock_image, raw):
    """An API whose chunks are of 4,000 bytes: a compose of 8,000 is two
    leaves under a root."""
    api = _Api(1_200_000_000, chunk=4_000, raw=raw)
    stated = _added(b"-" * 8_000, 4_000, raw)[1]
    assert 8_000 < stated < 17_409
    run, chain, kubo = _prepared(monkeypatch, tmp_path, api, securelock_image, 8_000)
    assert run() == 1
    _assert_refused(chain, kubo, api, capsys.readouterr().out,
                    f"docker-compose-final.yml is more than one block: the IPFS API states {stated:,} bytes for its "
                    "8,000, and a compose is one block of at most 17,409 bytes.")


def test_an_api_that_states_no_size_ends_the_publish_with_nothing_sent(monkeypatch, tmp_path, capsys,
                                                                       securelock_image):
    api = _Api(1_200_000_000, sizes=False)
    run, chain, kubo = _prepared(monkeypatch, tmp_path, api, securelock_image)
    assert run() == 1
    _assert_refused(chain, kubo, api, capsys.readouterr().out,
                    "the IPFS API states no size of docker-compose-final.yml, which is one block of at most 17,409 "
                    "bytes.")
    assert publish_bounds.tree_refusal(None) == ("the IPFS API states no size of the image tree's root, which may "
                                                 "state at most 2,147,483,648 bytes")


# ------------------------------------------------------------- an upload used again

def test_an_upload_used_again_is_held_to_what_the_api_states_of_it(monkeypatch, tmp_path, capsys, securelock_image):
    api = _Api(TREE_MAX)
    run, chain, _ = _prepared(monkeypatch, tmp_path, api, securelock_image)
    assert run(own=True) is None and chain.sends == SENDS and api.kinds() == ["hash", "hash", "add", "add"]

    api.asked.clear()
    chain.sends.clear()
    assert run(own=True) is None and chain.sends == ["linkImage"]
    assert api.asked == [f"files/stat?arg=/ipfs/{IMAGE_CID}", f"files/stat?arg=/ipfs/{COMPOSE_CID}"]

    for stated, sentence in (({IMAGE_CID: TREE_MAX + 1}, "the image tree's root states 2,147,483,649 bytes, above"),
                             ({COMPOSE_CID: 17_410}, "docker-compose-final.yml is more than one block: the IPFS API "
                                                     "states 17,410 bytes for")):
        before = dict(api.stored)
        api.stored.update(stated)
        api.asked.clear()
        chain.sends.clear()
        chain.steps.clear()
        capsys.readouterr()
        assert run(own=True) == 1
        assert f"\t✖  Refusing to publish: {sentence}" in capsys.readouterr().out
        assert chain.sends == [] and chain.steps == [] and api.kinds() == ["files/stat", "files/stat"]
        api.stored = before


def test_an_upload_the_api_states_no_size_of_is_made_again(monkeypatch, tmp_path, securelock_image):
    api = _Api(1_200_000_000)
    run, chain, _ = _prepared(monkeypatch, tmp_path, api, securelock_image)
    assert run(own=True) is None
    for lost in (dict(stat=False), dict(stored={}), dict(stored={IMAGE_CID: 1_200_000_000})):
        api.stat = True
        for name, value in lost.items():
            setattr(api, name, value)
        api.asked.clear()
        assert run(own=True) is None
        assert [kind for kind in api.kinds() if kind != "files/stat"] == ["hash", "hash", "add", "add"]
        assert sorted(api.stored) == sorted([IMAGE_CID, COMPOSE_CID])


def test_stated_size_reads_the_add_s_answer_else_files_stat(monkeypatch):
    asked, answers = [], []

    def post(url, headers=None, timeout=None):
        asked.append((url, headers, timeout))
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(ipfs_client.requests, "post", post)
    client = ipfs_client.IPFSClient("https://ipfs.example", "token")
    answers.extend([_Answer(200, {"Size": 0, "CumulativeSize": 1_234}), _Answer(500, {"CumulativeSize": 1}),
                    _Answer(200, {"Size": 7}), _Answer(200, {"CumulativeSize": "-1"}), _Answer(200, ["no object"]),
                    SimpleNamespace(status_code=200, json=lambda: json.loads("no JSON")), ConnectionError("reset")])
    assert [client.stated_size(f"Qm{index}") for index in range(7)] == [1_234] + [None] * 6
    assert [client.stated_size(f"Qm{index}") for index in range(7)] == [1_234] + [None] * 6, "each is asked once"
    assert asked[0] == ("https://ipfs.example/api/v0/files/stat?arg=/ipfs/Qm0", {"Authorization": "token"}, 30)
    assert len(asked) == 7
    client.stated_sizes["Qm1"] = 99
    assert client.stated_size("Qm1") == 99 and len(asked) == 7
