"""The sizes ecld-publish holds an image to before its first send.

The members of a network's validator set keep a record of an order only where
the root of the image's tree states at most TREE_STATED_MAX_BYTES and the
image's compose is one block, a raw block or a file node, whose content is at
most 16,385 bytes and whose own bytes are at most COMPOSE_BLOCK_MAX_BYTES,
that figure and a sixteenth of it (pox-smart-contract-litvm spec
verdict-word.json memberRecords.sizeLimit). Before it places an order a node
holds the request's image tree to the same size, and its compose's text, the
block's content, to COMPOSE_TEXT_MAX_BYTES, one byte below the members' bound
of it (mvp-pox-node node/compose_form.py COMPOSE_MAX_BYTES).

What a root states is its block's length and the sizes its links state, the
cumulative size an IPFS node answers of it (IPFSClient.stated_size); of a file
that is one block it is that block's length. The file node an add writes of a
text of COMPOSE_TEXT_MAX_BYTES is a block of 16,398 bytes.
"""

TREE_STATED_MAX_BYTES = 2_147_483_648
COMPOSE_BLOCK_MAX_BYTES = 17_409
COMPOSE_TEXT_MAX_BYTES = 16_384


def _varint_length(value):
    """The bytes a protobuf varint takes for `value`, 0 or more."""
    return max(1, (value.bit_length() + 6) // 7)


def file_node_length(size):
    """The length of the one block an IPFS add without raw leaves writes for
    a file of `size` bytes, 1 or more: a dag-pb node whose data field holds
    the UnixFS message of the type file, the file's bytes and its size."""
    message = 2 + (1 + _varint_length(size) + size) + (1 + _varint_length(size))
    return 1 + _varint_length(message) + message


def compose_refusal(size, stated):
    """Why a compose of `size` bytes whose root states `stated` bytes is not
    published, as one sentence that names what was measured and the bound;
    None where it is. A file is one block where its root states the file's
    size, as a raw block does, or file_node_length of it: every link of a
    root that has some states more."""
    if size > COMPOSE_TEXT_MAX_BYTES:
        return (f"docker-compose-final.yml holds {size:,} bytes, above the {COMPOSE_TEXT_MAX_BYTES:,} a node reads "
                "of a compose")
    if stated is None:
        return ("the IPFS API states no size of docker-compose-final.yml, which is one block of at most "
                f"{COMPOSE_BLOCK_MAX_BYTES:,} bytes")
    if stated not in (size, file_node_length(size)):
        return (f"docker-compose-final.yml is more than one block: the IPFS API states {stated:,} bytes for its "
                f"{size:,}, and a compose is one block of at most {COMPOSE_BLOCK_MAX_BYTES:,} bytes")
    if stated > COMPOSE_BLOCK_MAX_BYTES:
        return (f"docker-compose-final.yml is one block of {stated:,} bytes, above the {COMPOSE_BLOCK_MAX_BYTES:,} "
                "a compose's one block may be")
    return None


def tree_refusal(stated):
    """Why an image tree whose root states `stated` bytes is not published,
    as one sentence that names what was measured and the bound; None where
    it is."""
    if stated is None:
        return ("the IPFS API states no size of the image tree's root, which may state at most "
                f"{TREE_STATED_MAX_BYTES:,} bytes")
    if stated > TREE_STATED_MAX_BYTES:
        return (f"the image tree's root states {stated:,} bytes, above the {TREE_STATED_MAX_BYTES:,} an image tree's "
                "root may state")
    return None
