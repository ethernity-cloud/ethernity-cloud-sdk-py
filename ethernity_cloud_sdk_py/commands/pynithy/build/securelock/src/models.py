"""
Module: models.py

The order and the DO request as the securelock reads them from the PoX
(_getOrder, and the request's strings of its DORequestData log,
EtnySecureLock.request_strings), and the reading of the request's payload
and input strings (metadata2, metadata3). A PoX 2.0 network admits suite 2
alone (spec reserved-prefixes.json suitePrefix): the factories take a string
of suite 2, `v4:<ipfs hash>:<checksum>`, or `v4s:` and the same fields for
an input that opens a session, and raise ValueError for every other. The
input string alone tells a session: the node cannot change it.
"""

import re

# The first bytes of a payload or input string of suite 2 (spec
# reserved-prefixes.json suitePrefix: `v`, the digit 4, then `:`, or `s:` for
# a session), compared as they are: case-sensitive, nothing trimmed.
SUITE2_PREFIXES = ("v4:", "v4s:")
# The first bytes of an input string that opens a session.
SESSION_PREFIX = "v4s:"
# The checksum of a suite-2 string (spec reserved-prefixes.json
# requestStrings.checksum): its third field where it is 64 hex digits of
# either case, 0x before them or not; nothing is trimmed.
CHECKSUM_FORM = re.compile(r"(?:0x)?([0-9a-fA-F]{64})")


class Order:
    def __init__(self, req, order_id):
        self.id = order_id
        self.do_owner = req[0]
        self.dproc = req[1]
        self.do_req = req[2]
        self.dp_req = req[3]
        self.status = req[4]


class MetadataBase:
    def __init__(self, metadata, version):
        self.metadata = metadata
        self._version = version

    @property
    def version(self):
        return self._version

    @property
    def ipfs_hash(self):
        raise NotImplementedError("Subclass must implement this method")

    def checksum(self):
        raise NotImplementedError("Subclass must implement this method")

    @property
    def has_checksum(self):
        """True when this metadata carries a real checksum to validate.

        Empty input carries no checksum (checksum is None), so callers can skip
        validation without inspecting raw metadata strings themselves.
        """
        return self.checksum is not None


class Suite2Metadata(MetadataBase):
    """A payload or input string of suite 2: the IPFS hash of the file it
    names (field 1, empty for none or no such field) and its checksum (field
    2 where it is CHECKSUM_FORM's, its 64 digits lower-cased; any other text,
    a field that is not there among them, is no checksum, None); `session`
    where the string opens a session (SESSION_PREFIX)."""

    def __init__(self, metadata):
        fields = metadata.split(':')
        super().__init__(metadata, fields[0])
        match = CHECKSUM_FORM.fullmatch(fields[2]) if len(fields) > 2 else None
        self._checksum = None if match is None else match.group(1).lower()
        self._ipfs_hash = fields[1] if len(fields) > 1 else ''
        self.session = metadata.startswith(SESSION_PREFIX)

    @property
    def ipfs_hash(self):
        return self._ipfs_hash

    @property
    def checksum(self):
        return self._checksum


class PayloadFactory:
    @staticmethod
    def create_payload_metadata(metadata):
        """The Suite2Metadata of a payload string of suite 2; ValueError for
        any other."""
        if metadata.startswith(SUITE2_PREFIXES):
            return Suite2Metadata(metadata)
        raise ValueError("Invalid payload metadata type")


class InputFactory:
    @staticmethod
    def create_input_metadata(metadata):
        """The Suite2Metadata of an input string of suite 2; ValueError for
        any other."""
        if metadata.startswith(SUITE2_PREFIXES):
            return Suite2Metadata(metadata)
        raise ValueError("Invalid input metadata type")


class DOReqMetadata:
    def __init__(self, req, do_req):
        self._do_req_id = do_req
        self._do_owner = req[0]
        self._metadata1 = req[1]
        self._metadata2 = req[2]
        self._metadata3 = req[3]
        self._metadata4 = req[4]
        self._payload_metadata_obj = PayloadFactory.create_payload_metadata(self.payload_metadata)
        self._input_metadata_obj = InputFactory.create_input_metadata(self.input_metadata)

    @property
    def do_req_id(self):
        return self._do_req_id

    @property
    def do_owner(self):
        return self._do_owner

    @property
    def image_metadata(self):
        return self._metadata1

    @property
    def public_key(self):
        return self.image_metadata.split(':')[5]

    @property
    def image_hash(self):
        return self.image_metadata.split(':')[1]

    @property
    def trustedzone_image_name(self):
        return self.image_metadata.split(':')[2]

    @property
    def payload_metadata(self):
        return self._metadata2

    @property
    def payload_metadata_obj(self):
        return self._payload_metadata_obj

    @property
    def input_metadata_obj(self):
        return self._input_metadata_obj

    @property
    def input_metadata(self):
        return self._metadata3

    @property
    def node_address(self):
        return self._metadata4
