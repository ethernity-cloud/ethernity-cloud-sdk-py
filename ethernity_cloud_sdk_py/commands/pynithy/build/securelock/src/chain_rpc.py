"""The securelock's provider of the chain's RPC: a web3 JSONBaseProvider
whose every request is one JSON-RPC exchange of bounded_http, ended
CHAIN_CALL_SECONDS after it was made, and made once: no repeat is made
below the caller's, so the repeats of a read are those of
answered.until_answered.

A request that gets no answer of its form raises ChainCallError: an HTTP
status other than 2xx, bytes that are no HTTP answer, a 2xx body that is no
JSON-RPC 2.0 answer to the request's id with one of result and error, or
no whole answer within the deadline. A JSON-RPC answer that holds an error
is an answer: it is returned, and web3 raises it as it raises the error of
any provider (ContractLogicError for a revert)."""

import json

from web3.providers.base import JSONBaseProvider

import bounded_http

# One request to the chain's RPC ends this long after it was made, its
# answer whole or not.
CHAIN_CALL_SECONDS = 10


class ChainCallError(Exception):
    """A request of the chain's RPC that got no answer of its form."""


class ChainProvider(JSONBaseProvider):
    """The provider of the RPC at `endpoint_uri`."""

    def __init__(self, endpoint_uri, deadline_seconds=CHAIN_CALL_SECONDS):
        super().__init__()
        self.endpoint_uri = endpoint_uri
        self.deadline_seconds = deadline_seconds

    def make_request(self, method, params):
        request = self.encode_rpc_request(method, params)
        request_id = json.loads(request)["id"]
        try:
            status, body = bounded_http.exchange(self.endpoint_uri, "POST", {"Content-Type": "application/json"},
                                                 request, self.deadline_seconds, what=f"chain {method}")
        except bounded_http.CallError as error:
            raise ChainCallError(f"chain {method}: {error.detail}") from None
        if not 200 <= status < 300:
            raise ChainCallError(f"chain {method}: HTTP status {status}")
        try:
            answer = json.loads(body.decode("utf-8"))
        except ValueError:
            raise ChainCallError(f"chain {method}: a body that is no JSON") from None
        if not isinstance(answer, dict) or answer.get("jsonrpc") != "2.0" or answer.get("id") != request_id \
                or ("result" in answer) == ("error" in answer):
            raise ChainCallError(f"chain {method}: no JSON-RPC 2.0 answer to the request")
        return answer
