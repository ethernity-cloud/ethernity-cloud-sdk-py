"""Local test API over the securelock executor, beside the securelock's
sources and outside its image.

It imports and reuses the etny_exec module that runs inside the SGX enclave,
so a payload tested against this API is executed by the same code, with the
same TaskStatus semantics, as a real on-chain task: it is held to the form
of payload_form, and runs as a script where `ecld-test serve` told the
executor that a script runs (a project of a network whose securelock signs
its own certificate that keeps no saved state); on a project that keeps
saved state `ecld-test serve` names the local emulation's registry in
ESR_CONTRACT_ADDRESS where the environment holds none. It skips everything
around execution: attestation, checksums, encryption, IPFS, and the
blockchain.

Launched by `ecld-test serve`, which puts the project's src/, the
securelock's sources and this directory on sys.path, so that
`serverless.backend` resolves to the developer's backend, as inside
binary-fs. The runners' LOCAL mode talks to it:

    GET  /v1/health -> {"status": "ok", "backend": [...function names...]}
    POST /v1/task   {"payload": "...", "input": "..."|null}
                    -> {"task_code": 0, "task_code_name": "SUCCESS",
                        "result": "...", "checksum": "<sha256(result)>",
                        "enclave_challenge": "<20 chars>",
                        "result_string": "v3:<code>:<checksum>:<challenge>:"}

Every POST is one task: the state module is configured again for it (a run
of its own over the store and the registry the process holds: its counts,
its turns, its caller, the registry open) and finished after it, as a
securelock's plain task finishes it before its result. The module's state is
the process's, so the tasks run one at a time: a second request waits for
the first task's end.

The payload runs on the developer's machine, beside the project's files, so
the server answers this machine alone: a request whose peer's address is not
a loopback address (loopback_peer: a server `ecld-test serve --host` started
on another address answers no other machine), one whose Host is not loopback
(localhost, 127.0.0.1 or [::1], any port), and one with an Origin whose host
is not loopback or whose scheme is not http or https (`null` among them), is
answered 403 before its body is read. A request without an Origin, a
program's, passes from a loopback peer with a loopback Host; an Origin that
passes is echoed in Access-Control-Allow-Origin.
"""

import hashlib
import ipaddress
import json
import secrets
import string
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import etny_exec

from ethernity_cloud_sdk_py.commands.test import TASK_STATUS_NAMES

# Local ESR emulation. ON BY DEFAULT so `ecld-test` matches a real ESR-enabled
# build with no extra setup: a StateRegistry() in the backend works fully
# in-process against an in-memory registry + store -- no chain, node, or SGX.
# See esr_local.py. Disabled only if installation fails (e.g. no web3 dep).
_ESR = {"installed": False, "default_caller": None, "handles": None}
# Held around a task's run: one task at a time.
_TASK_LOCK = threading.Lock()


def _challenge(length=20):
    # Same shape as the trustedzone's enclave challenge (base36), drawn from
    # the operating system's CSPRNG as the PoX 2.0 trustedzones draw theirs.
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _install_esr(default_caller=None, persist=True):
    """Install the local ESR emulator into ecld_state (best-effort): the
    store and the registry the process holds for its tasks. ON by default so
    ecld-test matches a real ESR-enabled build."""
    try:
        import ecld_state
        import esr_local
        handles = esr_local.install(
            ecld_state, caller=default_caller,
            file_prefix=".ecld-esr-local" if persist else None)
        _ESR["installed"] = True
        _ESR["default_caller"] = default_caller
        _ESR["handles"] = handles
        return True
    except Exception as e:
        _ESR["installed"] = False
        print(f"[local-api] ESR emulation unavailable: {e}")
        return False


def _begin_run(caller):
    """The state module configured again for one task, the run of `caller`
    over the store and the registry the process holds, where the emulation
    is installed."""
    if not _ESR["installed"]:
        return
    import ecld_state
    import esr_local
    handles = _ESR["handles"]
    esr_local.install(ecld_state, caller=caller, swift=handles["swift"], registry=handles["registry"])


def run_task(payload, input_data=None, caller=None):
    """One task through the real executor, one at a time; returns the API
    response dict.

    `caller` mirrors the trustedzone-attested DO owner the real securelock
    receives: the task's run of the state module is configured for it, so
    task_caller() behaves locally as it does in the enclave. Falls back to
    the server's default caller when a request does not specify one. The
    run is finished before the result: a save that carried another caller
    ends the task under 35."""
    effective_caller = caller if caller is not None else _ESR.get("default_caller")
    with _TASK_LOCK:
        _begin_run(effective_caller)
        code, result = etny_exec.execute_task_v3(payload, input_data)
        if _ESR["installed"]:
            import ecld_state
            if ecld_state.finish():
                code, result = etny_exec.TaskStatus.SECURITY_VIOLATION, ecld_state.FORGED_RUN_TEXT
    result_text = result if isinstance(result, str) else repr(result)
    checksum = hashlib.sha256(result_text.encode("utf-8")).hexdigest()
    challenge = _challenge()
    return {
        "task_code": code,
        "task_code_name": TASK_STATUS_NAMES.get(code, f"UNKNOWN_{code}"),
        "result": result_text,
        "checksum": checksum,
        "enclave_challenge": challenge,
        "result_string": f"v3:{code}:{checksum}:{challenge}:",
    }


# The hosts a request's Host and Origin may name: this machine's loopback.
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1")
ORIGIN_SCHEMES = ("http", "https")


def _host_of(authority):
    """The host of `authority` (a Host header, `host[:port]` or
    `[v6][:port]`), lower case; None for no host or a port that is no
    number."""
    try:
        parts = urlsplit(f"//{authority}")
        parts.port
    except ValueError:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    return parts.hostname


def loopback_host(host):
    """Whether the Host header `host` names this machine's loopback."""
    return host is not None and _host_of(host.strip()) in LOOPBACK_HOSTS


def loopback_peer(address):
    """Whether the peer address `address` (the host of a request's client
    address) is a loopback address: 127.0.0.0/8, ::1, or an IPv4 loopback
    address mapped into IPv6."""
    try:
        ip = ipaddress.ip_address(str(address).split("%", 1)[0])
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def loopback_origin(origin):
    """Whether the Origin header `origin` is http or https on this machine's
    loopback, at any port; `null` and every other origin are not."""
    try:
        parts = urlsplit(origin.strip())
        parts.port
    except ValueError:
        return False
    return (parts.scheme in ORIGIN_SCHEMES and parts.path in ("", "/") and not parts.query and not parts.fragment
            and parts.username is None and parts.password is None and parts.hostname in LOOPBACK_HOSTS)


class Handler(BaseHTTPRequestHandler):
    server_version = "ecld-local-api/1.0"

    def _admitted(self):
        """Whether the request may be answered (the module's text): its peer
        a loopback address, its Host loopback and its Origin, where one is
        sent, loopback; a request that may not is answered 403, its body
        unread."""
        origin = self.headers.get("Origin")
        if (loopback_peer(self.client_address[0]) and loopback_host(self.headers.get("Host"))
                and (origin is None or loopback_origin(origin))):
            return True
        self._send(403, {"error": "this server answers this machine's loopback alone"})
        self.close_connection = True
        return False

    def _send(self, status, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        # A browser dApp on a loopback origin (the JS runner's local mode)
        # reads the answer.
        origin = self.headers.get("Origin")
        if origin is not None and loopback_origin(origin):
            self.send_header("Access-Control-Allow-Origin", origin.strip())
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        if self._admitted():
            self._send(204, {})

    def do_GET(self):
        if not self._admitted():
            return
        if self.path == "/v1/health":
            funcs = sorted(getattr(etny_exec, "sdkFunctions", {}).keys())
            self._send(200, {"status": "ok", "backend": funcs})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._admitted():
            return
        if self.path != "/v1/task":
            self._send(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length", 0))
            req = json.loads(self.rfile.read(length) or b"{}")
            payload = req.get("payload")
            if not isinstance(payload, str) or not payload.strip():
                self._send(400, {"error": "payload (string) is required"})
                return
            input_data = req.get("input")
            if input_data is not None and not isinstance(input_data, str):
                input_data = json.dumps(input_data)
            # A request may name the task caller (the DO owner the trustedzone
            # would attest); else the server's default caller is used.
            caller = req.get("caller")
            self._send(200, run_task(payload, input_data, caller=caller))
        except json.JSONDecodeError:
            self._send(400, {"error": "invalid JSON body"})
        except Exception as e:  # harness fault, not a task result
            self._send(500, {"error": str(e)})

    def log_message(self, fmt, *args):
        print(f"[local-api] {self.address_string()} {fmt % args}")


def serve(host="127.0.0.1", port=8745, caller=None, esr=True, persist=True):
    funcs = sorted(getattr(etny_exec, "sdkFunctions", {}).keys())
    print(f"[local-api] backend functions: {funcs if funcs else 'none (stock-enclave mode)'}")
    if esr:
        if _install_esr(default_caller=caller, persist=persist):
            wallet = None
            try:
                import ecld_state
                wallet = ecld_state.StateRegistry().wallet_address
            except Exception:
                pass
            print(f"[local-api] ESR emulation: ON (in-process, no chain)"
                  + (f"  enclave wallet {wallet}" if wallet else ""))
            caller_note = caller or "(none -- pass 'caller' per request)"
            print(f"[local-api] task caller: {caller_note}")
            if persist:
                print("[local-api] ESR state persists in .ecld-esr-local.*.json")
    print(f"[local-api] listening on http://{host}:{port}  (POST /v1/task, GET /v1/health)")
    ThreadingHTTPServer((host, port), Handler).serve_forever()
