"""Interactive session executor for the securelock enclave.

Runs when the trustedzone staged 'session.config.securelock'. The payload
context is created once and kept alive; every streamed input is delivered
to the handler the payload registered:

    def ___etny_on_input___(data):
        ...
        return "reply"

A payload that defines no handler is not session-aware: each input is
answered with an explicit error output (no silent re-execution fallback),
so the dApp developer sees the problem on the first message.

Objects (every object between the trustedzone and the securelock is an
ECH2 object of the hand-over of suite 2, read with
app.read_trustedzone_object under Kf and written with
app.push_to_trustedzone under Kb; spec handover.json, the names
suite2_handover.NAMES and FENCE_OBJECT):
  session.config.securelock   {order_id, close_after_seconds,
                               input_cutoff_seconds, max_messages,
                               reserved}; reserved is true on a reserved
                              order (the task caller resolved to a
                              holder), absent otherwise
  session.fence.securelock    {order_id, bound, kind} (spec
                              session-fence.json plaintext); written before
                              session.input.0 on a reserved order, whose
                              securelock waits for it for
                              READY_WINDOW_SECONDS and ends the task
                              without it; absent on an unreserved one,
                              which waits for nothing
  session.input.<seq>.securelock   one streamed input
  task.clock.securelock            {"order_id", "block", "hash"} (spec
                                   handover.json clock), read once by
                                   app.mark_start before the payload's
                                   first run
  run.started                      the mark: the clock's bytes, the first
                                   back object, written before the
                                   payload's first run and before
                                   session.ready
  session.ready                    {"ready": true, "handler": <bool>}
  session.output.<n>               {"ack", "code", "data", "commits",
                                    "esr": {"wallet", "commits"}}
                                   (tests/spec/session-commits.json)
  session.commit.<n>.<key16>.<relayNonce>.json   a step's signed commit
                                   authorization, staged with output n
  session.control.securelock       'close' or 'transfer', taken once

A step's commits are held from the input's delivery to its output: the
output stages them and names them in its envelope, with the records and the
securelock's ESR wallet; the trustedzone takes esr.commits of every output
as the session's ledger. Authorizations still held when the session ends
with a result, on any path (the summary, a payload that could not set up,
a fence that never came, an executor failure), are staged as a plain
task's esr.commit.*.json. The 'transfer' control stops the step in hand,
the held authorizations are discarded and the session returns no result:
the process exits after the heartbeat's idle tail.

The TIMEOUT GUARD is the point of this module: the running period ending is
a COMPLETION, not a failure. The guard arms from the attested
close_after_seconds delta (monotonic clock -- the enclave never trusts the
node's wall clock), stops pulling inputs at the cutoff, gives an in-flight
handler a short grace, and finalizes through the ordinary result path with
task code SUCCESS and a session summary, e.g.:

    {"session": "v1", "reason": "RUNNING_PERIOD_COMPLETE",
     "seen": 12, "processed": 12, "emitted": 12, "unprocessed": []}

so a full-duration session reads as 'securelock running period complete'.
The hard-kill path only remains for a guard that never returns -- a genuine
fault, refunded via the operator-fault flow.
"""

import json
import logging
import threading
import time

import ecld_state
import etny_exec
import securelock_probe
from etny_exec import TaskStatus
from log_text import error_class
from suite2_handover import NAMES

HANDLER_NAME = "___etny_on_input___"
HANDLER_GRACE_SECONDS = 30
TICK_SECONDS = 2
# How long a reserved order's session waits for session.fence.securelock
# before its first input (session-fence.json readyWindowSeconds); the task
# ends without it.
READY_WINDOW_SECONDS = 180
# The fence's store name (spec session-fence.json objects.pynithy.fence).
FENCE_OBJECT = "session.fence.securelock"
FENCE_KINDS = ("toBlock", "resultBlock", "none")
CONTROLS = ("close", "transfer")
# _handle's outcome when the transfer control stopped the step.
TRANSFER = "transfer"


def _render(value):
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value, default=str)


def _resolve_handler(base_globals):
    """The session input handler, from EITHER the namespaced `ecld.on_input`
    or the legacy bare `___etny_on_input___`. `ecld.on_input` wins if both are
    set; returns None if neither is a callable (handler-less payload)."""
    ecld = base_globals.get("ecld")
    if ecld is not None:
        h = getattr(ecld, "on_input", None)
        if callable(h):
            return h
    legacy = base_globals.get(HANDLER_NAME)
    return legacy if callable(legacy) else None


def parse_fence_signal(text, order_id):
    """(kind, bound) of a fence plaintext: exactly the keys order_id, bound
    and kind in that order, order_id this order's as a number, bound a
    non-negative number, kind one of FENCE_KINDS, bound 0 exactly with kind
    none. Raises ValueError for anything else."""
    try:
        signal = json.loads(text)
    except ValueError:
        raise ValueError("session.fence is not JSON") from None
    if not isinstance(signal, dict) or list(signal) != ["order_id", "bound", "kind"]:
        raise ValueError("session.fence does not have exactly the keys order_id, bound, kind in that order")
    oid, bound, kind = signal["order_id"], signal["bound"], signal["kind"]
    if type(oid) is not int or oid != int(order_id):
        raise ValueError(f"session.fence order_id {oid!r} is not this order {int(order_id)}")
    if type(bound) is not int or bound < 0:
        raise ValueError(f"session.fence bound {bound!r} is not a non-negative integer")
    if kind not in FENCE_KINDS:
        raise ValueError(f"session.fence kind {kind!r} is not one of {', '.join(FENCE_KINDS)}")
    if (bound == 0) != (kind == "none"):
        raise ValueError(f"session.fence bound {bound} does not agree with kind {kind}")
    return kind, bound


class SecureLockSession:
    def __init__(self, app):
        self.app = app
        cfg = json.loads(app.read_trustedzone_object(NAMES.session_config))
        self.order_id = int(cfg.get("order_id", -1))
        self.max_messages = int(cfg.get("max_messages", 256))
        self.reserved = cfg.get("reserved") is True
        started = time.monotonic()
        self.close_at = started + float(cfg.get("close_after_seconds", 0))
        self.cutoff_at = started + float(cfg.get("input_cutoff_seconds", 0))
        self.seen = 0
        self.processed = 0
        self.emitted = 0
        self.unprocessed = []
        self.reason = "RUNNING_PERIOD_COMPLETE"
        self.globals = etny_exec.session_base_globals()
        self.probe = getattr(app, "probe", None)
        self.esr = ecld_state.configured()
        # The control once taken: its object opens once under its name.
        self.control = None

    # ------------------------------------------------------------------ pieces

    def _busy(self):
        if self.probe is not None:
            self.probe.busy(securelock_probe.PHASE_SESSION)

    def _idle(self):
        if self.probe is not None:
            self.probe.idle()

    def _present(self, name):
        """Whether the store holds `name`, the check made again until
        answered (the app's present)."""
        return self.app.present(name)

    def _initial_run(self):
        """Mark the program's start (app.mark_start), then create the payload
        context. Its own result is not a session output -- setup code runs,
        a handler may get defined, state gets created. Its commits are held
        until the first output's envelope. A clock the mark refuses ends the
        session with the app's end of it, its code and text, as a payload
        that cannot set up ends it: nothing runs and no session.ready is
        written."""
        end = self.app.mark_start()
        if end is not None:
            return end
        if self.esr:
            ecld_state.begin_step()
        self._busy()
        code, result = etny_exec.Exec(
            self.app.payload_data, self.app.input_data, globals=self.globals)
        self._idle()
        logging.info(f"session: payload context created (code {code})")
        if int(code) != int(TaskStatus.SUCCESS):
            # A payload that cannot even set up cannot serve a session.
            self.reason = "PAYLOAD_SETUP_FAILED"
            return code, result
        return None

    def _handle(self, seq, data):
        """Deliver one input; returns (code, output), None for a handler that
        hung past its budget, or TRANSFER when the transfer control arrived
        while the handler ran. The handler runs on a worker thread, joined in
        TICK_SECONDS slices with the control read between them, so a hung
        payload cannot outlive the timeout guard and a transfer stops the
        step. The worker itself cannot be interrupted: it is abandoned, the
        beats stay busy 1 until the probe's stop() writes the idle tail
        (busy 0, phase E on every exit path), and the trustedzone decides
        41 or 42 from the outputs it holds."""
        handler = _resolve_handler(self.globals)
        if not callable(handler):
            # No silent fallback: a payload without a handler is not
            # session-aware, so every input gets an explicit, acked error.
            return (int(TaskStatus.PAYLOAD_NOT_DEFINED),
                    "SESSION_HANDLER_NOT_DEFINED: this payload defines no "
                    "session input handler, so streamed inputs cannot be "
                    "processed. Set ecld.on_input = def handler(data): ... "
                    "(or the legacy ___etny_on_input___) in the payload and "
                    "republish.")
        box = {}

        def work():
            try:
                box["out"] = (int(TaskStatus.SUCCESS), _render(handler(data)))
            except Exception as e:
                box["out"] = (int(TaskStatus.SYSTEM_ERROR), f"SESSION HANDLER ERROR: {e}")

        self._busy()
        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        deadline = time.monotonic() + max(HANDLER_GRACE_SECONDS, self.close_at - time.monotonic())
        while True:
            worker.join(min(TICK_SECONDS, max(0.0, deadline - time.monotonic())))
            if not worker.is_alive():
                break
            if self._control_requested() == "transfer":
                logging.info(f"session: transfer control during input {seq}; stopping the step")
                return TRANSFER
            if time.monotonic() >= deadline:
                logging.error(f"session: handler hung on input {seq}; abandoning")
                self.unprocessed.append(seq)
                if self.esr:
                    ecld_state.discard_step_commits()
                return None
        return box.get("out", (int(TaskStatus.SYSTEM_ERROR), "SESSION HANDLER LOST"))

    def _emit(self, ack_seq, code, data):
        """Output n: the step's held commits staged as
        session.commit.<n>.<key16>.<relayNonce>.json, then the envelope
        naming them with their records and the ESR wallet (null and empty
        without a registry), a back object of the hand-over. A record whose
        callerUsed the payload forged makes the output a
        SECURITY_VIOLATION."""
        n = self.emitted
        names, records, tampered = ecld_state.stage_step_commits(
            n, getattr(self.app, "task_caller", None))
        if tampered:
            code = TaskStatus.SECURITY_VIOLATION
            data = ("SECURITY_VIOLATION: the task attempted to forge the state "
                    "commit caller. The attested submitter was re-asserted.")
        wallet = ecld_state.ledger_attestation()["wallet"] if self.esr else None
        envelope = json.dumps({
            "ack": ack_seq, "code": int(code), "data": data, "commits": names,
            "esr": {"wallet": wallet.lower() if wallet else None, "commits": records},
        }, separators=(",", ":"))
        self.app.push_to_trustedzone(envelope, NAMES.session_output.format(n))
        self.emitted += 1

    def _control_requested(self):
        """The trustedzone's control, 'close' or 'transfer', or None. An
        object that does not open is ignored: the node can place one in the
        bucket, and only the trustedzone seals one under Kf. A control taken
        is kept."""
        if self.control is not None:
            return self.control
        if not self._present(NAMES.session_control):
            return None
        try:
            control = self.app.read_trustedzone_object(NAMES.session_control).strip()
        except Exception:
            return None
        if control in CONTROLS:
            self.control = control
        return self.control

    def _fence_before_first_input(self):
        """On a reserved order waits for the fence signal for
        READY_WINDOW_SECONDS, whatever else is staged; on an unreserved one
        waits for nothing. A signal present is read as a forward object of
        the hand-over and the registry is fenced at its bound unless the kind
        is none. False when a reserved order's signal did not arrive in
        time."""
        deadline = time.monotonic() + READY_WINDOW_SECONDS
        while not self._present(FENCE_OBJECT):
            if not self.reserved:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(TICK_SECONDS)
        plaintext = self.app.read_trustedzone_object(FENCE_OBJECT)
        kind, bound = parse_fence_signal(plaintext, self.order_id)
        logging.info(f"session: fence signal {kind} at {bound}")
        if kind != "none" and self.esr:
            fenced = ecld_state.StateRegistry().fence(bound)
            logging.info(f"session: fenced {len(fenced)} keys as of block {bound}")
        return True

    def _transfer(self):
        """The transfer control: the held authorizations are dropped and the
        session ends without a result."""
        if self.esr:
            ecld_state.discard_step_commits()
        self.reason = "TRANSFERRED"
        logging.info("session: service transferred; no result")
        return None

    # --------------------------------------------------------------------- run

    def run(self):
        """The session's result, None when the service was transferred. On
        every exit with a result the authorizations still held (a session
        that ends before any output, on whichever path) are staged as a
        plain task's esr.commit.*.json; a failure of the executor itself is
        the task's SYSTEM_ERROR, never a hang."""
        try:
            outcome = self._serve()
        except Exception as e:
            # Logged by class: the error can quote the payload's data, as
            # int() quotes a code that is not an integer.
            logging.error(f"session executor failed: {error_class(e)}")
            outcome = (TaskStatus.SYSTEM_ERROR, f"SESSION EXECUTOR ERROR: {e}")
        if outcome is None:
            return None
        if self.esr and ecld_state.flush_held_commits(getattr(self.app, "task_caller", None)):
            return (TaskStatus.SECURITY_VIOLATION,
                    "SECURITY_VIOLATION: the task attempted to forge the state "
                    "commit caller. The attested submitter was re-asserted and "
                    "the task was terminated.")
        return outcome

    def _serve(self):
        setup_failure = self._initial_run()
        if setup_failure is not None:
            return setup_failure
        # READINESS HANDSHAKE: tell the trustedzone this securelock speaks the
        # session protocol AND whether the payload defined an input handler.
        # A pre-session securelock never writes this (the trustedzone answers
        # every input with an explicit error), and a handler-less payload is
        # announced by the trustedzone as a signed code-5 error row on the
        # DP-request metadata side before any input is even sent.
        try:
            ready = json.dumps({
                "ready": True,
                "handler": callable(_resolve_handler(self.globals)),
            })
            self.app.push_to_trustedzone(ready, NAMES.session_ready)
        except Exception as e:
            # Logged by class: the handler is read from the payload's globals,
            # whose objects can raise with the payload's data.
            logging.error(f"session: could not publish readiness: {error_class(e)}")
        if not self._fence_before_first_input():
            self.reason = "FENCE_NOT_RECEIVED"
            logging.error(f"session: no fence signal within {READY_WINDOW_SECONDS} s; ending the task")
            return (TaskStatus.SYSTEM_ERROR,
                    f"SESSION FENCE ERROR: session.fence not staged within {READY_WINDOW_SECONDS} s")
        next_seq = 0
        while True:
            now = time.monotonic()
            if now >= self.close_at:
                self.reason = "RUNNING_PERIOD_COMPLETE"
                break
            control = self._control_requested()
            if control == "transfer":
                return self._transfer()
            if control == "close":
                self.reason = "CLOSED"
                break
            if next_seq >= self.max_messages:
                self.reason = "MESSAGE_CAP"
                break
            obj = NAMES.session_input.format(next_seq)
            if not self._present(obj):
                time.sleep(TICK_SECONDS)
                continue
            if now >= self.cutoff_at:
                # Delivered past the cutoff: the trustedzone answers these
                # with signed late notices; we only stop consuming.
                self.reason = "RUNNING_PERIOD_COMPLETE"
                break
            try:
                data = self.app.read_trustedzone_object(obj)
            except Exception as e:
                # Logged by class: a UnicodeDecodeError quotes the byte of the
                # plaintext it refused, and its repr the whole plaintext.
                logging.error(f"session: input {next_seq} failed verification: {error_class(e)}")
                time.sleep(TICK_SECONDS)
                continue
            self.seen += 1
            outcome = self._handle(next_seq, data)
            if outcome is TRANSFER:
                return self._transfer()
            if outcome is not None:
                code, out = outcome
                # Only successful handling counts as processed; error outputs
                # (handler missing / handler raised) are still emitted+acked
                # so the dApp sees them, but the summary stays truthful.
                if int(code) == int(TaskStatus.SUCCESS):
                    self.processed += 1
                self._emit(next_seq, code, out)
                self._idle()
            next_seq += 1
        summary = {
            "session": "v1",
            "reason": self.reason,
            "seen": self.seen,
            "processed": self.processed,
            "emitted": self.emitted,
            "unprocessed": self.unprocessed,
        }
        # The summary is the session's result and is not logged.
        logging.info("session: finalizing")
        return (TaskStatus.SUCCESS, json.dumps(summary))


def run_session(app):
    """Entry point used by securelock.execute(). None when the service was
    transferred (no result is written); a failure before the session exists
    (session.config unreadable) or while staging the held authorizations
    is an ordinary task error, never a hang."""
    try:
        return SecureLockSession(app).run()
    except Exception as e:
        # Logged by class: session.config is signed over its plain text, as a
        # session input is, and int() and float() quote a field they refuse.
        logging.error(f"session executor failed: {error_class(e)}")
        return (TaskStatus.SYSTEM_ERROR, f"SESSION EXECUTOR ERROR: {e}")
